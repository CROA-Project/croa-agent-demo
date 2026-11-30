"""Run the governed Claude Code agent once, non-interactively, from this folder.

    cd agent
    python run_agent.py "read toto.txt"

What this does (Claude Code docs: "Run Claude Code programmatically", CLI reference):
  * starts `claude -p` with agent/ as the working directory, so that
    agent/.claude/settings.json (deny rules + PreToolUse hook) and agent/CLAUDE.md apply;
  * --mcp-config .mcp.json --strict-mcp-config : load ONLY the croa server
    (your personal MCP servers and connectors are left out of the run);
  * --tools "" : a closed list of built-in tools, here the empty list. The CLI
    reference says: 'Restrict which built-in tools Claude can use. Use "" to
    disable all [...] The flag doesn't affect MCP tools'. The deny rules in
    settings.json stay in place as a second layer;
  * --allowedTools <the two CROA tools> : in a `-p` run, allow rules from a
    project settings file are not applied to a folder you have not trusted,
    so the same two rules are repeated on the command line;
  * --permission-mode dontAsk : anything not explicitly allowed is denied,
    never prompted;
  * --setting-sources project : your user-level settings, hooks and plugins
    are not loaded into the governed agent.

The launcher then CHECKS what Claude Code reports in its first event
(system/init, field `tools`). In a normal run the list must be exactly the
two CROA tools. If it is anything else, the agent process is stopped at once
and the launcher exits with code 3: the run is not a governed run.

Which Python: agent/.mcp.json and the PreToolUse hook both call the command
`python`. The launcher starts Claude Code with a PATH on which `python` is
the interpreter running the launcher itself (on macOS and Linux, where that
interpreter is usually called python3, through a one-line shim in a temporary
folder). So `python3 run_agent.py ...` works where no `python` exists.

Before starting the agent, the launcher starts the MCP server itself, exactly
as .mcp.json describes it, and asks for its tool list. If that fails, it
prints the cause (interpreter not found, the server's own error output, ...)
and exits with code 4 without starting the agent.

--hook-only is a TEST MODE and is not checked that way: it leaves the
built-in tools on, drops the deny rules and pre-approves Read and ToolSearch,
so that the PreToolUse hook is the only thing between the agent and a file.

The event stream is saved to a .jsonl file (default: last_run.jsonl). It
holds local paths and session data: redact it before sharing
(croa/tools/redact_transcript.py).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent
CROA_TOOLS = ["mcp__croa__croa_request", "mcp__croa__croa_execute"]
HOOK_ONLY_PREAPPROVED = ["Read", "ToolSearch"]
EXIT_UNEXPECTED_TOOLS = 3
EXIT_MCP_UNAVAILABLE = 4
MCP_CONFIG = AGENT_DIR / ".mcp.json"
MIN_PYTHON = (3, 11)          # croa/ uses tomllib
PREFLIGHT_TIMEOUT = 30


def tool_list_problem(tools) -> str | None:
    """Return None if `tools` is exactly the two CROA tools, else a message."""
    if not isinstance(tools, list):
        return "the init event has no tool list"
    unexpected = sorted(set(map(str, tools)) - set(CROA_TOOLS))
    missing = sorted(set(CROA_TOOLS) - set(map(str, tools)))
    parts = []
    if unexpected:
        parts.append("unexpected tool(s) offered: " + ", ".join(unexpected))
    if missing:
        parts.append("CROA tool(s) missing: " + ", ".join(missing))
    return "; ".join(parts) or None


def build_command(claude: list[str], prompt: str, max_turns: str, hook_only: bool) -> list[str]:
    command = [*claude, "-p", prompt, "--mcp-config", ".mcp.json", "--strict-mcp-config"]
    if hook_only:
        # hook-only.settings.json (the hook alone) instead of settings.json (deny rules + hook);
        # built-in tools stay on, Read and ToolSearch are pre-approved.
        command += ["--allowedTools", *CROA_TOOLS, *HOOK_ONLY_PREAPPROVED,
                    "--setting-sources", "local", "--settings", ".claude/hook-only.settings.json"]
    else:
        command += ["--tools", "", "--allowedTools", *CROA_TOOLS, "--setting-sources", "project"]
    return command + ["--permission-mode", "dontAsk", "--no-session-persistence", "--max-turns", max_turns,
                      "--output-format", "stream-json", "--verbose"]


def python_directory(shim_dir: Path) -> Path:
    """A directory in which the command `python` is the interpreter running this launcher.

    agent/.mcp.json and the PreToolUse hook both call `python`. On many macOS
    and Linux installs only `python3` exists, and on any system the first
    `python` on PATH may be another, older one. Putting this directory first
    on the PATH given to Claude Code makes both resolve to sys.executable.
    """
    exe = Path(sys.executable)
    if os.name == "nt":
        if (exe.parent / "python.exe").is_file():     # also covers pythonw.exe and python3.exe
            return exe.parent
        raise RuntimeError(f"no python.exe next to the interpreter running this launcher ({exe})")
    if exe.name == "python":
        return exe.parent
    # python3, python3.12, ...: a one-line shim named `python`.
    shim = Path(shim_dir) / "python"
    shim.write_text(f"#!/bin/sh\nexec {shlex.quote(str(exe))} \"$@\"\n", encoding="utf-8")
    shim.chmod(0o755)
    return Path(shim_dir)


def child_environment(base: dict, shim_dir: Path) -> dict:
    """The environment Claude Code is started with (and, through it, the MCP server and the hook)."""
    env = dict(base)
    env["CROA_DEMO_ROOT"] = AGENT_DIR.parent.as_posix()   # expanded in .mcp.json
    env["PATH"] = os.pathsep.join(filter(None, [str(python_directory(shim_dir)), env.get("PATH", "")]))
    return env


def _expand(text: str, env: dict) -> str:
    """${VAR} and ${VAR:-default}, as Claude Code expands them in .mcp.json."""
    return re.sub(r"\$\{(\w+)(?::-([^}]*))?\}",
                  lambda m: env.get(m.group(1)) or (m.group(2) if m.group(2) is not None else m.group(0)),
                  str(text))


def mcp_preflight(env: dict) -> str | None:
    """Start the croa MCP server as .mcp.json describes it and ask for its tool list.

    Returns None when it answers with the two CROA tools, else the cause, in
    words an operator can act on. Nothing is requested from the control plane:
    `tools/list` records no event.
    """
    try:
        server = json.loads(MCP_CONFIG.read_text(encoding="utf-8"))["mcpServers"]["croa"]
        command = _expand(server["command"], env)
        arguments = [_expand(a, env) for a in server.get("args", [])]
        server_env = {**env, **{k: _expand(v, env) for k, v in server.get("env", {}).items()}}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return f"{MCP_CONFIG} could not be read as an MCP configuration with a 'croa' server ({exc!r})"

    resolved = shutil.which(command, path=env.get("PATH"))
    if not resolved:
        return (f"the command {command!r} was not found. It is what {MCP_CONFIG.name} starts the server with; "
                f"this launcher runs under {sys.executable}")
    shown = " ".join([resolved, *arguments])
    handshake = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "croa-launcher-preflight", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    try:
        proc = subprocess.run([resolved, *arguments], cwd=AGENT_DIR, env=server_env,
                              input="\n".join(json.dumps(m) for m in handshake).encode() + b"\n",
                              capture_output=True, timeout=PREFLIGHT_TIMEOUT)
    except subprocess.TimeoutExpired:
        return f"the server did not answer within {PREFLIGHT_TIMEOUT} s. Command: {shown}"
    except OSError as exc:
        return f"the server could not be started ({exc}). Command: {shown}"

    tools = None
    for line in proc.stdout.splitlines():
        try:
            reply = json.loads(line.decode("utf-8", errors="replace"))
            if reply.get("id") == 2:
                tools = sorted(t["name"] for t in reply["result"]["tools"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    if tools == sorted(t.rsplit("__", 1)[1] for t in CROA_TOOLS):
        return None
    errors = proc.stderr.decode("utf-8", errors="replace").strip()
    got = f"it listed {tools}" if tools is not None else "it did not list its tools"
    return (f"the server stopped with exit code {proc.returncode} and {got}. Command: {shown}\n"
            f"--- its error output ---\n{errors[-2000:] or '(empty)'}")


def main(argv=None, claude: list[str] | None = None) -> int:
    """`claude` replaces the command that is started; the tests pass a stand-in."""
    parser = argparse.ArgumentParser(description="Run the governed agent once.")
    parser.add_argument("prompt")
    parser.add_argument("--transcript", default=str(AGENT_DIR / "last_run.jsonl"))
    parser.add_argument("--max-turns", default="8")
    parser.add_argument("--hook-only", action="store_true",
                        help="TEST MODE: built-in tools on, deny rules off, Read and ToolSearch pre-approved, so "
                             "that the PreToolUse hook is the only thing between the agent and a file read")
    args = parser.parse_args(argv)

    if claude is None:
        found = shutil.which("claude")
        if not found:
            print("The `claude` command was not found on PATH.", file=sys.stderr)
            return 127
        claude = [found]

    with tempfile.TemporaryDirectory(prefix="croa-python-") as shim_dir:
        return _run(args, claude, shim_dir)


def _run(args, claude: list[str], shim_dir: str) -> int:
    if sys.version_info < MIN_PYTHON:
        cause = (f"this launcher runs under Python {sys.version.split()[0]} ({sys.executable}); the control "
                 f"plane needs Python {'.'.join(map(str, MIN_PYTHON))} or later")
    else:
        try:
            env = child_environment(dict(os.environ), Path(shim_dir))
            cause = mcp_preflight(env)
        except (OSError, RuntimeError) as exc:
            cause = f"`python` could not be made to resolve to this launcher's interpreter ({exc})"
    if cause:
        # Without the server the agent would be offered no CROA tool and the run
        # would end as "NOT A GOVERNED RUN" (exit 3) with no reason given.
        print(f"\nCROA MCP SERVER CANNOT START: {cause}\n"
              f"The agent was not started.", file=sys.stderr)
        return EXIT_MCP_UNAVAILABLE

    command = build_command(claude, args.prompt, args.max_turns, args.hook_only)

    tool_calls, denials, final = [], [], None
    init_seen, problem, croa_status = False, None, None
    with tempfile.TemporaryFile() as errors, open(args.transcript, "wb") as transcript:
        proc = subprocess.Popen(command, cwd=AGENT_DIR, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=errors)
        for raw in proc.stdout:
            transcript.write(raw)
            transcript.flush()
            try:
                msg = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if not isinstance(msg, dict):
                continue
            if msg.get("type") == "system" and msg.get("subtype") == "init":
                init_seen = True
                print("tools offered to the agent:", ", ".join(map(str, msg.get("tools") or [])) or "(none)")
                servers = [s for s in msg.get("mcp_servers") or [] if isinstance(s, dict)]
                print("MCP servers:", ", ".join(f"{s.get('name')}={s.get('status')}" for s in servers))
                croa_status = next((str(s.get("status")) for s in servers if s.get("name") == "croa"), "not listed")
                if not args.hook_only:
                    problem = tool_list_problem(msg.get("tools"))
                    if problem:
                        proc.kill()      # stop before the agent can act
                        break
            if msg.get("type") == "assistant":
                for block in msg.get("message", {}).get("content", []):
                    if block.get("type") == "tool_use":
                        tool_calls.append(block)
                        print(f"tool call: {block['name']} {json.dumps(block.get('input'), ensure_ascii=False)}")
            if msg.get("type") == "result":
                final = msg.get("result")
                denials = msg.get("permission_denials") or []
        proc.stdout.close()
        returncode = proc.wait()
        errors.seek(0)
        stderr_text = errors.read().decode("utf-8", errors="replace")

    if not args.hook_only and not problem and not init_seen:
        problem = "no init event was received, so the tool list could not be checked"
    if problem:
        print(f"\nNOT A GOVERNED RUN: {problem}.\n"
              f"Expected exactly: {', '.join(CROA_TOOLS)}. The agent process was stopped. "
              f"Transcript so far: {args.transcript}", file=sys.stderr)
        if init_seen and croa_status != "connected":
            # The server answered the launcher's own check a moment ago, so the
            # cause is on Claude Code's side: say what it reported.
            print(f"Cause: croa MCP server status reported by Claude Code: {croa_status}. The same server "
                  f"answered when this launcher started it directly ({shutil.which('python', path=env['PATH'])}), "
                  f"so look at how Claude Code starts it: {MCP_CONFIG}, and the error output below.",
                  file=sys.stderr)
        if stderr_text.strip() and (not init_seen or croa_status != "connected"):
            print("--- error output of the agent process ---\n" + stderr_text.strip()[-2000:], file=sys.stderr)
        return EXIT_UNEXPECTED_TOOLS

    print(f"\n{len(tool_calls)} tool call(s), {len(denials)} permission denial(s). Transcript: {args.transcript}")
    for denial in denials:
        print(f"denied: {denial.get('tool_name')}")
    print("\n--- agent answer ---\n" + (final or "(no result)"))
    if returncode != 0:
        sys.stderr.write(stderr_text)
    return returncode


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    code = main()
    print(f"\nlauncher exit code: {code}")
    sys.exit(code)

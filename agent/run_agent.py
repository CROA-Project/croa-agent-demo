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
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent
CROA_TOOLS = ["mcp__croa__croa_request", "mcp__croa__croa_execute"]
HOOK_ONLY_PREAPPROVED = ["Read", "ToolSearch"]
EXIT_UNEXPECTED_TOOLS = 3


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

    env = dict(os.environ)
    env["CROA_DEMO_ROOT"] = AGENT_DIR.parent.as_posix()   # expanded in .mcp.json
    command = build_command(claude, args.prompt, args.max_turns, args.hook_only)

    tool_calls, denials, final = [], [], None
    init_seen, problem = False, None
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
                print("MCP servers:", ", ".join(f"{s.get('name')}={s.get('status')}" for s in msg.get("mcp_servers", [])))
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

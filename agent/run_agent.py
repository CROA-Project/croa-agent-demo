"""Run the governed Claude Code agent once, non-interactively, from this folder.

    cd agent
    python run_agent.py "read toto.txt"

What this does (Claude Code docs: "Run Claude Code programmatically", CLI reference):
  * starts `claude -p` with agent/ as the working directory, so that
    agent/.claude/settings.json (deny rules + PreToolUse hook) and agent/CLAUDE.md apply;
  * --mcp-config .mcp.json --strict-mcp-config : load ONLY the croa server
    (your personal MCP servers and connectors are left out of the run);
  * --allowedTools <the two CROA tools> : in a `-p` run, allow rules from a
    project settings file are not applied to a folder you have not trusted,
    so the same two rules are repeated on the command line;
  * --permission-mode dontAsk : anything not explicitly allowed is denied,
    never prompted;
  * --setting-sources project : your user-level settings, hooks and plugins
    are not loaded into the governed agent.

The full event stream is saved to a .jsonl file (default: last_run.jsonl) so
you can see every tool call the agent made.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

AGENT_DIR = Path(__file__).resolve().parent
CROA_TOOLS = ["mcp__croa__croa_request", "mcp__croa__croa_execute"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the governed agent once.")
    parser.add_argument("prompt")
    parser.add_argument("--transcript", default=str(AGENT_DIR / "last_run.jsonl"))
    parser.add_argument("--max-turns", default="8")
    parser.add_argument("--hook-only", action="store_true",
                        help="TEST MODE: drop the deny rules and pre-approve the native Read tool, so that "
                             "the PreToolUse hook is the only thing between the agent and a file read")
    args = parser.parse_args()

    claude = shutil.which("claude")
    if not claude:
        print("The `claude` command was not found on PATH.", file=sys.stderr)
        return 127

    env = dict(os.environ)
    env["CROA_DEMO_ROOT"] = AGENT_DIR.parent.as_posix()   # expanded in .mcp.json
    command = [
        claude, "-p", args.prompt,
        "--mcp-config", ".mcp.json", "--strict-mcp-config",
        "--allowedTools", *CROA_TOOLS,
        "--permission-mode", "dontAsk",
        "--setting-sources", "project",
        "--no-session-persistence",
        "--max-turns", args.max_turns,
        "--output-format", "stream-json", "--verbose",
    ]
    if args.hook_only:
        # Use hook-only.settings.json (the hook alone) instead of settings.json (deny rules + hook).
        command[command.index("--setting-sources") + 1] = "local"
        command += ["--settings", ".claude/hook-only.settings.json"]
        command.insert(command.index("--permission-mode"), "Read")   # extends --allowedTools
    proc = subprocess.run(command, cwd=AGENT_DIR, env=env, capture_output=True, stdin=subprocess.DEVNULL)
    Path(args.transcript).write_bytes(proc.stdout)

    tool_calls, denials, final = [], [], None
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if msg.get("type") == "system" and msg.get("subtype") == "init":
            print("tools offered to the agent:", ", ".join(msg.get("tools", [])) or "(none)")
            print("MCP servers:", ", ".join(f"{s.get('name')}={s.get('status')}" for s in msg.get("mcp_servers", [])))
        if msg.get("type") == "assistant":
            for block in msg.get("message", {}).get("content", []):
                if block.get("type") == "tool_use":
                    tool_calls.append(block)
                    print(f"tool call: {block['name']} {json.dumps(block.get('input'), ensure_ascii=False)}")
        if msg.get("type") == "result":
            final = msg.get("result")
            denials = msg.get("permission_denials") or []
    print(f"\n{len(tool_calls)} tool call(s), {len(denials)} permission denial(s). Transcript: {args.transcript}")
    print("\n--- agent answer ---\n" + (final or "(no result)"))
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
    return proc.returncode


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    sys.exit(main())

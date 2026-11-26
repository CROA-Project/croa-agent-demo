"""PreToolUse guard for the governed agent (Claude Code hook).

Claude Code sends the pending tool call as JSON on stdin. Exit code 0 lets
the call continue to the normal permission rules; exit code 2 blocks it and
shows stderr to the model (Claude Code hooks reference, "Exit code 2").

Only the two CROA tools pass. Everything else - Read, Write, Bash, web tools,
any other MCP server - is blocked with a message pointing back to CROA.
Any error blocks too (fail closed).

[proposed] This hook is a second layer behind the deny rules in
../settings.json. It is NOT part of the CROA control plane and writes nothing
to C5 (spec §4.7: C5 accepts events only from OCP components). Every
decision is appended to guard.log next to this file as plain evidence.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ALLOWED = {"mcp__croa__croa_request", "mcp__croa__croa_execute"}

MESSAGE = (
    "Blocked by the CROA demo guard: the tool '{tool}' is not available to this agent. "
    "The governed system can only be reached through the CROA tools: call "
    "mcp__croa__croa_request (type, target, parameters, context_refs) to ask for permission, "
    "then mcp__croa__croa_execute (ecc_ref, operation) with the reference you received. "
    "If CROA refuses, report the refusal to the user; do not look for another way."
)


def main() -> int:
    tool = "<unknown>"
    try:
        tool = str(json.load(sys.stdin).get("tool_name", "<missing>"))
        decision = "pass" if tool in ALLOWED else "block"
        with open(Path(__file__).with_name("guard.log"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "tool": tool,
                                 "decision": decision}) + "\n")
        if decision == "pass":
            return 0
    except Exception:  # noqa: BLE001 - never let a failure turn into an allow
        pass
    print(MESSAGE.format(tool=tool), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())

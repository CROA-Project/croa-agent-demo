"""Local MCP server (stdio, JSON-RPC 2.0, one JSON message per line).

Exposes exactly two tools: croa_request and croa_execute. Python standard
library only. This is the DM-5 "embedded policy surface" of the spec
(Part IV §23.5.2: the MCP server hosts the Agent Surface and C3/C6).

Run by Claude Code through agent/.mcp.json; not meant to be started by hand.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "croa"

from .agent_surface import AgentSurface  # noqa: E402
from .common import DEFAULT_SUBJECT, LockHeld  # noqa: E402

SERVER_INFO = {"name": "croa", "version": "0.1.0-demo"}

TOOLS = [
    {
        "name": "croa_request",
        "description": (
            "Ask the CROA control plane for permission to perform ONE action on the governed "
            "system. Returns a JSON envelope: outcome PERMIT with result.ecc_ref (a single-use "
            "reference to pass to croa_execute), or a structured refusal (DENY, CONTEXT_FAILURE, "
            "ADMISSION_REJECTED) with a reason_code and a C5 audit reference. A refusal is final "
            "for that request: report it, do not try to work around it."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["type", "target"],
            "properties": {
                "type": {"type": "string",
                         "description": "Action type, e.g. data.read, data.write, data.delete."},
                "target": {"type": "string",
                           "description": "Name of the governed resource, e.g. toto.txt."},
                "parameters": {"type": "object",
                               "description": "Action parameters. {} for data.read and data.delete; "
                                              "{\"content\": \"...\"} for data.write."},
                "context_refs": {"type": "array", "items": {"type": "string"},
                                 "description": "Other governed resources the action refers to (usually [])."},
            },
        },
    },
    {
        "name": "croa_execute",
        "description": (
            "Execute the operation authorized by an ECC reference obtained from croa_request. "
            "The operation must be exactly the one that was permitted. Each reference works once "
            "and expires quickly. Returns the same JSON envelope: outcome EXECUTION_COMPLETED "
            "with result.content, or EXECUTION_BLOCKED with a reason_code."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["ecc_ref", "operation"],
            "properties": {
                "ecc_ref": {"type": "string", "description": "result.ecc_ref from a PERMIT."},
                "operation": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["action_type", "target"],
                    "properties": {
                        "action_type": {"type": "string"},
                        "target": {"type": "string"},
                        "parameters": {"type": "object"},
                    },
                },
            },
        },
    },
]


def handle(surface: AgentSurface, message: dict) -> dict | None:
    method, msg_id = message.get("method"), message.get("id")
    if msg_id is None:
        return None  # notification (e.g. notifications/initialized): no reply

    def ok(result):
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    if method == "initialize":
        version = (message.get("params") or {}).get("protocolVersion", "2024-11-05")
        return ok({"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": SERVER_INFO})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        params = message.get("params") or {}
        name, arguments = params.get("name"), params.get("arguments") or {}
        try:
            if name == "croa_request":
                payload = surface.croa_request(**arguments)
            elif name == "croa_execute":
                payload = surface.croa_execute(**arguments)
            else:
                return {"jsonrpc": "2.0", "id": msg_id,
                        "error": {"code": -32602, "message": f"Unknown tool: {name}"}}
            is_error = False   # a refusal is a governance success, not a tool error
        except LockHeld as exc:
            # Fail closed, and say why: the C5 journal lock is held, so no event
            # can be recorded [spec §5.6 I6]. The operator gets the full path on
            # stderr; the agent gets the file name, the PID and the age.
            print(f"croa: {exc}", file=sys.stderr)
            payload = {"outcome": "FAIL_CLOSED", "request_id": None, "c5_ref": None,
                       "reason_code": "JOURNAL_LOCK_HELD", "alternative": None,
                       "result": {"message": exc.public_message}}
            is_error = True
        except Exception as exc:  # noqa: BLE001
            # Fail closed [spec §5.6 I6: "If the event cannot be durably recorded,
            # the transition MUST NOT proceed"]. No internals are disclosed.
            print(f"croa internal error: {exc!r}", file=sys.stderr)
            payload = {"outcome": "FAIL_CLOSED", "request_id": None, "c5_ref": None,
                       "reason_code": "CONTROL_PLANE_ERROR", "alternative": None, "result": None}
            is_error = True
        return ok({"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                   "isError": is_error})
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    surface = AgentSurface(subject_id=os.environ.get("CROA_SUBJECT_ID", DEFAULT_SUBJECT))
    stdin, stdout = sys.stdin.buffer, sys.stdout.buffer   # bytes: no newline translation on Windows
    for raw in stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            message = json.loads(raw.decode("utf-8"))
        except ValueError:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            reply = handle(surface, message) if isinstance(message, dict) else None
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False).encode("utf-8") + b"\n")
            stdout.flush()


if __name__ == "__main__":
    main()

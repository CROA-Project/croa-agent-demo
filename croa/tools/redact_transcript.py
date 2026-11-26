"""Redact a Claude Code stream-json transcript so that it can be published.

    python croa/tools/redact_transcript.py RAW.jsonl REDACTED.jsonl
    git cat-file blob <commit>:<path> | python croa/tools/redact_transcript.py - REDACTED.jsonl
    python croa/tools/redact_transcript.py --text CONSOLE.txt REDACTED.txt

Standard library only. The rules are an ALLOW-LIST: a field that is not
named below is dropped, so a field added by a later Claude Code version is
removed by default rather than published by accident.

Kept
  every event      type, subtype, timestamp
  system/init      tools, mcp_servers (name and status only), model,
                   permissionMode, claude_code_version
  assistant        parent_tool_use_id; message.role, message.model,
                   message.stop_reason; content blocks: text, thinking
                   (text only, the signature is dropped), tool_use
                   (id, name, input)
  user             parent_tool_use_id; message.role; content blocks: text,
                   tool_result (tool_use_id, is_error, content);
                   tool_result_meta (id, non_execution_kind,
                   permission_decision)
  result           is_error, num_turns, result, permission_denials,
                   terminal_reason, stop_reason

Dropped
  whole events of type rate_limit_event; every other field, which includes
  working directories and other local paths, session, message, request and
  event identifiers, thinking signatures, token usage and costs, credential
  and API key information, and the lists of slash commands, skills,
  plugins, agents and capabilities of the machine that made the run.
  Events of an unknown type are reduced to type, subtype and timestamp.

Rewritten inside every kept string
  * the absolute path of the worktree -> <WORKTREE>. The prefix is taken
    from the transcript itself (parent folder of init.cwd, because the
    agent runs in <worktree>/agent); --worktree overrides it. Backslash,
    doubled-backslash (JSON inside a string), forward-slash and /c/ forms
    are all matched, ignoring case.
  * any other path under a user profile folder -> <HOME>
  * tool call identifiers -> call_01, call_02, ... in order of first
    appearance, so that a tool_result can still be matched to its tool_use.

The script prints counts only, never a removed value.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path, PureWindowsPath, PurePosixPath

INIT_KEYS = ("tools", "model", "permissionMode", "claude_code_version")
RESULT_KEYS = ("is_error", "num_turns", "result", "permission_denials", "terminal_reason", "stop_reason")
TOOL_ID = re.compile(r"\b(?:toolu|srvtoolu|call)_[A-Za-z0-9]{8,}\b")
# A path under a user profile folder: C:\Users\name, C:/Users/name, /c/Users/name, /home/name, /Users/name.
HOME = re.compile(r"(?i)(?:[a-z]:|/[a-z])?(?:\\{1,4}|/)(?:users|home)(?:\\{1,4}|/)[^\\/\"'\s<>|:*?]+")


class Redactor:
    def __init__(self, worktree: str | None):
        self.worktree_patterns = self._worktree_patterns(worktree) if worktree else []
        self.tool_ids: dict[str, str] = {}
        self.counts = {"events_in": 0, "events_out": 0, "events_dropped": 0, "worktree_paths": 0,
                       "home_paths": 0, "tool_id_occurrences": 0}

    @staticmethod
    def _worktree_patterns(worktree: str) -> list[re.Pattern]:
        parts = [p for p in re.split(r"[\\/]+", worktree) if p]
        if not parts:
            return []
        sep = r"(?:\\{1,4}|/)"
        head = ""
        if re.fullmatch(r"[A-Za-z]:", parts[0]):        # C:  ->  also /c (Git Bash form)
            head = "(?:" + re.escape(parts[0]) + "|/" + parts[0][0] + ")"
            parts = parts[1:]
        body = "".join(sep + re.escape(p) for p in parts)
        return [re.compile("(?i)" + head + body + r"(?![A-Za-z0-9_-])")]

    # -- strings ----------------------------------------------------------------
    def _pseudonym(self, match: re.Match) -> str:
        self.counts["tool_id_occurrences"] += 1
        return self.tool_ids.setdefault(match.group(0), f"call_{len(self.tool_ids) + 1:02d}")

    def text(self, value: str) -> str:
        for pattern in self.worktree_patterns:
            value, n = pattern.subn("<WORKTREE>", value)
            self.counts["worktree_paths"] += n
        value, n = HOME.subn("<HOME>", value)
        self.counts["home_paths"] += n
        return TOOL_ID.sub(self._pseudonym, value)

    def deep(self, value):
        """Rewrite every string (keys included) of a kept JSON value."""
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self.deep(v) for v in value]
        if isinstance(value, dict):
            return {self.text(k): self.deep(v) for k, v in value.items()}
        return value

    # -- events -----------------------------------------------------------------
    def block(self, block):
        if not isinstance(block, dict):
            return self.deep(block)
        kind = block.get("type")
        if kind == "text":
            keep = ("type", "text")
        elif kind == "thinking":
            keep = ("type", "thinking")
        elif kind == "tool_use":
            keep = ("type", "id", "name", "input")
        elif kind == "tool_result":
            keep = ("type", "tool_use_id", "is_error", "content")
        else:
            keep = ("type",)
        out = {k: block[k] for k in keep if k in block}
        if kind == "tool_result" and isinstance(out.get("content"), list):
            out["content"] = [self.block(b) for b in out["content"]]
        return self.deep(out)

    def message(self, message, keys):
        if not isinstance(message, dict):
            return None
        out = {k: self.deep(message[k]) for k in keys if k in message}
        content = message.get("content")
        if isinstance(content, list):
            out["content"] = [self.block(b) for b in content]
        elif content is not None:
            out["content"] = self.deep(content)
        return out

    def event(self, event: dict) -> dict | None:
        kind, subtype = event.get("type"), event.get("subtype")
        if kind == "rate_limit_event":
            return None
        out = {k: self.deep(event[k]) for k in ("type", "subtype", "timestamp") if k in event}
        if kind == "system" and subtype == "init":
            for key in INIT_KEYS:
                if key in event:
                    out[key] = self.deep(event[key])
            out["mcp_servers"] = [{"name": self.deep(s.get("name")), "status": self.deep(s.get("status"))}
                                  for s in event.get("mcp_servers", []) if isinstance(s, dict)]
        elif kind == "assistant":
            out["parent_tool_use_id"] = self.deep(event.get("parent_tool_use_id"))
            out["message"] = self.message(event.get("message"), ("role", "model", "stop_reason"))
        elif kind == "user":
            out["parent_tool_use_id"] = self.deep(event.get("parent_tool_use_id"))
            out["message"] = self.message(event.get("message"), ("role",))
            meta = [{k: self.deep(m[k]) for k in ("id", "non_execution_kind", "permission_decision") if k in m}
                    for m in event.get("tool_result_meta") or [] if isinstance(m, dict)]
            if meta:
                out["tool_result_meta"] = meta
        elif kind == "result":
            for key in RESULT_KEYS:
                if key in event:
                    out[key] = self.deep(event[key])
        return out


def detect_worktree(events: list[dict]) -> str | None:
    """The agent runs in <worktree>/agent, so the worktree is the parent of init.cwd."""
    for event in events:
        if event.get("type") == "system" and event.get("subtype") == "init" and isinstance(event.get("cwd"), str):
            cwd = event["cwd"]
            pure = PureWindowsPath(cwd) if ("\\" in cwd or re.match(r"^[A-Za-z]:", cwd)) else PurePosixPath(cwd)
            return str(pure.parent)
    return None


def redact(raw: bytes, worktree: str | None = None) -> tuple[bytes, dict]:
    events, unparsed = [], 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError:
            unparsed += 1          # a line that is not JSON is dropped, never copied
            continue
        if isinstance(value, dict):
            events.append(value)
        else:
            unparsed += 1
    redactor = Redactor(worktree or detect_worktree(events))
    lines = []
    for event in events:
        redactor.counts["events_in"] += 1
        out = redactor.event(event)
        if out is None:
            redactor.counts["events_dropped"] += 1
            continue
        redactor.counts["events_out"] += 1
        lines.append(json.dumps(out, ensure_ascii=False, sort_keys=False))
    counts = dict(redactor.counts, unparsed_lines_dropped=unparsed, distinct_tool_ids=len(redactor.tool_ids),
                  worktree_prefix_known=bool(redactor.worktree_patterns))
    return ("\n".join(lines) + "\n").encode("utf-8"), counts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Redact a Claude Code stream-json transcript.")
    parser.add_argument("source", help="raw transcript, or - for standard input")
    parser.add_argument("destination", help="redacted transcript to write")
    parser.add_argument("--worktree", help="absolute worktree path to replace (default: parent of init.cwd; "
                                           "with --text: the worktree this script is in)")
    parser.add_argument("--text", action="store_true",
                        help="the source is plain text (for example the console output of run_agent.py): "
                             "only the string rewriting is applied, line by line")
    args = parser.parse_args(argv)
    raw = sys.stdin.buffer.read() if args.source == "-" else Path(args.source).read_bytes()
    if args.text:
        redactor = Redactor(args.worktree or str(Path(__file__).resolve().parents[2]))
        lines = [redactor.text(line) for line in raw.decode("utf-8", errors="replace").splitlines()]
        data = ("\n".join(lines) + "\n").encode("utf-8")
        counts = dict(redactor.counts, events_in=len(lines), events_out=len(lines),
                      distinct_tool_ids=len(redactor.tool_ids), worktree_prefix_known=True)
    else:
        data, counts = redact(raw, args.worktree)
    if not counts["worktree_prefix_known"]:
        print("refusing to write: no worktree prefix (no init.cwd in the transcript and no --worktree)",
              file=sys.stderr)
        return 2
    Path(args.destination).parent.mkdir(parents=True, exist_ok=True)
    Path(args.destination).write_bytes(data)      # LF line endings, as stored by Git
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())

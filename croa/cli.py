"""Operator / auditor commands (not available to the governed agent).

    python croa/cli.py init            create state and issue the policy (first run)
    python croa/cli.py policy-issue    C1: sign policy.toml after you edited it
    python croa/cli.py journal         show the C5 journal and verify it
    python croa/cli.py journal --json  dump raw events
    python croa/cli.py verify          verify only (exit code 1 on any problem)

    python croa/cli.py --state-dir DIR verify     work on another state folder
                                       (DIR/c5_journal.jsonl), for example a copy
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "croa"

from . import c1_policy_authority as c1  # noqa: E402
from .c5_audit import AuditStore, verify_journal  # noqa: E402
from .common import Config, Keyring, LockHeld  # noqa: E402


def _detail(e: dict) -> str:
    spec = e.get("event.action_spec") or {}
    parts = []
    if spec:
        parts.append(f"{spec.get('gga.type')} {spec.get('gga.target')}")
    for key in ("event.decision_basis", "event.deny_reason", "event.block_reason", "block_detail",
                "event.rejection_reason", "event.attempted_type", "event.exit_status",
                "event.failure_reason", "event.policy_artifact_id", "event.artifact_action"):
        if key in e and not (key == "event.policy_artifact_id" and e["event.type"] != "POLICY_ARTIFACT_ISSUED"):
            parts.append(f"{key.split('.')[-1]}={e[key]}")
    if "event.ecc_id" in e:
        parts.append("ecc=" + e["event.ecc_id"][7:19] + "…")
    return "  ".join(parts)


def cmd_journal(config: Config, keyring: Keyring, as_json: bool, tail: int | None) -> int:
    events = AuditStore(config, keyring).read_all()
    shown = events[-tail:] if tail else events
    if as_json:
        print(json.dumps(shown, indent=2, ensure_ascii=False))
    else:
        offset = len(events) - len(shown)
        for n, e in enumerate(shown, offset + 1):
            print(f"{n:>3}  {e['event.timestamp']}  {e['event.type']:<22} {e['event.emitter_id']:<12} "
                  f"{(e.get('gar_id') or '-')[:12]:<12}  {_detail(e)}")
    return cmd_verify(config, keyring, quiet=as_json)


def cmd_verify(config: Config, keyring: Keyring, quiet: bool = False) -> int:
    report = verify_journal(config.journal_path, keyring)
    out = sys.stderr if quiet else sys.stdout
    print(f"\nC5 verification: {'VALID' if report['ok'] else 'INVALID'} "
          f"({report['events']} events, hash chain + signatures + PERMIT/ECC/redemption links)", file=out)
    for p in report["problems"]:
        print("  PROBLEM: " + p, file=out)
    for n in report["notes"]:
        print("  note: " + n, file=out)
    print("  (signatures use the public DEMO keys in croa/demo_keys.json)", file=out)
    return 0 if report["ok"] else 1


def main(argv=None) -> int:
    try:  # the journal view uses a non-ASCII ellipsis; Windows consoles may not be UTF-8
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    parser = argparse.ArgumentParser(description="CROA demo - operator and auditor commands")
    parser.add_argument("--state-dir", type=Path, default=None,
                        help="state folder to use instead of croa/state (the journal is DIR/c5_journal.jsonl)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init", help="create state and issue the policy")
    sub.add_parser("policy-issue", help="C1: sign the current policy.toml")
    j = sub.add_parser("journal", help="show and verify the C5 journal")
    j.add_argument("--json", action="store_true")
    j.add_argument("--tail", type=int)
    sub.add_parser("verify", help="verify the C5 journal")
    args = parser.parse_args(argv)

    config = Config(state_dir=args.state_dir.resolve()) if args.state_dir else Config()
    keyring = Keyring(config.keys_path)
    if args.command in ("init", "policy-issue"):
        try:
            result = c1.issue(config, keyring, AuditStore(config, keyring))
        except c1.PolicyError as exc:
            print(f"C1 refused to issue the policy: {exc}", file=sys.stderr)
            return 1
        except LockHeld as exc:
            print(f"Nothing was issued. {exc}", file=sys.stderr)
            return 1
        if result["issued"]:
            print(f"C1 issued {result['artifact']} ({result['digest'][:19]}…), recorded in C5.")
        else:
            print(f"{result['artifact']} is already issued and unchanged.")
        return 0
    if args.command == "journal":
        return cmd_journal(config, keyring, args.json, args.tail)
    return cmd_verify(config, keyring)


if __name__ == "__main__":
    sys.exit(main())

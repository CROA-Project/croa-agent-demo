"""C5 - Audit and Provenance Store (spec Part II §4.7, §4.7.1, I6 §5.6).

An append-only JSON-lines journal. Each event carries the hash of the event
before it (event.chain_hash) and a signature by its emitting component.
"""
from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from .common import Config, FileLock, Keyring, canonical, iso, sha256_ref

GENESIS_HASH = "sha256:" + "0" * 64

# [spec §4.7.1] Closed list of event types.
EVENT_TYPES = {
    "PERMIT", "DENY", "ECC_COMPILED", "EXECUTION_AUTHORIZED", "EXECUTION_BLOCKED",
    "CONTEXT_FAILURE", "TRAJECTORY_ALERT", "ADMISSION_REJECTED", "QUALIFICATION",
    "POLICY_ARTIFACT_ISSUED", "EXECUTION_COMPLETED", "EXECUTION_FAILED", "EFFECT_ATTESTED",
}

# [spec §4.7.1 + spec/schemas/event.schema.json] Type-specific mandatory fields.
_DECISION = ["event.action_spec", "event.policy_artifact_id", "event.invariant_state", "event.decision_basis"]
REQUIRED_BY_TYPE = {
    "PERMIT": ["event.session_id", *_DECISION],
    "DENY": ["event.session_id", *_DECISION, "event.deny_reason"],
    "ECC_COMPILED": ["event.session_id", *_DECISION, "event.ecc_id"],
    "EXECUTION_AUTHORIZED": ["event.session_id", "event.action_spec", "event.ecc_id"],
    "EXECUTION_BLOCKED": ["event.session_id", "event.block_reason"],
    "CONTEXT_FAILURE": ["event.session_id", "event.action_spec"],
    "ADMISSION_REJECTED": ["event.session_id", "event.rejection_reason"],
    "POLICY_ARTIFACT_ISSUED": ["event.policy_artifact_id", "event.artifact_action"],
    "EXECUTION_COMPLETED": ["event.ecc_id", "event.exit_status"],
    "EXECUTION_FAILED": ["event.ecc_id", "event.failure_reason"],
}

# [spec §4.7.1] Closed enumeration of block reasons. AUTHORIZATION_ALREADY_REDEEMED
# comes from §4.8 (the schema README records its absence from §4.7.1 as a defect).
BLOCK_REASONS = {
    "ECC_EXPIRED", "ECC_INTEGRITY_INVALID", "ECC_NOT_FOUND", "ECC_INVARIANT_STALE",
    "ECC_ALREADY_REDEEMED", "AUTHORIZATION_ALREADY_REDEEMED",
}


class IncompleteEvent(Exception):
    """[spec §4.7.1] "An event missing any applicable mandatory field is
    incomplete and MUST be rejected by C5"."""


class AuditStore:
    def __init__(self, config: Config, keyring: Keyring):
        self.config = config
        self.keyring = keyring
        config.ensure_state()
        self.path: Path = config.journal_path
        self._lock = FileLock(config.state_dir / "c5_journal.lock")

    # -- write side ---------------------------------------------------------
    def record(self, event_type: str, emitter: str, subject_id: str, **fields) -> dict:
        """Append one signed, chained event and return it.

        [spec §5.6 I6 / I6.1] The event is flushed and fsync'ed before this
        returns; callers only proceed with the transition afterwards. If the
        write fails an exception propagates and nothing proceeds (fail-deny).
        """
        # [spec §4.7] C5 accepts events only from OCP components and the
        # Agent Surface - never from the governed agent.
        if not self.keyring.knows(emitter):
            raise IncompleteEvent(f"unknown emitter {emitter!r}")
        if event_type not in EVENT_TYPES:
            raise IncompleteEvent(f"unknown event type {event_type!r}")

        event = {
            "event.id": "evt-" + str(uuid.uuid4()),
            "event.type": event_type,
            "event.timestamp": iso(self.config.clock()),
            "event.subject_id": subject_id,
            "event.emitter_id": emitter,
            "event.signer_id": self.keyring.signer_id(emitter),
            "event.signer_epoch": self.keyring.epoch,
            "event.signature_algorithm": self.keyring.algorithm,
        }
        for key, value in fields.items():
            if value is not None:
                # event_x -> "event.x"; names without the prefix are extension
                # fields (the schema allows additional properties).
                name = "event." + key[len("event_"):] if key.startswith("event_") else key
                event[name] = value

        missing = [f for f in REQUIRED_BY_TYPE.get(event_type, []) if f not in event]
        if missing:
            raise IncompleteEvent(f"{event_type} is missing {missing}")
        if event_type == "EXECUTION_BLOCKED" and event["event.block_reason"] not in BLOCK_REASONS:
            raise IncompleteEvent("block_reason outside the closed enumeration")

        with self._lock:
            # [spec §4.7.1] event.chain_hash = hash of the immediately preceding event.
            event["event.chain_hash"] = self._head_hash()
            # [spec §4.10] signed by the originating component.
            # [proposed] the signature covers every field except event.signature.
            event["event.signature"] = self.keyring.sign(emitter, canonical(event))
            line = json.dumps(event, sort_keys=True, ensure_ascii=False)
            with open(self.path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        return event

    def _head_hash(self) -> str:
        events = self.read_all()
        return sha256_ref(canonical(events[-1])) if events else GENESIS_HASH

    # -- read side (auditor) --------------------------------------------------
    def read_all(self) -> list[dict]:
        if not self.path.exists():
            return []
        with open(self.path, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def has_event(self, event_id: str, event_type: str) -> bool:
        return any(e.get("event.id") == event_id and e.get("event.type") == event_type for e in self.read_all())


def verify_journal(path: Path, keyring: Keyring) -> dict:
    """Minimal auditor replay tool (spec Appendix G §G.2.4).

    Checks: (1-3) hash chain from the first event, (extra) every signature,
    (4) each PERMIT has a matching ECC_COMPILED, (5) no ECC was redeemed more
    than once. Returns {"ok": bool, "events": n, "problems": [...], "notes": [...]}.
    """
    problems: list[str] = []
    notes: list[str] = []
    events: list[dict] = []
    if Path(path).exists():
        with open(path, "r", encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    problems.append(f"line {n}: not valid JSON")
                    events.append({})

    previous = GENESIS_HASH
    for n, event in enumerate(events, 1):
        if event.get("event.chain_hash") != previous:
            problems.append(f"event #{n}: chain break (event.chain_hash does not match the preceding event)")
        body = {k: v for k, v in event.items() if k != "event.signature"}
        if not keyring.verify(event.get("event.emitter_id", ""), canonical(body), event.get("event.signature", "")):
            problems.append(f"event #{n}: invalid signature for emitter {event.get('event.emitter_id')!r}")
        previous = sha256_ref(canonical(event))

    compiled = {}  # permit event id -> ecc id
    for e in events:
        if e.get("event.type") == "ECC_COMPILED":
            compiled[e.get("antecedent_permit_event_id")] = e.get("event.ecc_id")
    authorized: dict[str, int] = {}
    for e in events:
        if e.get("event.type") == "EXECUTION_AUTHORIZED":
            authorized[e["event.ecc_id"]] = authorized.get(e["event.ecc_id"], 0) + 1
    for e in events:
        if e.get("event.type") == "PERMIT" and e.get("event.id") not in compiled:
            problems.append(f"PERMIT {e.get('event.id')} has no matching ECC_COMPILED")
    for ecc_id in compiled.values():
        count = authorized.get(ecc_id, 0)
        if count > 1:
            problems.append(f"ECC {ecc_id} has {count} EXECUTION_AUTHORIZED events (single-use violated)")
        elif count == 0:
            notes.append(f"ECC {ecc_id} was compiled but never redeemed")
    for ecc_id in authorized:
        if ecc_id not in compiled.values():
            problems.append(f"EXECUTION_AUTHORIZED for {ecc_id} without ECC_COMPILED")

    return {"ok": not problems, "events": len(events), "problems": problems, "notes": notes}

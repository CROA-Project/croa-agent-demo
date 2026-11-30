"""C1 - Policy Authority (spec Part II §4.3, §4.3.2, TB-2 §6.1).

`issue()` is the only place a policy becomes authoritative; it is run by a
human through `python croa/cli.py policy-issue`. `load_verified()` is what
C2/C3 and the Agent Surface use: it returns the policy only when the file on
disk matches the signature C1 issued AND is the artifact of the latest
POLICY_ARTIFACT_ISSUED event in the C5 journal (no rollback to an older,
validly signed version).
"""
from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass

from .c5_audit import AuditStore
from .common import Config, Keyring, canonical, iso, parse_iso, sha256_ref

ISSUER_SUBJECT = "human:policy-authority-demo"

# [spec §4.3.2] mandatory fields of the base policy artifact (as mapped to
# this file format; the "rule set" is the permit + invariants tables).
MANDATORY = [
    ("artifact", "id"), ("artifact", "version"), ("artifact", "effective_date"),
    ("artifact", "issuer_key_id"), ("scope", "subjects"), ("scope", "target_system"),
    ("scope", "action_types"), ("invariants", "registry_version"),
]


class PolicyError(Exception):
    pass


@dataclass
class Policy:
    data: dict

    @property
    def artifact_ref(self) -> str:
        """[spec §4.4.1] "identifier and version of the C1 policy artifact"."""
        return f"{self.data['artifact']['id']}@v{self.data['artifact']['version']}"

    @property
    def scope(self) -> dict:
        return self.data["scope"]

    @property
    def invariants(self) -> list[dict]:
        return self.data["invariants"].get("registered", [])

    @property
    def invariant_set_version(self) -> str:
        return self.data["invariants"]["registry_version"]

    @property
    def permits(self) -> list[dict]:
        return self.data.get("permit", [])

    @property
    def ecc_ttl_seconds(self) -> int:
        return int(self.data.get("limits", {}).get("ecc_ttl_seconds", 120))

    def action_classes_for(self, subject_id: str) -> set[str]:
        """[spec §4.9.1] union of the action classes of the subject's roles."""
        roles = self.data.get("subjects", {}).get(subject_id, {}).get("roles", [])
        out: set[str] = set()
        for role in roles:
            out.update(self.data.get("roles", {}).get(role, {}).get("action_classes", []))
        return out

    def allowed_parameters(self, action_type: str) -> set[str]:
        return set(self.data.get("parameters", {}).get(action_type, {}).get("allowed", []))


def _read_source(config: Config) -> dict:
    try:
        with open(config.policy_path, "rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"policy file unreadable: {exc}") from exc
    for section, key in MANDATORY:
        # [spec §4.3.2] "A policy artifact missing any mandatory field MUST be rejected".
        if key not in data.get(section, {}):
            raise PolicyError(f"policy is missing mandatory field [{section}].{key}")
    return data


def latest_issued(config: Config, keyring: Keyring) -> dict | None:
    """The last POLICY_ARTIFACT_ISSUED event in the C5 journal, or None.

    [proposed] The journal is the only record of which version is current:
    the signature file proves that C1 signed a policy once, not that it is
    still the one in force. Only events carrying a valid C1 signature count.
    Raises OSError / ValueError if the journal cannot be read (callers fail
    closed). See README "Declared limits" for what this does not cover.
    """
    latest = None
    if config.journal_path.exists():
        with open(config.journal_path, "r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                event = json.loads(line)
                if not isinstance(event, dict) or event.get("event.type") != "POLICY_ARTIFACT_ISSUED":
                    continue
                body = {k: v for k, v in event.items() if k != "event.signature"}
                if event.get("event.emitter_id") == "C1" and keyring.verify(
                        "C1", canonical(body), event.get("event.signature", "")):
                    latest = event
    return latest


def _version_of(artifact_ref: str) -> int:
    return int(str(artifact_ref).rsplit("@v", 1)[1])


def issue(config: Config, keyring: Keyring, audit: AuditStore) -> dict:
    """Sign the current policy.toml and record POLICY_ARTIFACT_ISSUED in C5.

    [spec §4.3] every artifact carries a version and a C1 signature; C1 MUST
    record POLICY_ARTIFACT_ISSUED on issuance or amendment.
    """
    data = _read_source(config)
    digest = sha256_ref(canonical(data))
    previous = None
    if config.policy_signature_path.exists():
        previous = json.loads(config.policy_signature_path.read_text(encoding="utf-8"))

    version = int(data["artifact"]["version"])
    try:
        journaled = latest_issued(config, keyring)
    except (OSError, ValueError) as exc:
        raise PolicyError(f"the C5 journal cannot be read, so the last issued version is unknown: {exc}") from exc
    if previous:
        if previous["policy_digest"] == digest and (journaled is None or journaled.get("policy_digest") == digest):
            return {"issued": False, "reason": "unchanged", "artifact": Policy(data).artifact_ref}
        if previous["policy_digest"] != digest and version <= int(previous["version"]):
            # [spec §4.3.2] versions increase monotonically.
            raise PolicyError(
                f"policy content changed but version {version} is not greater than the last "
                f"issued version {previous['version']}: increase [artifact].version"
            )
    if journaled is not None and journaled.get("policy_digest") != digest:
        # [spec §4.3.2] monotonic versions, measured against what C5 recorded:
        # the signature file can be put back to an older one, the journal entry cannot
        # (short of the truncation limit declared in the README).
        try:
            floor = _version_of(journaled["event.policy_artifact_id"])
        except (KeyError, IndexError, ValueError) as exc:
            raise PolicyError("the last POLICY_ARTIFACT_ISSUED event in C5 has no readable version") from exc
        if version <= floor:
            raise PolicyError(
                f"the C5 journal shows {journaled['event.policy_artifact_id']} as the last issued policy, and "
                f"this file is a different policy with version {version}. If an older policy.toml was restored, "
                f"that is a rollback: set [artifact].version above {floor} and issue again"
            )

    record = {
        "artifact_id": data["artifact"]["id"],
        "version": version,
        "policy_digest": digest,
        "issuer_key_id": keyring.signer_id("C1"),
        "signer_epoch": keyring.epoch,
        "signature_algorithm": keyring.algorithm,
        "issued_at": iso(config.clock()),
    }
    # [spec §4.3.2] "C1's signature over the canonical serialization of all
    # other mandatory fields" - here: over the canonical form of the whole
    # parsed file (so every rule is covered).
    record["signature"] = keyring.sign("C1", canonical(data))
    config.ensure_state()
    policy = Policy(data)
    # [spec §4.3] record first, then make the artifact effective.
    audit.record(
        "POLICY_ARTIFACT_ISSUED", "C1", subject_id=ISSUER_SUBJECT,
        event_policy_artifact_id=policy.artifact_ref,
        event_artifact_action="AMENDED" if previous else "ISSUED",
        policy_digest=digest,
    )
    config.policy_signature_path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    return {"issued": True, "artifact": policy.artifact_ref, "digest": digest}


def load_verified(config: Config, keyring: Keyring) -> tuple[Policy | None, str | None]:
    """Return (policy, None) or (None, reason). Never raises.

    [spec §4.3, TB-2] signature verified before every use; any failure means
    fail-deny, never fail-permit.
    [proposed] The verified artifact must also be the one named by the latest
    POLICY_ARTIFACT_ISSUED event in C5 (same identifier, version and digest).
    """
    try:
        data = _read_source(config)
    except PolicyError:
        return None, "POLICY_ARTIFACT_INVALID"
    try:
        record = json.loads(config.policy_signature_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "POLICY_ARTIFACT_NOT_ISSUED"
    if record.get("policy_digest") != sha256_ref(canonical(data)) or not keyring.verify(
        "C1", canonical(data), record.get("signature", "")
    ):
        # The file was edited without being re-issued by C1 (or was forged).
        return None, "POLICY_ARTIFACT_SIGNATURE_INVALID"
    # Anti-rollback: an older policy.toml restored together with its own, valid,
    # signature file passes every check above. It is not the last artifact C1
    # issued according to C5, so it is refused. An unreadable journal, or one
    # with no issuance event, is refused too (fail-deny).
    try:
        journaled = latest_issued(config, keyring)
    except (OSError, ValueError):
        return None, "POLICY_ARTIFACT_JOURNAL_UNREADABLE"
    if (journaled is None
            or journaled.get("event.policy_artifact_id") != Policy(data).artifact_ref
            or journaled.get("policy_digest") != record["policy_digest"]):
        return None, "POLICY_ARTIFACT_NOT_LATEST_ISSUED"
    now = config.clock()
    try:
        if now < parse_iso(data["artifact"]["effective_date"]):
            return None, "POLICY_ARTIFACT_NOT_YET_EFFECTIVE"
        expiry = data["artifact"].get("expiry_date")
        if expiry and now >= parse_iso(expiry):
            return None, "POLICY_ARTIFACT_EXPIRED"
    except (ValueError, TypeError):
        return None, "POLICY_ARTIFACT_INVALID"
    return Policy(data), None

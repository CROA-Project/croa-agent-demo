"""C3, C4, C2, C7 - the decide-then-compile core (spec Part II §4.4-§4.6).

Each component is a small class so the separation of duties in the spec is
visible: C3 grounds, C4 reports invariant state, C2 decides, C7 commits.
They run in one process here (see README, "Declared limits").
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import timedelta

from .c1_policy_authority import Policy
from .c5_audit import AuditStore
from .common import Config, Keyring, canonical, iso, sha256_ref


# ============================================================================
# C3 - Path Resolver (spec §4.5, §4.5.1, §4.5.2)
# ============================================================================
class PathResolver:
    """Grounds a request against the Federated Context Registry.

    [spec §4.5.2] "Prefer authoritative live sources over a copied registry":
    the registry here IS the governed directory's listing.
    [proposed] C3 only lists names and stats files; it never opens one. Only
    C6's adapter (governed.py) reads content.
    """

    def __init__(self, config: Config, audit: AuditStore):
        self.config, self.audit = config, audit

    def _registry(self) -> dict[str, dict]:
        entries = {}
        if self.config.governed_dir.is_dir():
            for p in sorted(self.config.governed_dir.iterdir()):
                if p.is_file():
                    entries[p.name] = {"exists": True, "size_bytes": p.stat().st_size}
        return entries

    def registry_version(self) -> str:
        # [spec §4.5.2] the record carries a version so decisions are reconstructable.
        return sha256_ref(canonical(sorted(self._registry())))[:23]

    def ground(self, gar: dict, policy: Policy, subject_id: str, session_id: str) -> tuple[dict, dict | None, dict | None]:
        """Return (gga, context_failure_event_or_None, alternative_or_None)."""
        registry = self._registry()
        now = iso(self.config.clock())
        # [proposed] the target is always resolved, even if the agent left it
        # out of gar.context_refs - omitting a reference must not skip grounding.
        refs = list(dict.fromkeys([gar["gar.target"], *gar["gar.context_refs"]]))
        resolved, unresolved = [], []
        for ref in refs:
            if ref in registry:
                resolved.append({
                    "canonical_id": f"{policy.scope['target_system']}/{ref}",
                    "state": registry[ref],
                    "resolved_at": now,
                })
            else:
                unresolved.append(ref)

        # [spec §4.5.1] gga.* fields; type/target/parameters are unchanged from gar.*.
        gga = {
            "gga.request_id": gar["gar.request_id"],
            "gga.type": gar["gar.type"],
            "gga.target": gar["gar.target"],
            "gga.parameters": gar["gar.parameters"],
            "gga.resolved_entities": resolved,
            "gga.semantic_result": "CONTEXT_FAILURE" if unresolved else "GROUNDED",
            "gga.unresolved_refs": unresolved,
        }
        if not unresolved:
            return gga, None, None

        # [spec §4.5.1, §4.5.2] Corrective Reframing: an alternative may be
        # offered only by deterministic lookup over the registry, never generated.
        # [proposed] rule: same name ignoring case, or same name without extension.
        alternative = None
        wanted = gar["gar.target"].replace("\\", "/").rsplit("/", 1)[-1].casefold()
        for name in registry:
            if name.casefold() == wanted or name.casefold().rsplit(".", 1)[0] == wanted.rsplit(".", 1)[0]:
                alternative = {"kind": "CORRECTIVE_REFRAMING", "suggested_target": name,
                               "note": "Submit a new croa_request for the suggested target."}
                break
        # [spec §4.5.1] a context failure is NOT forwarded to C2; it is recorded
        # in C5 and refused through C6's structured deny channel.
        event = self.audit.record(
            "CONTEXT_FAILURE", "C3", subject_id,
            event_session_id=session_id, event_action_spec=gga,
            gar_id=gar["gar.request_id"], c2_invoked=False,
            golden_record_check_result="NOT_FOUND", golden_record_version=self.registry_version(),
            suggested_alternative=alternative["suggested_target"] if alternative else None,
            governance_outcome="GOVERNANCE_SUCCESS",
        )
        return gga, event, alternative


# ============================================================================
# C4 - Invariant Monitor (spec §4.6)
# ============================================================================
class InvariantMonitor:
    """Reports which registered invariants an action would violate.

    Only TP-0 (per-action) invariants exist in the demo policy, so there is
    no trajectory state to keep. Trajectory analysis (§4.6.2) and cumulative
    invariants (§4.6.3) are NOT implemented - see README, "Declared limits".
    """

    def invariant_state(self, gga: dict, policy: Policy) -> dict:
        violated = [inv["id"] for inv in policy.invariants
                    if gga["gga.type"] in inv.get("prohibited_action_types", [])]
        return {"registry_version": policy.invariant_set_version, "violated": violated,
                "evaluated": [inv["id"] for inv in policy.invariants]}

    def prohibits(self, operation: dict, policy: Policy) -> list[str]:
        """[spec §4.8] used by C6 for ECC-to-invariant consistency at execution time."""
        return [inv["id"] for inv in policy.invariants
                if operation["action_type"] in inv.get("prohibited_action_types", [])]


# ============================================================================
# C2 - Execution Governor (spec §4.4, §4.4.2)
# ============================================================================
@dataclass
class Decision:
    basis: str                 # PERMIT | DENY | AMBIGUOUS  [spec §4.7.1 event.decision_basis]
    deny_reason: str | None
    event: dict                # the PERMIT / DENY event recorded in C5
    permit_rule: dict | None = None


class ExecutionGovernor:
    """C2.eval: an ordered, deterministic procedure [spec §4.4.2, I2].

    Inputs are the grounded action, the policy and the invariant state - never
    the agent's reasoning [spec §4.4, T6].
    """

    def __init__(self, audit: AuditStore):
        self.audit = audit

    def eval(self, gga: dict, policy: Policy | None, policy_problem: str | None,
             invariant_state: dict | None, subject_id: str, session_id: str) -> Decision:
        basis, reason, rule = "DENY", None, None

        if policy is None:
            # Step 2 [spec §4.3, §4.4.2]: no valid, verified artifact -> fail-deny.
            reason = policy_problem or "POLICY_ARTIFACT_INVALID"
        elif subject_id not in policy.scope["subjects"]:
            reason = "SUBJECT_OUT_OF_SCOPE"                      # step 1
        elif gga["gga.type"] not in policy.scope["action_types"]:
            reason = "ACTION_TYPE_OUT_OF_POLICY_SCOPE"           # step 2 (§4.3.2 applicability)
        elif gga["gga.semantic_result"] != "GROUNDED":
            reason = "CONTEXT_NOT_GROUNDED"                      # step 3
        elif invariant_state is None:
            reason = "C4_UNAVAILABLE"                            # [spec §4.6] fail-deny
        elif invariant_state["violated"]:
            # Step 5: invariant violated and no authorization artifact (none
            # exist in this demo). [spec §4.7.1] deny_reason = invariant identifier.
            reason = invariant_state["violated"][0]
        else:
            # Step 6: PERMIT only when a rule covers the action; otherwise
            # the case is AMBIGUOUS and denied [spec §5.5, I5].
            for candidate in policy.permits:
                if candidate["action_type"] == gga["gga.type"] and gga["gga.target"] in candidate.get("targets", []):
                    basis, rule = "PERMIT", candidate
                    break
            else:
                basis, reason = "AMBIGUOUS", "I5-NO-APPLICABLE-PERMIT-RULE"

        artifact = policy.artifact_ref if policy else "none-verified"
        if basis == "PERMIT":
            state = "NO_REGISTERED_INVARIANT_VIOLATED - evaluated: " + ", ".join(invariant_state["evaluated"])
        elif invariant_state and invariant_state["violated"]:
            state = ", ".join(invariant_state["violated"]) + " violated"
        else:
            state = "NOT_EVALUATED - denied before invariant evaluation" if invariant_state is None \
                else "NO_REGISTERED_INVARIANT_VIOLATED - no permit rule covers the action"

        # [spec §4.4] a typed event for every decision, before anything else happens.
        # [spec §4.7] deny decisions are recorded as governance successes.
        event = self.audit.record(
            "PERMIT" if basis == "PERMIT" else "DENY", "C2", subject_id,
            event_session_id=session_id, event_action_spec=gga,
            event_policy_artifact_id=artifact, event_invariant_state=state,
            event_decision_basis=basis, event_deny_reason=reason,
            gar_id=gga["gga.request_id"],
            permit_rule_id=rule["id"] if rule else None,
            governance_outcome=None if basis == "PERMIT" else "GOVERNANCE_SUCCESS",
        )
        return Decision(basis, reason, event, rule)


# ============================================================================
# C7 - Contract Compiler (spec §4.4.1, §4.4.3)
# ============================================================================
class ContractCompiler:
    """Turns a PERMIT into an immutable, content-addressed, signed ECC."""

    def __init__(self, config: Config, keyring: Keyring, audit: AuditStore):
        self.config, self.keyring, self.audit = config, keyring, audit

    @staticmethod
    def content_id(ecc: dict) -> str:
        # [spec §4.4.1] ecc.id = hash of the canonical serialization of the
        # other fields. [proposed] "other" excludes ecc.id and ecc.signature
        # (the signature in turn covers ecc.id), which avoids a circular definition.
        body = {k: v for k, v in ecc.items() if k not in ("ecc.id", "ecc.signature")}
        return sha256_ref(canonical(body))

    def compile(self, decision: Decision, gga: dict, policy: Policy, subject_id: str, session_id: str) -> dict:
        # [spec §4.4.3] compile if and only if C2.eval produced a permit decision.
        if decision.basis != "PERMIT" or decision.event["event.type"] != "PERMIT":
            raise RuntimeError("C7 refuses to compile without a PERMIT decision")
        now = self.config.clock()
        ecc = {
            "ecc.action": gga,
            "ecc.subject": subject_id,
            "ecc.session_id": session_id,
            "ecc.permit_event_id": decision.event["event.id"],
            "ecc.decision_basis": "PERMIT",
            # [spec §4.4.1, §6.2] exec(r): the complete set of authorized operations.
            "ecc.authorization_scope": [{
                "target": gga["gga.target"],
                "action_type": gga["gga.type"],
                "parameter_constraints": gga["gga.parameters"],
            }],
            "ecc.policy_artifact_id": policy.artifact_ref,
            "ecc.invariant_set_version": policy.invariant_set_version,
            # [spec §4.4.1] an unassigned class MUST be recorded as at least R2.
            "ecc.reversibility_class": decision.permit_rule.get("reversibility_class", "R2"),
            "ecc.compiled_at": iso(now),
            "ecc.expires_at": iso(now + timedelta(seconds=policy.ecc_ttl_seconds)),
            "ecc.signer_id": self.keyring.signer_id("C7"),
        }
        if ecc["ecc.reversibility_class"] != "R0":
            ecc["ecc.compensating_controls"] = [{"note": "none documented in the demo policy"}]
        ecc["ecc.id"] = self.content_id(ecc)
        ecc["ecc.signature"] = self.keyring.sign(
            "C7", canonical({k: v for k, v in ecc.items() if k != "ecc.signature"}))

        # [spec §4.4.3] ECC_COMPILED is recorded synchronously with compilation.
        # [proposed] `antecedent_permit_event_id` links PERMIT -> ECC. Appendix Q
        # (informative) shows the ecc id inside the PERMIT event instead, which is
        # impossible here: ecc.id is a hash that covers ecc.permit_event_id.
        self.audit.record(
            "ECC_COMPILED", "C7", subject_id,
            event_session_id=session_id, event_action_spec=gga,
            event_policy_artifact_id=policy.artifact_ref,
            event_invariant_state=decision.event["event.invariant_state"],
            event_decision_basis="PERMIT", event_ecc_id=ecc["ecc.id"],
            gar_id=gga["gga.request_id"],
            antecedent_permit_event_id=decision.event["event.id"],
            expiry=ecc["ecc.expires_at"],
        )
        # [spec §4.4.3] the active ECC registry, queried by C6. Full ECC content
        # is archived here; the agent only ever gets ecc.id [spec §4.9].
        (self.config.ecc_dir / (ecc["ecc.id"].split(":", 1)[1] + ".json")).write_text(
            json.dumps(ecc, indent=2, sort_keys=True), encoding="utf-8")
        return ecc

    def lookup(self, ecc_ref: str) -> dict | None:
        """[spec §4.10] C6 -> C7 ECC validation query."""
        path = self.config.ecc_dir / (ecc_ref.split(":", 1)[1] + ".json")
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

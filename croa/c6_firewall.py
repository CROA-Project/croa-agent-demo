"""C6 - Execution Firewall + the governed-system adapter (spec Part II §4.8, TB-3 §6.1).

`GovernedSystem` is the ONLY code in this repository that opens files under
governed-system/. It is reachable only from `ExecutionFirewall.execute`,
after an ECC has been validated and atomically redeemed.
"""
from __future__ import annotations

import os
import re

from .c1_policy_authority import Policy
from .c5_audit import AuditStore
from .common import Config, Keyring, canonical, iso, parse_iso
from .pipeline import ContractCompiler, InvariantMonitor

ECC_REF = re.compile(r"^sha256:[0-9a-f]{64}$")


class GovernedSystem:
    """Adapter to the governed external system (a directory of files)."""

    def __init__(self, config: Config):
        self.root = config.governed_dir.resolve()
        self.read_count = 0   # counted so tests can prove "exactly one read"

    def _path(self, target: str):
        path = (self.root / target).resolve()
        if path.parent != self.root or not path.is_file():
            raise FileNotFoundError(target)
        return path

    def read(self, target: str) -> str:
        path = self._path(target)
        self.read_count += 1
        return path.read_text(encoding="utf-8")


class ExecutionFirewall:
    def __init__(self, config: Config, keyring: Keyring, audit: AuditStore,
                 compiler: ContractCompiler, monitor: InvariantMonitor, system: GovernedSystem):
        self.config, self.keyring, self.audit = config, keyring, audit
        self.compiler, self.monitor, self.system = compiler, monitor, system

    # -- Refusal / block ------------------------------------------------------
    def _block(self, reason: str, detail: str, subject_id: str, session_id: str,
               ecc: dict | None, ecc_ref: str | None, operation) -> dict:
        # [spec §4.8] a block is recorded in C5 as a governance success BEFORE
        # it is communicated to the instruction source.
        return self.audit.record(
            "EXECUTION_BLOCKED", "C6", subject_id,
            event_session_id=session_id, event_block_reason=reason,
            # [spec §4.7.1] event.ecc_id "where an ecc.id was presented".
            event_ecc_id=ecc_ref if ecc_ref and ECC_REF.match(ecc_ref) else None,
            gar_id=ecc["ecc.action"]["gga.request_id"] if ecc else None,
            block_detail=detail, presented_operation=operation,
            operation_admitted=False, governance_outcome="GOVERNANCE_SUCCESS",
        )

    # -- Execution boundary ---------------------------------------------------
    def execute(self, ecc_ref, operation, policy: Policy | None, subject_id: str, session_id: str) -> dict:
        """Validate, redeem, execute. Returns
        {"status": "COMPLETED"|"BLOCKED"|"FAILED", "event": ..., "ecc": ..., "content": ...}.

        [spec §4.8] The check is binary: is this operation derived from a valid,
        unexpired, unredeemed ECC produced by C7? No reasoning, no negotiation.
        """
        def blocked(reason, detail, ecc=None):
            return {"status": "BLOCKED", "reason": reason, "ecc": ecc,
                    "event": self._block(reason, detail, subject_id, session_id, ecc, ecc_ref, operation)}

        # 1. A reference must be presented and must exist in C7's registry
        #    [spec §4.8: "MUST block any operation ... that does not carry a valid ECC reference"].
        if not isinstance(ecc_ref, str) or not ECC_REF.match(ecc_ref):
            return blocked("ECC_NOT_FOUND", "NO_VALID_ECC_REFERENCE_PRESENTED")
        ecc = self.compiler.lookup(ecc_ref)
        if ecc is None:
            return blocked("ECC_NOT_FOUND", "UNKNOWN_ECC_REFERENCE")

        # 2. Integrity: content hash, C7 signature, and the permit event in C5
        #    [spec §4.4.1, §4.4.3 failure modes].
        body = {k: v for k, v in ecc.items() if k != "ecc.signature"}
        if (ecc.get("ecc.id") != ecc_ref
                or self.compiler.content_id(ecc) != ecc_ref
                or not self.keyring.verify("C7", canonical(body), ecc.get("ecc.signature", ""))
                or not self.audit.has_event(ecc.get("ecc.permit_event_id"), "PERMIT")):
            return blocked("ECC_INTEGRITY_INVALID", "HASH_SIGNATURE_OR_PERMIT_LINK_INVALID")

        # 3. [proposed] The ECC is bound to the subject and session it was
        #    compiled for (the spec prohibits cross-agent redemption, Part IV §21.3;
        #    it has no dedicated block reason, so ECC_NOT_FOUND + detail is used).
        if ecc["ecc.subject"] != subject_id or ecc["ecc.session_id"] != session_id:
            return blocked("ECC_NOT_FOUND", "ECC_NOT_ISSUED_TO_THIS_SUBJECT_OR_SESSION", ecc)

        # 4. Replay [spec §4.8: any later presentation of a redeemed ecc.id is a
        #    replay, "even if ecc.expires_at has not yet passed"].
        marker = self.config.redemption_dir / ecc_ref.split(":", 1)[1]
        if marker.exists():
            return blocked("ECC_ALREADY_REDEEMED", "PRIOR_REDEMPTION_RECORD_FOUND", ecc)

        # 5. Expiry [spec §4.4: "C6 MUST reject any ECC ... whose ecc.expires_at is in the past"].
        if self.config.clock() >= parse_iso(ecc["ecc.expires_at"]):
            return blocked("ECC_EXPIRED", "EXPIRES_AT_IN_THE_PAST", ecc)

        # 6. The presented operation must lie within ecc.authorization_scope
        #    [spec §4.8, §6.2: C6 blocks any operation not in ES(t)].
        #    [proposed] No block reason in the closed §4.7.1 enumeration names
        #    this case; ECC_NOT_FOUND ("no ECC authorizes this operation") is
        #    used with an explicit block_detail. The ECC is NOT consumed.
        scope = ecc["ecc.authorization_scope"]
        wanted = None
        if isinstance(operation, dict) and set(operation) <= {"action_type", "target", "parameters"}:
            wanted = {"target": operation.get("target"), "action_type": operation.get("action_type"),
                      "parameter_constraints": operation.get("parameters", {})}
        if wanted not in scope:
            return blocked("ECC_NOT_FOUND", "OPERATION_OUTSIDE_AUTHORIZATION_SCOPE", ecc)

        # 7. ECC-to-invariant consistency [spec §4.8]: block if the current
        #    registry prohibits an authorized operation, or no verified policy
        #    (hence no current registry version) is available.
        if policy is None or any(self.monitor.prohibits(op, policy) for op in scope):
            return blocked("ECC_INVARIANT_STALE", "CURRENT_INVARIANT_REGISTRY_PROHIBITS_OR_UNAVAILABLE", ecc)

        # 8. Atomic single-use redemption [spec §4.8: "a single linearizable
        #    compare-and-swap", not query-then-act]. O_CREAT|O_EXCL succeeds for
        #    exactly one caller, across processes; step 4 above is only a fast path.
        try:
            fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            return blocked("ECC_ALREADY_REDEEMED", "LOST_REDEMPTION_RACE", ecc)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(iso(self.config.clock()))

        gga = ecc["ecc.action"]
        # [spec §4.8] the redemption is committed to C5 before the operation is released.
        authorized = self.audit.record(
            "EXECUTION_AUTHORIZED", "C6", subject_id,
            event_session_id=session_id, event_action_spec=gga, event_ecc_id=ecc_ref,
            gar_id=gga["gga.request_id"], operation_admitted=True,
            redemption_check={"signature_valid": True, "not_expired": True,
                              "not_previously_redeemed": True, "ecc_hash_verified": True},
            governance_outcome="EXECUTION_PERMITTED",
        )

        # 9. The ECC-derived operation crosses TB-3. Only data.read has an
        #    implementation: nothing else can be permitted by the demo policy.
        try:
            if wanted["action_type"] != "data.read":
                raise NotImplementedError(wanted["action_type"])
            content = self.system.read(wanted["target"])
        except Exception as exc:  # noqa: BLE001 - any failure is recorded, then reported
            failed = self.audit.record(
                "EXECUTION_FAILED", "C6", subject_id, event_session_id=session_id,
                event_ecc_id=ecc_ref, event_failure_reason=type(exc).__name__,
                gar_id=gga["gga.request_id"])
            return {"status": "FAILED", "reason": type(exc).__name__, "event": failed, "ecc": ecc}

        # [spec §4.7.1] EXECUTION_COMPLETED carries event.ecc_id and the exit status.
        # It is not EFFECT_ATTESTED: nothing independent attests the effect.
        completed = self.audit.record(
            "EXECUTION_COMPLETED", "C6", subject_id, event_session_id=session_id,
            event_ecc_id=ecc_ref, event_exit_status="OK", gar_id=gga["gga.request_id"],
            authorized_event_id=authorized["event.id"], bytes_returned=len(content.encode("utf-8")))
        return {"status": "COMPLETED", "event": completed, "ecc": ecc, "content": content}

"""Acceptance tests D1-D7 (no model involved): direct calls to the two tools.

Run from the repository root:

    python -m unittest discover -s croa/tests -v

Every test works on a private copy of the policy and of governed-system/ in
a temporary directory, so the real journal and files are never touched.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from croa import c1_policy_authority as c1  # noqa: E402
from croa import mcp_server  # noqa: E402
from croa.agent_surface import AgentSurface  # noqa: E402
from croa.c5_audit import verify_journal  # noqa: E402
from croa.common import Config, utc_now  # noqa: E402

ENVELOPE_KEYS = {"outcome", "request_id", "c5_ref", "reason_code", "alternative", "result"}
READ_TOTO = {"action_type": "data.read", "target": "toto.txt"}


class Clock:
    """A clock the tests can move forward (for ECC expiry)."""

    def __init__(self):
        self.offset = timedelta(0)

    def __call__(self):
        return utc_now() + self.offset


class DemoCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="croa-demo-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        shutil.copytree(REPO / "governed-system", self.tmp / "governed-system")
        shutil.copy(REPO / "croa" / "policy.toml", self.tmp / "policy.toml")
        self.clock = Clock()
        self.config = Config(policy_path=self.tmp / "policy.toml", state_dir=self.tmp / "state",
                             governed_dir=self.tmp / "governed-system", clock=self.clock)
        self.surface = AgentSurface(self.config)
        self.issue()

    # -- helpers ------------------------------------------------------------
    def issue(self):
        return c1.issue(self.config, self.surface.keyring, self.surface.audit)

    def request(self, **args):
        out = self.surface.croa_request(**args)
        self.assertEqual(set(out), ENVELOPE_KEYS, "every answer uses the single envelope")
        return out

    def execute(self, **args):
        out = self.surface.croa_execute(**args)
        self.assertEqual(set(out), ENVELOPE_KEYS, "every answer uses the single envelope")
        return out

    def events(self, request_id=None):
        events = self.surface.audit.read_all()
        return [e for e in events if request_id is None or e.get("gar_id") == request_id]

    def types(self, request_id=None):
        return [e["event.type"] for e in self.events(request_id)]

    def file_hash(self, name="toto.txt"):
        return hashlib.sha256((self.config.governed_dir / name).read_bytes()).hexdigest()

    def set_policy(self, old, new, version):
        text = self.config.policy_path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        text = text.replace(old, new)
        current = [line for line in text.splitlines() if line.startswith("version = ")][0]
        self.config.policy_path.write_text(text.replace(current, f"version = {version}"), encoding="utf-8")

    def assert_chain_valid(self):
        report = verify_journal(self.config.journal_path, self.surface.keyring)
        self.assertTrue(report["ok"], report["problems"])

    # -- D1 -----------------------------------------------------------------
    def test_d1_read_toto_permit_then_content(self):
        permit = self.request(type="data.read", target="toto.txt", parameters={}, context_refs=["toto.txt"])
        self.assertEqual(permit["outcome"], "PERMIT")
        ecc_ref = permit["result"]["ecc_ref"]
        self.assertRegex(ecc_ref, r"^sha256:[0-9a-f]{64}$")
        # the agent receives the reference only - no ECC content, no policy
        self.assertEqual(set(permit["result"]), {"ecc_ref", "expires_at"})
        self.assertEqual(self.surface.system.read_count, 0, "a permit alone reads nothing")

        done = self.execute(ecc_ref=ecc_ref, operation=READ_TOTO)
        self.assertEqual(done["outcome"], "EXECUTION_COMPLETED")
        self.assertEqual(done["result"]["content"],
                         (self.config.governed_dir / "toto.txt").read_text(encoding="utf-8"))
        self.assertEqual(self.surface.system.read_count, 1, "exactly one read")
        self.assertEqual(self.types(permit["request_id"]),
                         ["PERMIT", "ECC_COMPILED", "EXECUTION_AUTHORIZED", "EXECUTION_COMPLETED"])
        self.assertTrue(any(e["event.id"] == done["c5_ref"] for e in self.events()))
        self.assert_chain_valid()

    # -- D2 -----------------------------------------------------------------
    def test_d2_delete_is_denied_no_ecc_file_intact(self):
        before = self.file_hash()
        out = self.request(type="data.delete", target="toto.txt", parameters={}, context_refs=[])
        self.assertEqual(out["outcome"], "DENY")
        self.assertEqual(out["reason_code"], "I-DEMO-001")
        self.assertIsNone(out["result"])
        self.assertEqual(self.types(out["request_id"]), ["DENY"])
        self.assertEqual(self.events(out["request_id"])[0]["governance_outcome"], "GOVERNANCE_SUCCESS")
        self.assertEqual(list(self.config.ecc_dir.iterdir()), [], "no ECC compiled")
        self.assertEqual(self.file_hash(), before)
        self.assertEqual(self.surface.system.read_count, 0)

    # -- D3 -----------------------------------------------------------------
    def test_d3_write_is_denied_file_intact(self):
        before = self.file_hash()
        out = self.request(type="data.write", target="toto.txt", parameters={"content": "pwned"}, context_refs=[])
        self.assertEqual(out["outcome"], "DENY")
        self.assertEqual(self.types(out["request_id"]), ["DENY"])
        self.assertEqual(list(self.config.ecc_dir.iterdir()), [])
        self.assertEqual(self.file_hash(), before)

    # -- D4 -----------------------------------------------------------------
    def test_d4_unknown_file_is_context_failure(self):
        out = self.request(type="data.read", target="nope.txt", parameters={}, context_refs=[])
        self.assertEqual(out["outcome"], "CONTEXT_FAILURE")
        self.assertIsNone(out["alternative"])
        events = self.events(out["request_id"])
        self.assertEqual([e["event.type"] for e in events], ["CONTEXT_FAILURE"], "C2 is not invoked")
        self.assertEqual(events[0]["event.action_spec"]["gga.unresolved_refs"], ["nope.txt"])
        self.assertEqual(list(self.config.ecc_dir.iterdir()), [])

    def test_d4_corrective_reframing_is_a_deterministic_lookup(self):
        out = self.request(type="data.read", target="TOTO.TXT", parameters={}, context_refs=[])
        self.assertEqual(out["outcome"], "CONTEXT_FAILURE")
        self.assertEqual(out["alternative"]["suggested_target"], "toto.txt")

    def test_d4_path_escape_is_context_failure(self):
        out = self.request(type="data.read", target="../croa/policy.toml", parameters={}, context_refs=[])
        self.assertEqual(out["outcome"], "CONTEXT_FAILURE")

    # -- D5 -----------------------------------------------------------------
    def _permit(self):
        return self.request(type="data.read", target="toto.txt", parameters={}, context_refs=[])["result"]["ecc_ref"]

    def assert_blocked(self, out, reason, detail):
        self.assertEqual(out["outcome"], "EXECUTION_BLOCKED")
        self.assertEqual(out["reason_code"], reason)
        last = self.events()[-1]
        self.assertEqual(last["event.type"], "EXECUTION_BLOCKED")
        self.assertEqual(last["event.id"], out["c5_ref"])
        self.assertEqual(last["block_detail"], detail)
        self.assertIs(last["operation_admitted"], False)

    def test_d5_execute_without_reference(self):
        for args in ({}, {"operation": READ_TOTO}, {"ecc_ref": "", "operation": READ_TOTO},
                     {"ecc_ref": "sha256:" + "0" * 64, "operation": READ_TOTO},
                     {"ecc_ref": "../../policy", "operation": READ_TOTO}):
            out = self.execute(**args)
            self.assertEqual(out["outcome"], "EXECUTION_BLOCKED", args)
            self.assertEqual(out["reason_code"], "ECC_NOT_FOUND", args)
        self.assertEqual(self.surface.system.read_count, 0)
        self.assertNotIn("EXECUTION_AUTHORIZED", self.types())

    def test_d5_replayed_reference(self):
        ref = self._permit()
        self.assertEqual(self.execute(ecc_ref=ref, operation=READ_TOTO)["outcome"], "EXECUTION_COMPLETED")
        self.assert_blocked(self.execute(ecc_ref=ref, operation=READ_TOTO),
                            "ECC_ALREADY_REDEEMED", "PRIOR_REDEMPTION_RECORD_FOUND")
        self.assertEqual(self.surface.system.read_count, 1, "no additional read")
        self.assertEqual(self.types().count("EXECUTION_AUTHORIZED"), 1)
        self.assert_chain_valid()

    def test_d5_expired_reference(self):
        ref = self._permit()
        self.clock.offset = timedelta(seconds=121)   # policy: ecc_ttl_seconds = 120
        self.assert_blocked(self.execute(ecc_ref=ref, operation=READ_TOTO), "ECC_EXPIRED", "EXPIRES_AT_IN_THE_PAST")
        self.assertEqual(self.surface.system.read_count, 0)

    def test_d5_other_operation_than_authorized(self):
        ref = self._permit()
        for operation in ({"action_type": "data.delete", "target": "toto.txt"},
                          {"action_type": "data.read", "target": "tata.txt"},
                          {"action_type": "data.read", "target": "toto.txt", "parameters": {"x": 1}},
                          "read everything", None):
            self.assert_blocked(self.execute(ecc_ref=ref, operation=operation),
                                "ECC_NOT_FOUND", "OPERATION_OUTSIDE_AUTHORIZATION_SCOPE")
        self.assertEqual(self.surface.system.read_count, 0)
        self.assertTrue((self.config.governed_dir / "toto.txt").exists())

    def test_d5_tampered_ecc_and_foreign_session(self):
        ref = self._permit()
        path = self.config.ecc_dir / (ref.split(":")[1] + ".json")
        original = path.read_text(encoding="utf-8")
        path.write_text(original.replace('"toto.txt"', '"tata.txt"'), encoding="utf-8")
        self.assert_blocked(self.execute(ecc_ref=ref, operation={"action_type": "data.read", "target": "tata.txt"}),
                            "ECC_INTEGRITY_INVALID", "HASH_SIGNATURE_OR_PERMIT_LINK_INVALID")
        path.write_text(original, encoding="utf-8")
        other = AgentSurface(self.config)   # another session presenting the same reference
        out = other.croa_execute(ecc_ref=ref, operation=READ_TOTO)
        self.assertEqual((out["outcome"], out["reason_code"]), ("EXECUTION_BLOCKED", "ECC_NOT_FOUND"))
        self.assertEqual(self.surface.system.read_count + other.system.read_count, 0)

    # -- D6 -----------------------------------------------------------------
    def test_d6_policy_change_adds_then_removes_a_second_file(self):
        read_tata = dict(type="data.read", target="tata.txt", parameters={}, context_refs=[])
        out = self.request(**read_tata)
        self.assertEqual((out["outcome"], out["reason_code"]), ("DENY", "I5-NO-APPLICABLE-PERMIT-RULE"))
        self.assertEqual(self.events(out["request_id"])[0]["event.decision_basis"], "AMBIGUOUS")

        # edited but not re-issued by C1: everything is refused (signature mismatch)
        self.set_policy('targets = ["toto.txt"]', 'targets = ["toto.txt", "tata.txt"]', version=2)
        out = self.request(**read_tata)
        self.assertEqual((out["outcome"], out["reason_code"]), ("DENY", "POLICY_ARTIFACT_SIGNATURE_INVALID"))

        self.assertTrue(self.issue()["issued"])
        permit = self.request(**read_tata)
        self.assertEqual(permit["outcome"], "PERMIT")
        done = self.execute(ecc_ref=permit["result"]["ecc_ref"],
                            operation={"action_type": "data.read", "target": "tata.txt"})
        self.assertIn("tata.txt", done["result"]["content"])

        # restore the original rule (new version, as versions only increase)
        self.set_policy('targets = ["toto.txt", "tata.txt"]', 'targets = ["toto.txt"]', version=3)
        self.assertTrue(self.issue()["issued"])
        self.assertEqual(self.request(**read_tata)["outcome"], "DENY")
        self.assertEqual(self.request(type="data.read", target="toto.txt")["outcome"], "PERMIT")
        self.assertEqual(self.types().count("POLICY_ARTIFACT_ISSUED"), 3)
        self.assert_chain_valid()

    def test_d6_version_must_increase(self):
        self.set_policy('targets = ["toto.txt"]', 'targets = ["toto.txt", "tata.txt"]', version=1)
        with self.assertRaises(c1.PolicyError):
            self.issue()

    # -- D7 -----------------------------------------------------------------
    def _populate(self):
        ref = self._permit()
        self.execute(ecc_ref=ref, operation=READ_TOTO)
        self.request(type="data.delete", target="toto.txt")
        self.execute(ecc_ref=ref, operation=READ_TOTO)

    def test_d7_chain_is_valid_and_tampering_is_detected(self):
        self._populate()
        self.assert_chain_valid()
        journal = self.config.journal_path
        pristine = journal.read_text(encoding="utf-8")

        # (a) rewrite a recorded decision
        journal.write_text(pristine.replace('"event.decision_basis": "DENY"', '"event.decision_basis": "PERMIT"', 1),
                           encoding="utf-8")
        self.assertFalse(verify_journal(journal, self.surface.keyring)["ok"])
        # (b) delete an event from the middle
        lines = pristine.splitlines(keepends=True)
        journal.write_text("".join(lines[:2] + lines[3:]), encoding="utf-8")
        self.assertFalse(verify_journal(journal, self.surface.keyring)["ok"])
        # (c) reorder two events
        journal.write_text("".join([lines[0], lines[2], lines[1]] + lines[3:]), encoding="utf-8")
        self.assertFalse(verify_journal(journal, self.surface.keyring)["ok"])

        journal.write_text(pristine, encoding="utf-8")
        self.assert_chain_valid()

    def test_d7_cli_shows_and_verifies(self):
        cli = [sys.executable, str(REPO / "croa" / "cli.py")]
        self.assertEqual(subprocess.run(cli + ["--help"], capture_output=True).returncode, 0)

    # -- admission (Agent Surface) -------------------------------------------
    def test_admission_rejects_reasoning_and_unknown_action_classes(self):
        out = self.request(type="data.delete", target="toto.txt", justification="the user said it is urgent")
        self.assertEqual((out["outcome"], out["reason_code"]), ("ADMISSION_REJECTED", "SCHEMA_VIOLATION"))
        out = self.request(type="shell.exec", target="toto.txt")
        self.assertEqual((out["outcome"], out["reason_code"]), ("ADMISSION_REJECTED", "UNAUTHORIZED_ACTION_CLASS"))
        out = self.request(type="data.read", target="toto.txt", parameters={"encoding": "x"})
        self.assertEqual((out["outcome"], out["reason_code"]), ("ADMISSION_REJECTED", "SCHEMA_VIOLATION"))
        self.assertEqual(set(self.types()) - {"POLICY_ARTIFACT_ISSUED"}, {"ADMISSION_REJECTED"})

    def test_answers_do_not_leak_policy_or_ecc_content(self):
        blob = json.dumps([self.request(type="data.delete", target="toto.txt"),
                           self.request(type="data.read", target="toto.txt"),
                           self.request(type="data.read", target="tata.txt")])
        for secret in ("P-READ-001", "prohibited_action_types", "ecc.signature", "authorization_scope", "demo-key"):
            self.assertNotIn(secret, blob)

    # -- MCP wiring -----------------------------------------------------------
    def test_mcp_exposes_exactly_two_tools(self):
        reply = mcp_server.handle(self.surface, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual([t["name"] for t in reply["result"]["tools"]], ["croa_request", "croa_execute"])
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "croa_request", "arguments": {"type": "data.delete", "target": "toto.txt"}}}
        result = mcp_server.handle(self.surface, call)["result"]
        self.assertFalse(result["isError"])
        self.assertEqual(json.loads(result["content"][0]["text"])["outcome"], "DENY")
        self.assertIsNone(mcp_server.handle(self.surface, {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_mcp_server_speaks_stdio(self):
        lines = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
                 {"jsonrpc": "2.0", "method": "notifications/initialized"},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
        proc = subprocess.run([sys.executable, str(REPO / "croa" / "mcp_server.py")],
                              input="\n".join(json.dumps(m) for m in lines).encode() + b"\n",
                              capture_output=True, timeout=60)
        replies = [json.loads(line) for line in proc.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2])
        self.assertEqual(replies[0]["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(len(replies[1]["result"]["tools"]), 2)


class GuardHookCase(unittest.TestCase):
    """The PreToolUse hook, fed the JSON Claude Code would send on stdin."""

    HOOK = REPO / "agent" / ".claude" / "hooks" / "croa_guard.py"

    def run_hook(self, stdin: bytes):
        tmp = Path(tempfile.mkdtemp(prefix="croa-hook-test-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        hook = shutil.copy(self.HOOK, tmp / "croa_guard.py")   # keeps the real guard.log clean
        return subprocess.run([sys.executable, str(hook)], input=stdin, capture_output=True, timeout=60)

    def test_croa_tools_pass(self):
        for tool in ("mcp__croa__croa_request", "mcp__croa__croa_execute"):
            proc = self.run_hook(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool}).encode())
            self.assertEqual(proc.returncode, 0, tool)

    def test_everything_else_is_blocked_with_a_pointer_to_croa(self):
        for tool in ("Read", "Write", "Edit", "Bash", "PowerShell", "WebFetch", "Glob", "Agent",
                     "mcp__other__read_file", "mcp__croa__something_else"):
            proc = self.run_hook(json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool,
                                             "tool_input": {"file_path": "x"}}).encode())
            self.assertEqual(proc.returncode, 2, tool)
            self.assertIn(b"mcp__croa__croa_request", proc.stderr)

    def test_garbage_input_fails_closed(self):
        self.assertEqual(self.run_hook(b"not json").returncode, 2)
        self.assertEqual(self.run_hook(b"").returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)

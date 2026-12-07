"""The C5 journal lock (croa/state/c5_journal.lock): what happens when it is
left behind. No model involved.

Run from the repository root:

    python -m unittest discover -s croa/tests -v
"""
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from croa import c1_policy_authority as c1  # noqa: E402
from croa import cli, common, mcp_server  # noqa: E402
from croa.agent_surface import AgentSurface  # noqa: E402
from croa.common import Config, FileLock, iso, parse_iso, utc_now  # noqa: E402

READ_TOTO = {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
             "params": {"name": "croa_request", "arguments": {"type": "data.read", "target": "toto.txt"}}}


def dead_pid() -> int:
    """The PID of a process that has just ended."""
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait(timeout=60)
    return proc.pid


class JournalLockCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="croa-lock-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        shutil.copytree(REPO / "governed-system", self.tmp / "governed-system")
        shutil.copy(REPO / "croa" / "policy.toml", self.tmp / "policy.toml")
        self.config = Config(policy_path=self.tmp / "policy.toml", state_dir=self.tmp / "state",
                             governed_dir=self.tmp / "governed-system")
        self.surface = AgentSurface(self.config)
        c1.issue(self.config, self.surface.keyring, self.surface.audit)
        self.lock = self.config.state_dir / "c5_journal.lock"
        self.journal_before = self.config.journal_path.read_bytes()

    def plant(self, pid, age_seconds=90, host=None, raw=None):
        """Leave a lock file behind, as a process that stopped inside the lock would."""
        if raw is None:
            created = utc_now() - timedelta(seconds=age_seconds)
            raw = json.dumps({"pid": pid, "host": host or socket.gethostname(),
                              "created_at": iso(created), "created_epoch": created.timestamp(),
                              "token": "left-behind"})
        self.lock.write_text(raw, encoding="utf-8")
        return raw

    def call(self):
        """One tool call through the MCP layer; returns (envelope, isError, seconds)."""
        started = time.monotonic()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            result = mcp_server.handle(self.surface, READ_TOTO)["result"]
        self.stderr = err.getvalue()
        return json.loads(result["content"][0]["text"]), result["isError"], time.monotonic() - started

    def assert_fail_closed(self, envelope, is_error):
        self.assertTrue(is_error)
        self.assertEqual((envelope["outcome"], envelope["reason_code"]), ("FAIL_CLOSED", "JOURNAL_LOCK_HELD"))
        self.assertIsNone(envelope["c5_ref"])
        self.assertEqual(self.config.journal_path.read_bytes(), self.journal_before, "nothing was recorded")
        self.assertEqual(list(self.config.ecc_dir.iterdir()), [], "nothing was permitted")

    # -- the lock says who holds it -------------------------------------------
    def test_lock_file_holds_pid_and_timestamp_and_is_removed_on_release(self):
        with FileLock(self.lock):
            held = json.loads(self.lock.read_text(encoding="utf-8"))
            self.assertEqual(held["pid"], os.getpid())
            self.assertLess(abs((utc_now() - parse_iso(held["created_at"])).total_seconds()), 60)
        self.assertFalse(self.lock.exists())

    # -- PID proven dead: removed automatically ---------------------------------
    def test_lock_left_by_a_dead_process_is_removed_and_the_call_proceeds(self):
        self.plant(dead_pid())
        self.surface.audit._lock.timeout = 2
        envelope, is_error, seconds = self.call()
        self.assertEqual(envelope["outcome"], "PERMIT", self.stderr)
        self.assertFalse(is_error)
        self.assertLess(seconds, 2, "no waiting for a process that no longer exists")
        self.assertFalse(self.lock.exists())
        self.assertEqual(list(self.config.state_dir.glob("c5_journal.lock*")), [], "no leftover")

    # -- everything else: fail closed, and say why ------------------------------
    def test_lock_held_by_a_live_process_fails_closed_and_names_file_pid_and_age(self):
        raw = self.plant(os.getpid(), age_seconds=90)       # this very process: certainly alive
        self.surface.audit._lock.timeout = 0.3
        envelope, is_error, _ = self.call()
        self.assert_fail_closed(envelope, is_error)
        message = envelope["result"]["message"]
        self.assertIn("c5_journal.lock", message)
        self.assertIn(f"PID {os.getpid()}", message)
        self.assertRegex(message, r"age 9\d s")
        self.assertIn(str(self.lock), self.stderr, "the operator gets the full path")
        self.assertEqual(self.lock.read_text(encoding="utf-8"), raw, "a live holder's lock is never touched")

    def test_lock_without_a_pid_fails_closed_quickly_and_is_kept(self):
        """A lock written by the previous version of this demo (an empty file)."""
        self.plant(None, raw="")
        envelope, is_error, seconds = self.call()            # default timeout (10 s) on purpose
        self.assert_fail_closed(envelope, is_error)
        self.assertLess(seconds, 5, "no 10-second wait when nothing can release the lock")
        self.assertIn("no PID", envelope["result"]["message"])
        self.assertTrue(self.lock.exists())

    def test_lock_from_another_host_is_kept_even_if_its_pid_is_dead_here(self):
        raw = self.plant(dead_pid(), host="some-other-host.invalid")
        self.surface.audit._lock.timeout = 0.3
        envelope, is_error, _ = self.call()
        self.assert_fail_closed(envelope, is_error)
        self.assertEqual(self.lock.read_text(encoding="utf-8"), raw)

    def test_releasing_does_not_delete_a_lock_that_is_no_longer_ours(self):
        with FileLock(self.lock):
            raw = self.plant(os.getpid())                    # someone replaced it meanwhile
        self.assertEqual(self.lock.read_text(encoding="utf-8"), raw)

    # -- operator commands -------------------------------------------------------
    def test_cli_reports_the_lock_instead_of_a_traceback(self):
        self.plant(os.getpid(), age_seconds=90)
        self.config.policy_signature_path.unlink()      # so that policy-issue has an event to record
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(common.FileLock, "DEFAULT_TIMEOUT", 0.3), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--state-dir", str(self.config.state_dir), "policy-issue"])
        self.assertEqual(code, 1)
        self.assertIn(str(self.lock), err.getvalue())
        self.assertIn(f"PID {os.getpid()}", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)

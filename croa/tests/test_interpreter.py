"""Which Python the agent's MCP server and hook run under, and what the launcher
says when the MCP server cannot start. No model involved.

agent/.mcp.json and the PreToolUse hook both call the command `python`. Many
macOS and Linux installs only have `python3`. The launcher therefore starts
Claude Code with a PATH on which `python` is the interpreter running the
launcher, and tries the MCP server itself before starting the agent.

Run from the repository root:

    python -m unittest discover -s croa/tests -v
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
PRINT_EXECUTABLE = "import sys; print(sys.executable)"

# A stand-in for `claude`: prints an init event with the tools and the croa status given.
STAND_IN = (
    "import json, sys\n"
    "print(json.dumps({'type': 'system', 'subtype': 'init', 'tools': json.loads(sys.argv[1]),\n"
    "                  'mcp_servers': [{'name': 'croa', 'status': sys.argv[2]}]}), flush=True)\n"
    "print('stand-in: something went wrong with croa', file=sys.stderr)\n"
    "print(json.dumps({'type': 'result', 'subtype': 'success', 'result': 'done',\n"
    "                  'permission_denials': []}), flush=True)\n"
)


def same_file(a, b) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


class InterpreterCase(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(REPO / "agent"))
        self.addCleanup(sys.path.remove, str(REPO / "agent"))
        import run_agent
        self.run_agent = run_agent
        self.tmp = Path(tempfile.mkdtemp(prefix="croa-interp-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        (self.tmp / "stand_in.py").write_text(STAND_IN, encoding="utf-8")

    def launch(self, tools, status="connected"):
        out, err = io.StringIO(), io.StringIO()
        stand_in = [sys.executable, str(self.tmp / "stand_in.py"), json.dumps(tools), status]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.run_agent.main(["a prompt", "--transcript", str(self.tmp / "t.jsonl")], claude=stand_in)
        return code, out.getvalue(), err.getvalue()

    def python_seen_by_children(self, env) -> str:
        found = shutil.which("python", path=env["PATH"])
        self.assertTrue(found, "`python` must resolve on the PATH given to Claude Code")
        proc = subprocess.run([found, "-c", PRINT_EXECUTABLE], capture_output=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.decode().strip()

    # -- `python` is the launcher's interpreter ----------------------------------
    def test_python_resolves_to_the_interpreter_running_the_launcher(self):
        shims = self.tmp / "shims"
        shims.mkdir()
        # a PATH on which nothing else is called python, as on a python3-only machine
        env = self.run_agent.child_environment({"PATH": str(self.tmp / "empty")}, shims)
        self.assertTrue(same_file(self.python_seen_by_children(env), sys.executable))
        self.assertTrue(env["CROA_DEMO_ROOT"])

    @unittest.skipUnless(os.name == "posix", "needs a POSIX system: an interpreter named python3 and a /bin/sh shim")
    def test_python3_only_interpreter_gets_a_python_shim(self):
        only3 = self.tmp / "bin"
        only3.mkdir()
        os.symlink(sys.executable, only3 / "python3")       # as on macOS / Debian: python3, no python
        shims = self.tmp / "shims"
        shims.mkdir()
        with mock.patch.object(sys, "executable", str(only3 / "python3")):
            env = self.run_agent.child_environment({"PATH": str(only3)}, shims)
        self.assertTrue((shims / "python").is_file())
        self.assertTrue(same_file(self.python_seen_by_children(env), sys.executable))

    def test_the_real_mcp_entry_starts_under_that_environment(self):
        shims = self.tmp / "shims"
        shims.mkdir()
        env = self.run_agent.child_environment(dict(os.environ), shims)
        self.assertIsNone(self.run_agent.mcp_preflight(env))

    # -- a clear cause when the MCP server cannot start ------------------------------
    def broken_config(self, command, script_body=None):
        script = self.tmp / "broken_server.py"
        if script_body is not None:
            script.write_text(script_body, encoding="utf-8")
        config = self.tmp / "mcp.json"
        config.write_text(json.dumps({"mcpServers": {"croa": {
            "type": "stdio", "command": command, "args": ["${CROA_TEST_DIR:-nowhere}/broken_server.py"]}}}),
            encoding="utf-8")
        return mock.patch.object(self.run_agent, "MCP_CONFIG", config)

    def test_server_that_crashes_is_reported_with_its_error_and_the_agent_is_not_started(self):
        body = "import sys\nprint('ModuleNotFoundError: no tomllib here', file=sys.stderr)\nsys.exit(1)\n"
        with self.broken_config("python", body), mock.patch.dict(os.environ, {"CROA_TEST_DIR": str(self.tmp)}):
            code, out, err = self.launch(self.run_agent.CROA_TOOLS)
        self.assertEqual(code, self.run_agent.EXIT_MCP_UNAVAILABLE)
        self.assertNotEqual(code, 3)
        self.assertIn("CROA MCP SERVER CANNOT START", err)
        self.assertIn("no tomllib here", err, "the server's own error is shown")
        self.assertIn("broken_server.py", err)
        self.assertIn("exit code 1", err)
        self.assertNotIn("tools offered to the agent", out, "the agent was never started")
        self.assertFalse((self.tmp / "t.jsonl").exists())

    def test_interpreter_that_is_not_found_is_reported_by_name(self):
        with self.broken_config("python-that-does-not-exist"):
            code, _, err = self.launch(self.run_agent.CROA_TOOLS)
        self.assertEqual(code, self.run_agent.EXIT_MCP_UNAVAILABLE)
        self.assertIn("CROA MCP SERVER CANNOT START", err)
        self.assertIn("'python-that-does-not-exist' was not found", err)

    def test_server_refused_by_claude_code_is_named_in_the_exit_3_message(self):
        """The server starts when tried directly, but Claude Code reports it as failed."""
        code, _, err = self.launch([], status="failed")
        self.assertEqual(code, 3)
        self.assertIn("NOT A GOVERNED RUN", err)
        self.assertIn("croa MCP server status reported by Claude Code: failed", err)
        self.assertIn("stand-in: something went wrong with croa", err, "the agent's own error output is shown")


if __name__ == "__main__":
    unittest.main(verbosity=2)

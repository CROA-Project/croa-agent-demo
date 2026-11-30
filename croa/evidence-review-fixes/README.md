# Evidence for three review findings

Test output only, no model involved. Nothing under `croa/evidence/` was changed.

Machine: Windows 11, Python 3.14.0. Command for every run, from the repository root:

```sh
python -m unittest discover -s croa/tests -v
```

(the per-finding files add `-k test_d6`, `-k test_journal_lock`, or `-k test_interpreter -k LauncherCase`).

| File | What it is | Status |
|---|---|---|
| `01_red_on_6e4d8be.txt` | Full suite with the new tests added and the code of commit `6e4d8be` unchanged: 6 failures, 7 errors, all in the new tests; the 28 earlier tests pass | observed |
| `02_finding1_rollback_green.txt` | `test_d6_*` after the fix for finding 1 | observed |
| `03_finding2_journal_lock_green.txt` | `test_journal_lock` after the fix for finding 2 | observed |
| `04_finding3_interpreter_green.txt` | `test_interpreter` and the launcher tests after the fix for finding 3 | observed |
| `05_full_suite.txt` | Full suite on the final tree: 42 tests, 41 pass, 1 skipped | observed |

## Read these with the following in mind

- **Redaction.** Local paths, the user name and the host name were replaced by `<REPO>`, `<TEMP>`,
  `<HOME>` and `<HOST>`. Nothing else was edited.
- **Two tests were adjusted after the red run.** `test_d6_rollback`: the lines after the failing
  assertion (how C1 answers a re-issue of the rolled-back file, and the recovery) were changed; the
  assertion that fails in `01_red_on_6e4d8be.txt`, a `PERMIT` for a rolled-back policy, is unchanged.
  `test_cli_reports_the_lock_instead_of_a_traceback`: one line was added so that `policy-issue` has
  something to record. Neither final version was re-run against `6e4d8be`: **not run**. For the second,
  failing there is expected by construction (it patches `FileLock.DEFAULT_TIMEOUT`, which `6e4d8be` does
  not have): hypothesis, not observed.
- **Why the new tests error rather than fail in places.** Seven of them call functions or attributes
  that do not exist at `6e4d8be` (`child_environment`, `mcp_preflight`, `MCP_CONFIG`, `DEFAULT_TIMEOUT`)
  or read a lock file that was empty there. The behavioural failures are the other six.
- **macOS and Linux: not run.** `test_python3_only_interpreter_gets_a_python_shim` covers the shim used
  when the interpreter is called `python3`. It needs a POSIX system and shows as `skipped` in every
  file here. The POSIX branch of the dead-PID check (`os.kill(pid, 0)`) was not run either.
- **No real agent run.** `agent/run_agent.py` was only run against a stand-in for `claude`. That
  Claude Code resolves `python` for the MCP server and the hook through the `PATH` it is started with
  is a hypothesis: the launcher's own start-up check exercises that `PATH`, Claude Code itself was not observed.

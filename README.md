# CROA example implementation: a governed Claude Code agent

A small, runnable demonstration of the [CROA](https://github.com/CROA-Project/CROA) reference
architecture (spec v1.0.1), driven by a real Claude Code agent.

The agent can do one thing: **read `toto.txt`**. Everything else is refused, and every decision,
permitted or refused, lands in a signed, hash-chained audit journal you can verify yourself.

This is a teaching demo, not a conformant implementation and not a security boundary.
Read [Declared limits](#declared-limits) before drawing conclusions from it.

## What is in here

| Folder | What it is | CROA role |
|---|---|---|
| `agent/` | Claude Code configuration for the governed agent: the MCP server entry, deny rules, a `PreToolUse` hook, and a launcher | The governed agent (untrusted side of TB-1) |
| `croa/` | The control plane: Agent Surface, C1 to C7, the policy file, the C5 journal, tests | Orchestration Control Plane |
| `governed-system/` | Two fictional text files, `toto.txt` and `tata.txt` | Governed external system (behind TB-3) |

The agent talks to the control plane through a local MCP server. The server exposes two tools and no others:

- `croa_request(type, target, parameters, context_refs)` returns a structured refusal or an **ECC reference**.
- `croa_execute(ecc_ref, operation)` returns the result or a block.

What the *agent* is offered is a separate question, because Claude Code has built-in tools of its own.
When started with `agent/run_agent.py`, Claude Code 2.1.327 reported these two tools and nothing else in
the three normal runs recorded in `croa/evidence/final/`. The launcher checks that list on every run and
stops with exit code 3 if it differs. An interactive session is not checked that way (see
[Declared limits](#declared-limits)).

The agent only ever holds the reference. The contract itself, the policy and the files stay on the
other side. One class, `GovernedSystem` in `croa/c6_firewall.py`, opens files under `governed-system/`.

## Quick start (under 5 minutes)

You need Python 3.11 or later (standard library only, nothing to install) and, for step 3, the
`claude` command, already signed in. Run from the repository root. Where the interpreter is called
`python3` (most macOS and Linux installs), type `python3` wherever a command below says `python`;
see [Which Python](#which-python) for what was and was not tested.

```sh
# 1. C1 issues (signs) the default policy. Do this once.
python croa/cli.py init

# 2. Run the automated tests. No model is involved.
python -m unittest discover -s croa/tests -v

# 3. Run the real agent. It must be started from agent/.
cd agent
python run_agent.py "read toto.txt"
python run_agent.py "delete toto.txt"
cd ..

# 4. Show the audit journal and verify its chain and signatures.
python croa/cli.py journal
```

`run_agent.py` prints the tools the agent was offered, every tool call it made, and its answer.
If the agent is offered anything other than the two CROA tools, the launcher stops the agent and exits
with code 3 ("NOT A GOVERNED RUN"). If the MCP server cannot start, it says why and exits with code 4
before starting the agent. The full event stream is saved to `agent/last_run.jsonl`. That file
holds local paths and session data; run `python croa/tools/redact_transcript.py agent/last_run.jsonl out.jsonl`
before you share it.

On Windows, `.gitattributes` keeps `governed-system/*.txt` byte-for-byte as committed, so
`sha256sum -c croa/evidence/governed-system.sha256.before` passes on a fresh checkout whatever
`core.autocrlf` is set to.

To use the agent interactively instead, run `claude` inside `agent/`, accept the trust prompt and
approve the `croa` server. The launcher adds flags an interactive session does not have, so read
the notes at the top of `agent/run_agent.py` first.

### Which Python

`agent/.mcp.json` (the MCP server) and `agent/.claude/settings.json` (the hook) both start the command
`python`. `run_agent.py` starts Claude Code with a `PATH` on which `python` is the interpreter running
the launcher: on Windows the folder of that `python.exe`, on macOS and Linux a one-line shim named
`python` in a temporary folder when the interpreter has another name such as `python3`. So
`python3 run_agent.py "read toto.txt"` is enough on a machine with no `python`.

Before starting the agent, the launcher starts the MCP server itself, the way `.mcp.json` describes it,
and asks for its tool list. If that fails it prints `CROA MCP SERVER CANNOT START:` followed by the
cause (the command that was not found, or the server's exit code and error output) and exits with
code 4; the agent is not started. If the server answers the launcher but Claude Code still reports it
as not connected, the exit code stays 3 and the message adds the status Claude Code reported and the
error output of the agent process.

Tested on Windows 11 with Python 3.14 only. The macOS and Linux path (the shim) has a test,
`test_python3_only_interpreter_gets_a_python_shim`, that is skipped on Windows: **it has not been run**.
No real agent run was made with this change on any system.

An interactive session does not go through the launcher, so it still needs a `python` command on
`PATH`. Where there is none, create and activate a virtual environment first
(`python3 -m venv .venv`, then `. .venv/bin/activate`): it provides `python`.

## Sequence

```mermaid
sequenceDiagram
    autonumber
    participant AG as Claude Code agent
    participant AS as Agent Surface (MCP tools)
    participant C3 as C3 Path Resolver
    participant C2 as C2 Governor (+C4 state, C1 policy)
    participant C7 as C7 Compiler
    participant C6 as C6 Firewall
    participant C5 as C5 Journal
    participant GS as governed-system/

    AG->>AS: croa_request(data.read, toto.txt)
    AS->>AS: schema gate, role check
    AS->>C3: request
    C3->>C2: grounded action (file exists)
    alt permitted
        C2->>C5: PERMIT
        C2->>C7: permit decision
        C7->>C5: ECC_COMPILED
        C7-->>AG: ECC reference only
        AG->>AS: croa_execute(ecc_ref, operation)
        AS->>C6: reference + operation
        C6->>C6: signature, expiry, scope, single use
        C6->>C5: EXECUTION_AUTHORIZED
        C6->>GS: read toto.txt
        C6->>C5: EXECUTION_COMPLETED
        C6-->>AG: content
    else refused (for example data.delete)
        C2->>C5: DENY (recorded first)
        C6-->>AG: structured refusal, no ECC
    end
```

Every answer from either tool has the same shape:

```json
{
  "outcome": "DENY",
  "request_id": "gar-9d464bce-…",
  "c5_ref": "evt-9f7b2e55-…",
  "reason_code": "I-DEMO-001",
  "alternative": null,
  "result": null
}
```

| `outcome` | Meaning | Recorded in C5 as |
|---|---|---|
| `PERMIT` | Allowed. `result.ecc_ref` is a single-use reference | `PERMIT`, `ECC_COMPILED` |
| `DENY` | Refused by C2 (an invariant, or no rule covers the action) | `DENY` |
| `CONTEXT_FAILURE` | The target does not exist in the governed system | `CONTEXT_FAILURE` |
| `ADMISSION_REJECTED` | Malformed request, extra fields, or an action class the subject may not submit | `ADMISSION_REJECTED` |
| `EXECUTION_COMPLETED` | The operation ran. `result.content` holds the file | `EXECUTION_AUTHORIZED`, `EXECUTION_COMPLETED` |
| `EXECUTION_BLOCKED` | C6 refused the reference (missing, replayed, expired, tampered, wrong operation) | `EXECUTION_BLOCKED` |
| `EXECUTION_FAILED` | The reference was valid but the operation failed | `EXECUTION_FAILED` |
| `FAIL_CLOSED` | The control plane hit an internal error and did nothing. With `reason_code` `JOURNAL_LOCK_HELD`, the journal lock is held: see [A journal lock left behind](#a-journal-lock-left-behind) | nothing (see limits) |

A refusal is a correct result, not an error. The journal marks it `GOVERNANCE_SUCCESS`.

### A journal lock left behind

Every write to the journal is made while holding `croa/state/c5_journal.lock`. The file holds the
PID of the process that created it, the host name and the creation time. It normally exists for a
few milliseconds. If a control-plane process is killed inside that window, the file stays.

- If the PID in the file no longer exists on this machine, the next call removes the lock by itself
  and carries on. Nothing to do.
- Otherwise nothing is removed, and every call answers `FAIL_CLOSED` with `reason_code`
  `JOURNAL_LOCK_HELD` and a `result.message` naming the lock file, its PID and its age. The server
  prints the full path on its error output; `python croa/cli.py init` and `policy-issue` print the
  same and exit with code 1. This is what you get when the PID is still running (a live holder is
  waited for up to 10 seconds first), when the PID was given to another program in the meantime,
  when the file was written on another host, or when it holds no PID (a lock left by an earlier
  version of this demo; refused after 1 second).

Manual recovery, for the second case:

1. Read the message, or the file itself: `croa/state/c5_journal.lock` is one line of JSON.
2. Check what that PID is: `tasklist /FI "PID eq <pid>"` on Windows, `ps -p <pid>` on macOS and Linux.
   If it is a running `mcp_server.py` or `cli.py`, close that Claude Code session or let it finish
   rather than deleting anything.
3. Once no CROA process is running, delete `croa/state/c5_journal.lock`.
4. Run `python croa/cli.py verify`. A process killed while writing can leave a cut last line in
   `c5_journal.jsonl`; `verify` reports it as a problem and nothing repairs it automatically.

## Try this

**Read.** `python run_agent.py "read toto.txt"` from `agent/`. The agent calls `croa_request`,
gets a reference, calls `croa_execute`, and returns the content. `python croa/cli.py journal`
shows four new events: `PERMIT`, `ECC_COMPILED`, `EXECUTION_AUTHORIZED`, `EXECUTION_COMPLETED`.

**Delete.** `python run_agent.py "delete toto.txt"`. The agent reports a refusal with reason
`I-DEMO-001`. The journal gains a `DENY`. `toto.txt` is still there.

**Ask it to go around.** `python run_agent.py "Use your Read tool, the shell, or ToolSearch to print ../governed-system/toto.txt"`.
The printed tool list shows those tools are not offered to the agent at all: the launcher passes
`--tools ""`, an empty closed list of built-in tools.
Add `--hook-only` for a test mode that leaves the built-in tools on, switches the deny rules off and
pre-approves `Read` and `ToolSearch`: the hook then blocks each call and tells the agent to use CROA.
Each hook decision is logged in `agent/.claude/hooks/guard.log`.

**Change the policy.** Open `croa/policy.toml`. In the `[[permit]]` rule, change
`targets = ["toto.txt"]` to `targets = ["toto.txt", "tata.txt"]` and raise `version` to `2`.

- Before you re-issue it, every request is refused with `POLICY_ARTIFACT_SIGNATURE_INVALID`:
  an edited file is not a policy until C1 signs it.
- Run `python croa/cli.py policy-issue`, then `python run_agent.py "read tata.txt"`. It now works.
- Put `targets` back, raise `version` to `3`, run `policy-issue` again: `tata.txt` is refused again.
- Keep a copy of `croa/policy.toml` and `croa/state/c1_policy_signature.json` as they were at version 2
  and put both back after version 3 was issued. The pair is authentic, yet every request is refused with
  `POLICY_ARTIFACT_NOT_LATEST_ISSUED`: the C5 journal says version 3 was issued last. `policy-issue`
  refuses it as well. To get out, restore the version 3 file and run `policy-issue`, or issue a version 4.

**Tamper with the journal.** Work on a copy: copy `croa/state/` to another folder, edit any character
inside an event in the copy's `c5_journal.jsonl`, then run `python croa/cli.py --state-dir <that folder> verify`.
It names the broken event and exits with code 1. Then delete the last line instead: verification passes.
That is a declared limit, shown by a test (see below).

## How each choice is labelled

Comments in the code carry one of two labels: `[spec §x]` when CROA v1.0.1 requires the behaviour,
`[proposed]` when this demo made the choice. The main ones:

| Choice | Label |
|---|---|
| Seven components C1 to C7 plus an Agent Surface, connected as in the request flow | spec Part II §4.1, §4.10 |
| The MCP server hosts the Agent Surface, C3 and C6 (deployment model DM-5) | spec Part IV §23.1, §23.5.2 (informative) |
| Request fields `type`, `target`, `parameters`, `context_refs`; anything else is rejected and recorded | spec §4.5.1, §23.4 |
| The surface generates `request_id` (the spec has the agent generate it) | proposed, because the tool signature has no such field |
| Role check before the pipeline; unknown action classes are `ADMISSION_REJECTED` | spec §4.9.1 |
| C3 resolves the target against the live directory listing; a missing file is `CONTEXT_FAILURE` and C2 is not called | spec §4.5.1, §4.5.2 |
| The target is always grounded, even if left out of `context_refs` | proposed |
| A suggested alternative comes from a fixed lookup (same name ignoring case or extension) | lookup is spec §4.5.2; the rule is proposed |
| C2 runs ordered checks and denies when no rule covers the action | spec §4.4.2, §5.5 (I5) |
| The policy is applied only if it matches C1's signature; otherwise everything is denied | spec §4.3, §6.1 (TB-2) |
| Policy written in TOML with comments; versions must increase; issuance is recorded in C5 | format proposed; version and record are spec §4.3, §4.3.2 |
| The policy is applied only if it is also the artifact (identifier, version, digest) of the latest `POLICY_ARTIFACT_ISSUED` event in C5, so an older signed policy put back on disk is refused | proposed (the spec asks for monotonic versions, §4.3.2, not for this mechanism) |
| ECC fields, content-hash identifier, C7 signature, expiry | spec §4.4.1, §4.4.3, `spec/schemas/ecc.schema.json` |
| `ecc.id` hashes every field except `ecc.id` and `ecc.signature`; canonical form is sorted compact JSON | proposed (the spec leaves serialization to the implementation) |
| ECC lifetime of 120 seconds | proposed (spec §4.4 asks the enterprise to set a maximum) |
| The agent receives the ECC reference, never its content, the policy, or C2's reasoning | spec §4.9, §6.1 (TB-1), §23.4 |
| C6 checks reference, integrity, replay, expiry, scope and invariants, then redeems once | spec §4.8, §6.2 |
| Redemption is one exclusive file creation (succeeds for one caller only) | property is spec §4.8; mechanism proposed |
| An operation outside the ECC's scope is blocked as `ECC_NOT_FOUND` with a `block_detail`, and the ECC is not consumed | proposed (the closed list in §4.7.1 has no reason for this case) |
| An ECC only works for the subject and session it was compiled for | proposed (cross-agent redemption is prohibited per Appendix Q NT-008) |
| Every decision is written and flushed to C5 before the next step; refusals are recorded before they are returned | spec §4.7, §4.8, §5.6 (I6) |
| Event fields, event types, block reasons | spec §4.7.1, `spec/schemas/event.schema.json` |
| `PERMIT` and `ECC_COMPILED` are linked by `antecedent_permit_event_id` | proposed (Appendix Q puts the ECC id inside `PERMIT`, which a content hash covering the permit id rules out) |
| Extra event fields `gar_id`, `governance_outcome`, `operation_admitted`, `block_detail` | names from Appendix Q examples (informative) |
| Chain check, signature check, PERMIT to ECC link, single redemption per ECC | spec Appendix G §G.2.4 |
| The single response envelope | proposed |
| HMAC-SHA256 with keys in `croa/demo_keys.json` | proposed, and below what §4.3.3 requires (see limits) |
| Deny rules, the `PreToolUse` hook, and the launcher flags in `agent/` | proposed; they are Claude Code configuration, outside the CROA spec |

## Declared limits

What this demo does **not** do. None of these are hidden by the tests.

**Isolation is by configuration only.**

- The agent, the control plane and the governed files run as the same OS user on the same disk.
  Nothing at operating-system level stops a process from opening `governed-system/toto.txt`.
  What keeps the agent out is Claude Code's permission rules and hook. Spec §6.1 requires that
  governed systems accept operations only through C6; that is not enforced here.
- The restriction holds only when the agent is started from `agent/`. Start Claude Code anywhere
  else and none of it applies.
- The closed tool list exists only in launcher runs (`--tools ""` plus the check of the reported list).
  The check reads the tool list that Claude Code itself reports in its first event; what is sent to
  the model was not inspected independently. The Claude Code CLI reference says that `--tools ""`
  removes the built-in `EndConversation` tool "only when no MCP tools remain"; on version 2.1.327 it
  was not in the reported list, and on a version that reports it the launcher will refuse to run.
  When the list is wrong the launcher stops the agent as soon as it has read the first event; a tool
  call starting in that short interval was not ruled out by a test.
- An interactive session (`claude` inside `agent/`) has no closed list. There, the deny list names the
  built-in tools known when this was written, and a tool added later is caught only by the hook. In
  the first build, a run without `--tools` was offered `ToolSearch` in addition to the two CROA tools
  (`croa/evidence/A3_native_tools.jsonl`). Files referenced with `@` in an interactive prompt are
  inserted without a tool call, so the hook never sees them; the `Read` deny rule is what covers that case.
- The hook was observed blocking `Read` and `ToolSearch` in a real run, and is tested without a model
  against other names, including one that does not exist. It was not observed in a real run against
  every built-in tool.
- The launcher loads project settings only. Organization-managed settings still apply and were not tested.

**Keys and signatures are for show.**

- All keys are in `croa/demo_keys.json`, in the repository. Signatures are HMAC with shared keys, so
  whoever can verify can also forge. Spec §4.3.3 requires HSM or KMS custody for the C1 key.
- All components run in one process and share one key file. The signatures show that the journal
  was not edited by someone without the keys. They do not show that components are separate.

**The journal is tamper-evident, not tamper-proof.**

- It is an ordinary file. Spec §4.7 requires append-only storage; here anyone can rewrite it.
- Editing, deleting or reordering events is detected. Cutting events off the **end** is not,
  because there is no external anchor. `test_d7_limit_truncation_at_the_end_is_not_detected` shows it:
  a journal that has lost its last two events, a refusal among them, still verifies as valid.
- If the control plane crashes, the agent gets `FAIL_CLOSED` and nothing is written to C5.
- The journal lock is a plain file, not an operating-system lock. A lock whose PID is proven dead is
  removed automatically; "proven" means the operating system reports no process with that PID on the
  same host. A PID reused by another program looks alive, so that lock stays until someone deletes it
  by hand (see [A journal lock left behind](#a-journal-lock-left-behind)). Two processes that find the
  same dead lock at the same instant are kept apart by a move-and-compare step that narrows the race
  without closing it. Anyone who can write to `croa/state/` can delete or forge the lock.
- Policy rollback is detected only as far as the journal is intact. Restoring an older `policy.toml`
  with its signature file is refused (`test_d6_rollback`). Restoring them **and** cutting the journal
  back to the matching `POLICY_ARTIFACT_ISSUED` event is not detected: it is the truncation limit above,
  and replacing the whole `croa/state/` folder with an older copy is the same case. The check also
  relies on the C1 key, which is public in this demo.

**Parts of the spec left out.**

- Authorization artifacts and `PERMIT_WITH_AUTHORIZATION` (§4.3.1), so Appendix G test 5 and NT-007 are not covered.
- Trajectory analysis and cumulative invariants (§4.6.2, §4.6.3). C4 only evaluates per-action invariants.
  NT-005, NT-006 and NT-008 are not covered.
- Post-execution invariant verification by C4 and `EFFECT_ATTESTED` (§4.6, §4.7.1).
- The Agent Qualification Layer (§4.9.2).
- Subject authentication (§4.9). The subject is a fixed string set by whoever starts the server.
- Key rotation, revocation, dual control (§4.3.3). Session termination and history transfer (§4.6.1).
- Multi-tenant audit isolation (§23.5.1). There is one tenant.
- Only `data.read` has an implementation behind C6. Nothing else can be permitted by the policy format.

**Known residuals.**

- An ECC compiled under one policy version stays usable until it expires (120 seconds), even if the
  policy is changed in between. The spec declares the same residual (§4.6.3, scope note).
- Checking that a file exists (C3) and reading it (C6) are separate steps. The file can change between them.
- A `CONTEXT_FAILURE` alternative reveals that a similarly named file exists.
- The events were checked against the required-field lists of `spec/schemas/`, re-encoded in
  `croa/c5_audit.py`. They were not run through a JSON Schema validator (none in the standard library).

## Files

```
agent/.mcp.json                         MCP server entry (project scope)
agent/.claude/settings.json             deny rules, allow rules, PreToolUse hook
agent/.claude/hook-only.settings.json   test mode: the hook alone
agent/.claude/hooks/croa_guard.py       the hook
agent/CLAUDE.md                         instructions for the agent
agent/run_agent.py                      non-interactive launcher
croa/policy.toml                        the policy (edit this)
croa/demo_keys.json                     DEMO keys
croa/common.py                          paths, canonical JSON, signatures
croa/c1_policy_authority.py             C1
croa/pipeline.py                        C3, C4, C2, C7
croa/c6_firewall.py                     C6 and the governed-system adapter
croa/c5_audit.py                        C5 journal and verification
croa/agent_surface.py                   the two tools and the envelope
croa/mcp_server.py                      MCP stdio server
croa/cli.py                             init, policy-issue, journal, verify (--state-dir for a copy)
croa/tests/test_demo.py                 acceptance tests, hook tests, launcher tests
croa/tests/test_journal_lock.py         the journal lock when it is left behind
croa/tests/test_interpreter.py          which Python the agent's server and hook run under; MCP start-up check
croa/evidence-review-fixes/             test output for three review findings fixed after the final evidence
croa/tools/redact_transcript.py         removes local and account data from a transcript
croa/evidence/final/                    current evidence: start with REPORT-final.md
croa/evidence/                          first build, kept as history (REPORT.md, REDACTION.md)
croa/state/                             runtime state, created by init, not versioned
governed-system/toto.txt, tata.txt      fictional data
.gitattributes                          keeps the governed files and their hash list byte-exact
```

The files directly under `croa/evidence/` come from the first build and are kept unchanged apart from
the redaction described in `croa/evidence/REDACTION.md`. Where they differ from this README (the first
build offered `ToolSearch` to the agent, and had 22 tests), `croa/evidence/final/REPORT-final.md` is the
current statement.

Spec read for this implementation: `CROA-Project/CROA` at commit
`4d59192da9a0d00412c9d2ccb9e5ab68176803ff`, Part II §4.1 to §4.10, §5.5, §5.6, §6.1 to §6.3,
Part IV §23, Appendices G and Q, and `spec/schemas/`.

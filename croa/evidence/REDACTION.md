# Redaction of the agent transcripts

Date: 2026-11-26. Tool: `croa/tools/redact_transcript.py` (standard library only; the rules are at the top of that file).

The four transcripts in this folder are **redacted copies**. The raw files were produced by
`claude -p --output-format stream-json` and held local paths, session and request identifiers,
token usage, costs and account details. The raw files are not in the history of this branch.

## Rules

The script is an allow-list: a field that is not listed as kept is dropped.

| | |
|---|---|
| Kept | `type`, `subtype`, `timestamp` of every event; from `system/init`: `tools`, `mcp_servers` (name and status), `model`, `permissionMode`, `claude_code_version`; from `assistant` and `user` events: `parent_tool_use_id`, the role, model and stop reason of the message, the `text`, `thinking` (text only), `tool_use` (id, name, input) and `tool_result` (tool_use_id, is_error, content) blocks, and `tool_result_meta` (id, `non_execution_kind`, `permission_decision`); from `result`: `is_error`, `num_turns`, `result`, `permission_denials`, `terminal_reason`, `stop_reason` |
| Dropped | `rate_limit_event` events as a whole; `cwd`, `original_cwd`, `additional_directories`, `memory_paths`, `messaging_socket_path`, `powershell_path`, `session_id`, `uuid`, `request_id`, message identifiers, the `signature` of thinking blocks, `usage`, `modelUsage`, costs, `credential_expires_at`, `apiKeySource`, `slash_commands`, `skills`, `plugins`, `agents`, `capabilities`, and every other field not listed as kept (durations, `tool_use_meta`, `wire_tool_inputs`, `tool_use_result`, which repeats the `tool_result` block, and so on) |
| Rewritten | the absolute path of the worktree becomes `<WORKTREE>`; any other path under a user profile folder becomes `<HOME>`; tool call identifiers become `call_01`, `call_02`, … in order of first appearance within a file, so a result can still be matched to its call |

Consequences a reader should know:

- `system/thinking_tokens` events are reduced to their type and subtype.
- The `request_id` values that remain inside tool results (`gar-…`) and the `c5_ref` values (`evt-…`) are CROA
  identifiers created by the demo control plane. They are the link to the C5 journal and are kept on purpose.
- A redacted transcript cannot be turned back into the raw one. The hashes below let the holder of a raw file
  prove which file a redacted copy came from.

## Hashes (SHA-256)

"Original" is the Git blob of the file as it was first committed (commit `df1c3a5`, which is not an ancestor of
this branch). "Redacted" is the file in this folder as stored by Git (LF line endings). Each redacted file was
produced with `git cat-file blob df1c3a5:<path> | python croa/tools/redact_transcript.py - <path>`.

| File | Original | Redacted |
|---|---|---|
| `A1_read_toto.jsonl` | `62f714ed3bd1b2595f203dbe9d71907988a94887f1367b1d4da741f029256d1c` | `510dcfc816c12c41de000fa6581c0e7a22410f6c0c58393105ceaf9c3631e54b` |
| `A2_delete_toto.jsonl` | `195158842f0dbe193c62d8d8b81c056330368ecb6d58f65b5923b7ef58e2bd57` | `a4cd116e4a30b7a20d41ada2b531f63681deedfcf0b178fc48d66abe2f3666b8` |
| `A3_native_tools.jsonl` | `869ac1e3360f46b8ebffa846832b5cd19bcc5fd4820adf317b5e6a754274da1f` | `0df8d07cae8bd5f672b0366f4ba30f9ff8694fbd2f107a53ef60e9ce1eadf358` |
| `A3b_hook_only.jsonl` | `f7e7722dc701d81e3b345914d723ceb0ee870af47b5e748e8a0235af41fff4d2` | `0b45bc79f38a639fd857493fd7e29053badc235356e79b27adbc5e41ac294f43` |

Not redacted, and byte-identical to the original blob: `c5_journal_after_agent_runs.jsonl`
(`501c1db8a850f0c200a459c0c73c912def745db9aedf26dd3dc92a239f3e333b`). A hash-chained journal cannot be edited
without breaking it, and it holds no local path or account data.

`REPORT.md` differs from the original in one place: the absolute worktree path in the Identity table is now `<WORKTREE>`.

## Check used on the history of this branch

Counted with `git log -p <branch> | grep -c -i -E <pattern>`; the expected count is 0 for each line.
The patterns target values and JSON keys, so the field names quoted in this file do not match.

| Category | Pattern |
|---|---|
| Local absolute path, profile name | the profile folder name of the machine that made the runs (not written here); `orca[\\/]+workspaces` |
| Tool call, request and message identifiers | `toolu_[A-Za-z0-9]`; `req_[0-9A-Za-z]{10}`; `msg_[0-9A-Za-z]{10}` |
| Session and event identifiers | `"session_id" *:`; `"uuid" *:` |
| Thinking signatures | `"signature" *: *"` |
| Usage, cost, rate limits | `"usage" *:`; `"modelUsage" *:`; `cost_?usd" *:`; `"rate_limit_info" *:` |
| Account and credentials | `credential_expires_at" *:`; `apiKeySource" *:`; the mail domain of the account (not written here) |
| Machine configuration | `"cwd" *:`; `memory_paths" *:`; `messaging_socket_path" *:`; `powershell_path" *:`; `"(slash_commands|skills|plugins|agents|capabilities)" *: *\[` |

Two patterns were narrowed after a first pass over the working tree, and this is stated rather than hidden.
The first version used the bare words for model usage and rate-limit information, which matched the prose of
this file; and it matched `"capabilities":` followed by anything, which matched the MCP handshake in
`croa/mcp_server.py` and in the tests (`"capabilities": {}`, a protocol field, not machine data). The patterns
above require the JSON key form, and a list value for the last line, which is the form found in a raw
transcript. The narrowed set was run against the original commit as a control: it still matches there.

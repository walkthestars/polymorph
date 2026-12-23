# Driving Polymorph from an orchestrator

Polymorph is the execution substrate; the harness (Claude Code, Codex, Cursor,
any MCP/CLI client) holds the conversation and the intent. The contract is one
driven goal per invocation, machine-readable events, tamper-evident ledgers,
and an honest exit code.

## 0. MCP server (preferred)

`polymorph mcp` speaks MCP over stdio and exposes **three** tools: `drive`,
`synthesize_invariants`, and `recheck_certificate`.

```json
{"mcpServers":{"polymorph":{"command":"polymorph","args":["mcp","--allow-repo","/path/to/repo"]}}}
```

Server flags:
- `--allow-repo <DIR>` (repeatable, default `[cwd]`) — rejects unlisted repos.
- `--no-verify-cmds` — disables caller-supplied `verify_cmds`.

`drive` marshals arguments through a `0o600` RAII `--drive-spec-file` JSON file
(no child `argv` leaks; leading-`-` strings are safe) and acquires an exclusive
cross-process `fs2` lock on `<repo>/.polymorph/drive.lock` (exit `3` when busy).

`drive` tool input:
- `goal` (required), `artifact_files` (required, 1–32 paths or globs)
- `criteria`, `verify_cmds` (≤ 8), `diff_base` (`--diff`)
- `workdir` (alias `repo`, validated against `--allow-repo`)
- `isolated_worktree` (`--worktree-repo` detached temporary worktree)
- `mode` (`act`), `max_rounds` (1–5, default 3), `timeout_secs` (30–7200, default 3600)
- Per-call overrides: `lsp_error_gate`, `reviewer_tools`, `proof_request`, `edit_format`, `protect_tests`

The result is the same event list as `--events-json` plus `exit_code`, `passed`,
and `rounds_used`/`rounds_max`. Success is exit `0` and a `finished` `PASSED`
event; every other outcome returns the findings with `isError`.

Proof tools (see [PROOF.md](PROOF.md)):
- **`synthesize_invariants`**: supports `ais-core` (`smtlib2`), `rust` (`verus`),
  and `c` (`cbmc`), accepts `property_kind: "refinement"` (classified as
  `expressiveness_ceiling` / `needs_human: true`), and returns full
  re-checkable `certificate_doc` by default (`include_full_certificate: true`).
- **`recheck_certificate`**: independently re-verifies `ais-cert-v1` or
  `ais-cert-v2` certificates against supplied source files.

## 1. Install and configure

Prebuilt binaries for macOS, Linux, and Windows (`polymorph-watch` is distributed as a separate installer and archive on the GitHub Releases page):

```bash
# macOS / Linux
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/walkthestars/polymorph/releases/latest/download/polymorph-swe-installer.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://github.com/walkthestars/polymorph/releases/latest/download/polymorph-swe-installer.ps1 | iex
```

From source:

```bash
cargo build --release
```

Inspect active configuration and run a zero-token preflight:

```bash
polymorph config show
polymorph doctor --offline
```

For local Ollama setup, see [OLLAMA-QUICKSTART.md](OLLAMA-QUICKSTART.md).

## 2. Paste this into the orchestrator

```text
You have the `polymorph` CLI. You do not edit project files yourself.

For each atomic change:
1. Write one sentence of goal, name every file to grade, and list falsifiable
   acceptance criteria plus one shell verify command.
2. Run:
   polymorph review drive --goal "<goal>" --artifact-file <path> \
     --criteria "<criteria>" --tools --verify-cmd "<cmd>" \
     --events-json .polymorph/events.json --ledger .polymorph/ledger.jsonl \
     --receipt-out .polymorph/receipt.json --max-rounds 3
3. Success is BOTH: exit code 0 AND the events array contains
   {"type":"finished","verdict":"PASSED"} (a budget event follows it).
   Nothing else counts.
4. On exit 1, read every `finding` in the events file. Fix the premise, the
   criteria, or the artifact list, then run ONCE more. After a second halt,
   stop and report the findings to me.
5. On exit 3, another drive holds `.polymorph/drive.lock`; wait rather than
   racing it. On exit 4, an unrecovered rollback journal exists; ask before
   running `polymorph rollback recover` or `discard`.
6. Never claim a change landed without the exit 0 + PASSED pair. Never use
   --on-fail keep unless I ask.
```

## 3. Invocations

```bash
# one artifact, executor may edit and run, full audit outputs
polymorph review drive --goal "…" --artifact-file src/lib.rs --criteria "…" \
  --tools --verify-cmd "cargo test" \
  --events-json events.json --ledger ledger.jsonl \
  --receipt-out receipt.json --sarif-out results.sarif \
  --attest-out attestation.dsse.json --max-rounds 3

# detached temporary worktree (removed at end; nothing merged back)
polymorph review drive --goal "…" --diff --worktree-repo . --tools --verify-cmd "cargo test"

# drive spec JSON file (0o600 RAII file used by MCP)
polymorph review drive --drive-spec-file /tmp/spec.json

# multi-backend proof gate (ais-core/z3, rust/verus, c/cbmc)
polymorph review drive --goal "keep invariant proved" --artifact-file src/lib.rs \
  --proof-request request.json --tools --verify-cmd "cargo test" --events-json events.json

# plan DAG with honest exit code and ledger output
polymorph review plan-drive --plan PLAN.md --out PLAN.updated.md \
  --checkpoint .polymorph/plan-checkpoint.json \
  --events-json .polymorph/plan-events.json --ledger .polymorph/ledger.jsonl
```

## 4. Events (`--events-json`) & Hash-Chained Ledger (`ledger-v1`)

`--events-json` writes an atomic JSON array per run (creating parent
directories and flushing an `interrupted` terminal event on `Ctrl-C`).

| `type` | Keys | Orchestrator action |
|---|---|---|
| `round_started` | `round`, `max_rounds` | Progress only. |
| `verdict` | `round`, `passed`, `summary`; optional `invalid`, `parse_error`, `synthesized`, `reviewer_tools` | `passed:false` = findings follow. `invalid` = unparseable reply; treat as fail. |
| `finding` | `location`, `message` | Blocking or advisory finding to address. |
| `halted` | `reason`; optional `rollback` | Terminal failure. Tree rolled back by default. |
| `finished` | `verdict` | Terminal. `PASSED` is the only success value. |
| `budget` | `rounds_used`, `rounds_max`, `tools_used`, `tools_max`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `tokens_estimated`, `estimated_cost_micros`, `estimated_cost_usd_display`, `cost_source`, `by_role` | Token and integer-microdollar cost record (`Some(0)` with `local_zero` for Ollama; `null` for unpriced cloud models). |
| `proof_round` | `round`, `verdict`, `class`, `solver_ms`, `certificate_digest` | Present with `--proof-request`: per-invocation progress. |
| `proof` | `verdict`, `class`, `certificate_digest`, `summary`, `certificate_source_present` | Last proof-gate result. Non-`proved` vetoes `Pass`. |

### `ledger-v1` (`--ledger <PATH>`)

Append-only newline-delimited JSONL (`0o600` on Unix, `fsync` per line). Each
record carries `schema_version: "ledger-v1"`, monotonic `seq`, `run_id`,
`timestamp_utc`, `prev_hash` (genesis `sha256:0000...0000`), `event`, and
`event_hash` (SHA-256 over canonical sorted-key JSON). Verify offline with:

```bash
polymorph ledger verify ledger.jsonl [--pubkey pub.pem] [--attest attestation.dsse.json] [--json]
```

### `receipt-v1` (`--receipt-out <PATH>`)

Written atomically with `schema_version: "receipt-v1"`, `run_id`,
`timestamp_utc`, `polymorph_version`, `repo_head_sha`, `goal_sha256`,
`artifacts[{path, pre_sha256, post_sha256}]`, `verdict`, `rounds_used`,
`verify_cmds`, `lsp_errors`, `proof{verdict, trust_tier, backend,
certificate_digest}`, `rollback_executed`, `usage`, `estimated_cost_micros`,
`estimated_cost_usd_display`, `models_used`, and `ledger_head_hash`.

## 5. Exit codes

| Code | Meaning | Trust |
|---|---|---|
| `0` | `review drive`: `finished PASSED`. `plan-drive`: all DAG tasks completed (unless `--allow-partial-exit-zero`). `ledger verify`: intact. | success |
| `1` | Halted/escalated, failed/blocked `plan-drive` task, tampered ledger, `doctor` failure, non-`proved` proof verdict. | failure |
| `2` | CLI parse error (clap), `--strict-config` violation, or `ledger verify` I/O/CLI error. | failure |
| `3` | Cross-process `<repo>/.polymorph/drive.lock` busy. | retry later |
| `4` | Unrecovered `.polymorph/active-rollback/` crash journal present. | operator recovery required |
| `130` | Interrupted (`Ctrl-C`; flushes atomic `interrupted` event). | failure |

## 6. Spend guard

- One goal per drive; `--max-rounds 3` caps reviewer→fixer rounds.
- `--max-tool-rounds` caps tool iterations per fix turn (default 30).
- `--verify-cmd` is the cheapest quality signal; pass the narrowest command
  that proves the goal.
- Archive `receipt-v1` and `ledger.jsonl` for integer-microdollar spend
  reconciliation (local Ollama reports `0` with `cost_source: "local_zero"`;
  unpriced cloud models report `null`, never fabricated `$0`).

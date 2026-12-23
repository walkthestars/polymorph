# Polymorph CLI Reference

`polymorph` is a substrate binary: it executes verified drives, manages trust
and rollback state, audits ledgers, and exposes machine seams. Running it with
no subcommand prints the command surface and exits `0`.

---

## Global options

| Flag | Default | Description |
|------|---------|-------------|
| `--db <PATH>` | `./.polymorph/sessions.db` | SQLite session database path |
| `--debug` | `false` | Force `options.debug = true` (highest non-policy precedence) |
| `--trust-repo-config` | `false` | Treat `./.polymorph/config.toml` as trusted for this invocation (`TrustedByCliFlag`), still subject to conjunctive `LayeredGate` and policy ceilings |
| `--no-project-config` | `false` | Ignore `./.polymorph/config.toml` completely |
| `--strict-config` | `false` | Treat any stripped untrusted key in `./.polymorph/config.toml` as fatal (exit code `2`) instead of warning and stripping |
| `--offline` | `false` | Enforce `network_egress = "localhost_only"`: `.no_proxy()`, no HTTP redirects, strict loopback URLs, and hard-deny `update-catalog` and web tools/schemes |
| `--completions <SHELL>` | — | Emit shell completions (`bash`, `zsh`, `fish`, `powershell`, `elvish`) to stdout and exit |
| `-V`, `--version` | — | Print version and exit |
| `-h`, `--help` | — | Print help and exit |

---

## 1. MCP server (`polymorph mcp`)

Speaks MCP over stdio and exposes three tools: `drive`, `synthesize_invariants`,
and `recheck_certificate` (see [PROOF.md](PROOF.md)). Stdout carries the
protocol; nothing else is printed.

```bash
polymorph mcp [--allow-repo <DIR>]... [--no-verify-cmds]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--allow-repo <DIR>` | `[cwd]` | Repeatable allowlist of repository roots accepted by `drive`; unlisted paths are rejected |
| `--no-verify-cmds` | `false` | Disable caller-supplied `verify_cmds` on incoming `drive` requests |

Client configuration:

```json
{"mcpServers":{"polymorph":{"command":"polymorph","args":["mcp"]}}}
```

`drive` tool input:

| Field | Required | Description |
|-------|----------|-------------|
| `goal` | yes | One-sentence goal (marshaled via `0o600` RAII `--drive-spec-file`; leading `-` safe) |
| `artifact_files` | yes | 1–32 paths or globs; the first is passed as `--artifact-file`, the rest as `--artifact-files` |
| `criteria` | no | Acceptance criteria (leading `-` safe) |
| `verify_cmds` | no | Up to 8 shell commands (rejected when `--no-verify-cmds` is set) |
| `diff_base` | no | Maps to `--diff <BASE>` |
| `workdir` / `repo` | no | Working directory for the drive; validated against `--allow-repo` |
| `isolated_worktree` | no | Maps to `--worktree-repo` (detached temporary worktree) |
| `mode` | no | `act` only; plan files use `review plan-drive` |
| `max_rounds` | no | 1–5, default 3 |
| `timeout_secs` | no | 30–7,200, default 3,600 |
| `lsp_error_gate` | no | Per-call override for `--lsp-error-gate` |
| `reviewer_tools` | no | Per-call override for `--reviewer-tools` |
| `proof_request` | no | Per-call override for `--proof-request` |
| `edit_format` | no | Per-call override (`auto`, `hashline`, `str_replace`) |
| `protect_tests` | no | Per-call override for `--protect-tests` |

The server acquires the cross-process advisory exclusive lock on
`<repo>/.polymorph/drive.lock` (exit `3` when busy), runs one drive at a time
with `--tools --on-fail rollback`, and marshals arguments through a `0o600`
RAII `--drive-spec-file`. The result is `{exit_code, passed, rounds_used,
rounds_max, events, stderr_tail}`; `passed` is true only for exit `0` plus a
`finished` event with verdict `PASSED`.

---

## 2. Trust store & rollback recovery (`polymorph trust`, `polymorph rollback`)

### `polymorph trust`

Manages the hash-pinned repository trust store at
`~/.config/polymorph/trusted-repos.toml` (`0o600` on Unix). Any single-byte
edit to `./.polymorph/config.toml` invalidates its trust record and demotes
the repository to `untrusted`.

```bash
polymorph trust add [<DIR>] [--yes]
polymorph trust list [--json]
polymorph trust revoke [<DIR>]
```

### `polymorph rollback`

Recovers or discards an unrecovered crash journal under
`.polymorph/active-rollback/<run_id>/`. While an active journal is present,
subsequent drives refuse to start with exit code `4`.

```bash
polymorph rollback recover [--repo <DIR>]
polymorph rollback discard [--repo <DIR>]
```

---

## 3. Onboarding & preflight (`polymorph init`, `polymorph doctor`)

### `polymorph init`

Idempotently writes or merges client MCP/hook configs, local Ollama provider
settings (`num_ctx = 32768`, `temperature = 0.2`, `edit_format = "auto"`), an
optional `Modelfile.polymorph`, and language preset hints. See
[OLLAMA-QUICKSTART.md](OLLAMA-QUICKSTART.md).

```bash
polymorph init \
  [--client <claude,cursor,codex,ollama>] \
  [--ollama-url <URL>] \
  [--model <MODEL>] \
  [--preset <python|ts|rust|cpp-cmake|generic>] \
  [--scope <project|user>] \
  [--dry-run] \
  [--yes]
```

`--dry-run` prints the planned diff and writes nothing.

### `polymorph doctor`

Read-only, zero-token preflight returning `doctor-v1` JSON with `--json`. Exits
`0` on pass/warn, `1` on check failure, `2` on usage error.

```bash
polymorph doctor [--json] [--offline] [--check-ollama] [--repo <DIR>]
```

Checks emitted in order:
1. `config.trust` — project config trust state and stripped untrusted keys
2. `config.offline` — loopback-only endpoints and `[web]` disabled under `--offline`
3. `provider.ollama` — `/api/tags` availability, `/api/show` `num_ctx` ceiling / VRAM advisory, `/v1` low-context and tool-count warnings
4. `catalog.offline` — embedded catalog loaded
5. `tools.git` — `git --version` and worktree health
6. `lsp.readiness` — configured LSP binaries on `PATH`, `compile_commands.json` warning for `clangd`, `.venv/bin` / `node_modules/.bin` warnings
7. `verify.cmds` — `PATH` availability and watch-mode command warnings (`vitest` without `run`, `jest --watch`, `npm run dev`)
8. `proof.backends` — `z3`, `cvc5`, `verus` + pinned `rustc` toolchain, and `cbmc`

---

## 4. Ledger verification, traces & reports (`ledger`, `trace`, `report`)

### `polymorph ledger verify`

Offline verification of append-only hash-chained `ledger-v1` JSONL files and
optional Ed25519 DSSE / in-toto attestations:

```bash
polymorph ledger verify <FILE> [--pubkey <ED25519_PUB>] [--attest <DSSE_FILE>] [--json]
```

Checks JSON validity, monotonic `seq`, `prev_hash` linkage from genesis
(`sha256:0000...0000`), canonical sorted-key `event_hash`, and optional DSSE
Ed25519 signature plus `ledger_head_hash` match. Exit codes: `0` intact, `1`
tampered/invalid, `2` I/O or CLI error.

### `polymorph trace export`

Renders an offline, single-file HTML trace from `--events-json` or
`ledger.jsonl` with zero external URLs and strict HTML/attribute/script
escaping:

```bash
polymorph trace export --events <FILE> --out <trace.html>
```

### `polymorph report`

Renders a deterministic GitHub-Flavored Markdown PR summary from `--events-json`
or `ledger.jsonl`:

```bash
polymorph report --events <FILE> --format md [--out <PATH>]
```

---

## 5. Headless prompt execution (`polymorph exec`)

Runs one prompt turn, streams the model output to stdout, and exits.

```bash
polymorph exec <PROMPT> [--model <SPEC>] [--system <TEXT>] [--scope <PATH_PREFIX>]
```

- `--model <SPEC>` — override the `default` role chain (bare model name or `provider::model`).
- `--system <TEXT>` — override the system prompt.
- `--scope <PATH_PREFIX>` — select a path-pinned chain from `[[pins]]`.

---

## 6. Reviewer loops (`polymorph review`)

### `polymorph review drive`

Drives one goal through fixer → harness gates → clean-context reviewer rounds
until the reviewer passes with no blocking findings, or until `--max-rounds` or
the 3-strike survivor guard halts the loop.

```bash
polymorph review drive --goal <TEXT> [scope flags] [execution flags]
```

#### Artifact scope (at least one required)

| Flag | Description |
|------|-------------|
| `--artifact-file <PATH>` | Primary file under review. When missing, round 1 seeds the creation finding (unless `--no-create-seed`) |
| `--artifact-files <PATH\|GLOB>` | Repeatable path or workdir-relative glob; re-expanded every round |
| `--diff [<BASE>]` | Grade every file changed, added, deleted, or untracked relative to `<BASE>` (default `HEAD`) |

#### Loop, safety, and export flags

| Flag | Default | Description |
|------|---------|-------------|
| `--criteria <TEXT>` | `""` | Acceptance criteria threaded to the fixer and reviewer |
| `--mode act\|plan` | `act` | `act` grades code/files; `plan` grades a `PLAN.md` specification |
| `--tools` | `false` | Grant the fixer the tool registry under conjunctive `LayeredGate` |
| `--edit-format <FMT>` | `[agent] edit_format` | `auto`, `hashline`, or `str_replace` (`auto` picks `str_replace` for Ollama/local coder models, `hashline` for cloud) |
| `--protect-tests` | `false` | Add preset write-protection globs for Rust, Python, JS/TS, and C/C++ test and verify-command config files |
| `--allow-harness-edits` | `false` | Opt-in override allowing edits to harness-protected paths |
| `--allow-gitignore-edit` | `false` | Opt-in override allowing edits to `.gitignore` |
| `--max-rounds <N>` | `3` | Maximum reviewer → fixer rounds |
| `--max-tool-rounds <N>` | `30` | Maximum tool rounds per fixer turn, plus bonus rounds while making progress |
| `--verify-cmd <CMD>` | `[agent] verify_cmds` | Repeatable command run after every fixer turn; non-zero exit or timeout vetoes `Pass` |
| `--no-verify-cmds` | `false` | Disable configured and CLI `--verify-cmd` checks for this drive |
| `--verify-timeout-secs <SECS>` | `600` | Per-command timeout; expiry reaps the entire process tree |
| `--lsp-error-gate` | `[agent] lsp_error_gate` | Veto `Pass` while mutated files carry error-severity LSP diagnostics |
| `--proof-request <FILE>` | off | Run the multi-backend proof gate (`smtlib2`, `verus`, `cbmc`) after every fixer turn; see [PROOF.md](PROOF.md) |
| `--reviewer-tools` | `[agent] reviewer_tools` | Let the reviewer take read-only inspection turns before emitting a verdict |
| `--on-fail rollback\|keep` | `rollback` (`drive`), `keep` (`run`) | On non-pass or `Ctrl-C`, `rollback` restores bytes atomically via the persistent crash journal |
| `--worktree-repo <DIR>` (alias `--repo`) | — | Run the drive in a temporary detached worktree of `<DIR>` (removed at end; nothing merged back) |
| `--drive-spec-file <PATH>` | — | Read drive specification from a JSON file (used by `polymorph mcp` with `0o600` RAII cleanup) |
| `--scope <PREFIX>` | — | Path prefix for `[[pins]]` model routing |
| `--review-pack <PATH>` | embedded default | Reviewer prompt pack override |
| `--exec-pack <PATH>` | embedded default | Act-mode fixer prompt pack override |
| `--plan-pack <PATH>` | embedded default | Plan-mode fixer prompt pack override |
| `--no-create-seed` | `false` | Ask the reviewer in round 1 even when the artifact does not exist yet |
| `--events-json <PATH>` | — | Write drive event array atomically (creates parent dirs; flushes `interrupted` on `Ctrl-C`) |
| `--ledger <PATH>` | `[agent] ledger_path` | Append-only hash-chained `ledger-v1` JSONL file (`0o600` on Unix) |
| `--receipt-out <PATH>` | — | Write atomic `receipt-v1` JSON with artifact digests, proof tier, tokens, and integer-microdollar cost |
| `--sarif-out <PATH>` | — | Write SARIF 2.1.0 report mapping findings, LSP diagnostics, and proof vetoes |
| `--attest-out <PATH>` | — | Write DSSE v1 / in-toto Statement v1 envelope binding `receipt-v1` and `ledger_head_hash` |
| `--signing-key <PATH>` | `POLYMORPH_LEDGER_SIGNING_KEY` | Ed25519 PKCS#8 PEM or 32-byte key for signing `--attest-out` (unsigned emits `signatures: []` + warning) |

### `polymorph review run`

Accepts the `review drive` flags (with `--on-fail` defaulting to `keep`) and
prints the human summary board. Note: `review run` does **not** accept
`--events-json` (that flag belongs to `review drive` and `review plan-drive`);
`review run` accepts `--ledger`, `--receipt-out`, `--sarif-out`,
`--attest-out`, and `--signing-key`.

### `polymorph review plan-show`

Parses and validates a `PLAN.md` task DAG offline and prints the topological
board:

```bash
polymorph review plan-show --plan PLAN.md [--session <SESSION_ID>]
```

### `polymorph review plan-drive`

Drives every task in a `PLAN.md` DAG through per-task reviewer loops and writes
the updated plan to `--out`. The input file is never overwritten.

```bash
polymorph review plan-drive \
  --plan PLAN.md \
  --out PLAN.out.md \
  [--checkpoint checkpoint.json] \
  [--session <SESSION_ID>] \
  [--max-rounds 2] \
  [--review-pack <PATH>] \
  [--plan-pack <PATH>] \
  [--events-json events.json] \
  [--ledger ledger.jsonl] \
  [--allow-partial-exit-zero]
```

Exit `0` is returned **only** when all DAG tasks complete (unless
`--allow-partial-exit-zero` is passed). Any failed, escalated, write-back-failed,
or blocked task exits `1`.

### `polymorph review check <PATH>`

Validates a reviewer verdict JSON file offline; exits non-zero when malformed.

### `polymorph review demo`, `eval-ab`, `bench`, `bench-check`

- `polymorph review demo [--mode plan|act] [--script pass|fail-once|never|survivor]` — offline scripted loop.
- `polymorph review eval-ab` — compare two live reviewer arms on one seeded artifact.
- `polymorph review bench` / `bench-check` — run or re-score the agent-bench corpus.

---

## 7. Evaluation (`polymorph eval`)

| Command | Description |
|---------|-------------|
| `polymorph eval run` | Run one live model turn against an expected end state and score it |
| `polymorph eval sweep` | Run the edit corpus live, one turn per scorable task |
| `polymorph eval check` | Re-score a recording (`*.eval.json`) offline and gate it |

---

## 8. Sessions, configuration, providers, models, subagents

### `polymorph sessions`

```bash
polymorph sessions list
polymorph sessions create <TITLE>
polymorph sessions switch <ID>
polymorph sessions delete <ID>
```

### `polymorph clean`

Reclaims local harness state under `<ROOT>/.polymorph` older than a cutoff
(7 days by default). Session rows are deleted only with `--sessions` (or
`--all`) and `--force`.

```bash
polymorph clean --dry-run
polymorph clean [--older-than-days <N>] [--all --force] [--root <DIR>]
```

### `polymorph config`, `providers`, `models`, `update-catalog`, `delegate`

- `polymorph config show` — print TOML header comments (`# trust`, `# config_sha256`, `# stripped_keys`, `# policy_digest`) above the resolved merged TOML configuration.
- `polymorph config set <KEY> <VALUE>` — update `.polymorph/config.toml`.
- `polymorph providers list` — configured providers and key sources.
- `polymorph models list` — models in the local capability catalog.
- `polymorph update-catalog [--url <URL>]` — refresh the cached `models.dev` catalog (blocked under `--offline`).
- `polymorph delegate run --children <1..8> --task <TEXT> [--role <ROLE>] [--repo <GIT_DIR>]` — offline subagent bus demo.

---

## 9. Watch a drive (`polymorph-watch`)

Distributed as a separate installer and archive on the GitHub Releases page (or built with
`cargo build --release -p polymorph-watch`), renders a drive ledger without
calling a model:

```bash
polymorph-watch --events <PATH> [--follow] [--interval-ms 250]
```

---

## 10. Proof gate (`polymorph proof`)

Checks properties using the static backend registry: `smtlib2` (`ais-core` via
`z3`), `verus` (`rust`), and `cbmc` (`c`). See [PROOF.md](PROOF.md) for the
request schema, `TrustTier` definitions, `ais-cert-v1`/`ais-cert-v2` formats,
and soundness guards.

```bash
polymorph proof backends
polymorph proof bench [--json bench.json]
polymorph proof run --request request.json [--cert-out cert.json] [--events-json events.json] \
  [--use-model | --model <MODEL> | --deterministic] [--bmc-depth 6] [--solver "<cmd> {input}"] [--json]
polymorph proof recheck --cert cert.json --source unit.ext [--source ...] \
  [--digest-only] [--differential "<cmd> {input}"] [--allow-version-family] [--json]
```

| Flag | Applies to | Effect |
|------|------------|--------|
| `--request <FILE>` | `run` | Request JSON (`-` reads stdin) |
| `--cert-out <FILE>` | `run` | Write certificate (`ais-cert-v1` for `smtlib2`, `ais-cert-v2` for `verus`/`cbmc`) atomically |
| `--events-json <FILE>` | `run` | Write round ledger |
| `--use-model` / `--model <MODEL>` | `run` | Let a configured model propose/refine invariants (off by default) |
| `--deterministic` | `run` | Never call a model; built-in candidate pool only |
| `--bmc-depth <N>` | `run` | Bounded check depth for `ais-core` (default `6`) |
| `--solver <CMD>` | `run` | Override solver command containing `{input}` |
| `--source <FILE>` | `recheck` | Source file bound by the certificate; repeat once per pinned file |
| `--digest-only` | `recheck` | Verify digests and replay only (skips re-derivation and vacuity probes) |
| `--differential <CMD>` | `recheck` | Replay every obligation under a second solver and require agreement |
| `--allow-version-family` | `recheck` | Allow cross-OS `ais-cert-v2` recheck **only** when paired with `--differential` or a `proof_term_kernel` artifact |
| `--json` | `run`, `recheck` | Print full result as JSON |

`polymorph proof run` exits `0` only on `proved` with a certificate.

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success / `PASSED` / `proved` / intact ledger verification / `doctor` pass or warn / bare invocation |
| `1` | Runtime failure / `HALTED` / non-`proved` / tampered ledger / `doctor` failure / partial `plan-drive` without `--allow-partial-exit-zero` |
| `2` | CLI usage error (clap), `--strict-config` untrusted-key violation, or `ledger verify` I/O or CLI error |
| `3` | Cross-process `<repo>/.polymorph/drive.lock` busy (`fs2` exclusive lock held) |
| `4` | Unrecovered `.polymorph/active-rollback/` crash journal present (`polymorph rollback recover \| discard` required) |
| `130` | Interrupted (`Ctrl-C`; flushes atomic `interrupted` terminal record to `--events-json` and `--ledger`) |

The full event and exit-code contract is in [INTERPOSER.md](INTERPOSER.md).

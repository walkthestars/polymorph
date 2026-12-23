<p align="center">
  <a href="https://github.com/walkthestars/polymorph/releases/latest"><img src="https://img.shields.io/github/v/release/walkthestars/polymorph?color=2f6b3a&label=release" alt="Latest release"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust" alt="Rust 1.88+"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPLv3-blue" alt="License: AGPL-3.0-only"></a>
</p>

<h1 align="center">Polymorph</h1>

<p align="center">Write-time verification, rollback, and tamper-evident ledgers underneath AI coding agents.<br>
Clean-context review, trust-gated project config, local Ollama support, multi-backend proof gates,
and a 32-server LSP matrix.</p>

<p align="center">
  <a href="https://shienar.com/traces/">Live traces</a> ·
  <a href="https://shienar.com">Website</a> ·
  <a href="#install">Install</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/OLLAMA-QUICKSTART.md">Ollama</a> ·
  <a href="#connect-a-harness">MCP</a> ·
  <a href="docs/CLI.md">CLI</a> ·
  <a href="docs/THREAT-MODEL.md">Threat model</a> ·
  <a href="docs/PROOF.md">Proof gate</a> ·
  <a href="docs/WORKFLOWS.md">Workflows</a>
</p>

---

Polymorph executes one engineering goal at a time under a strict gate hierarchy:
**formal proof (`z3`, Rust `verus`, C `cbmc`) → `--verify-cmd` → LSP errors → clean-context review**.
A fixer turn edits code inside trust-gated boundaries; any failing gate vetoes `Pass` and
rolls back every touched file byte-for-byte via a crash-safe journal. Every round emits a
hash-chained JSONL ledger (`--ledger`) with optional Ed25519 DSSE attestations, SARIF 2.1.0,
and single-file offline HTML traces.

Claude Code, Codex, Cursor, or any MCP or CLI client keeps the conversation and decides what
to build; Polymorph runs the edit, verification, rollback, and ledger layer underneath it.
See [recorded traces](https://shienar.com/traces/) for live `v1.2.0` runs — an air-gapped
Ollama fix with an Ed25519 DSSE-signed ledger, Rust Verus `admit()` refusal and C CBMC
proofs with recheck, and hostile-repo config/prompt defense — plus the classic Rust WAL
boundary bug, Python `float('nan')` replay bypass with LSP veto, and `edit-stale` hashline
traces.

## Install

Prebuilt binaries for Windows, Linux and macOS. No Rust toolchain needed.

macOS and Linux:

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/walkthestars/polymorph/releases/latest/download/polymorph-swe-installer.sh | sh
```

Windows (PowerShell):

```powershell
irm https://github.com/walkthestars/polymorph/releases/latest/download/polymorph-swe-installer.ps1 | iex
```

Or download an archive from the
[releases page](https://github.com/walkthestars/polymorph/releases/latest). Then:

```bash
polymorph review demo            # offline reviewer loop, no API key needed
```

From source:

```bash
git clone https://github.com/walkthestars/polymorph.git
cd polymorph
cargo build --release
# binary: target/release/polymorph (target\release\polymorph.exe on Windows)
```

## Quickstart

Wire Polymorph into Claude Code, Cursor, or Codex in one command:

```bash
polymorph init --client claude   # or: --client cursor, --client codex
polymorph doctor
```

Or run a fully air-gapped local drive with Ollama in three commands:

```bash
# 1. Configure a local Ollama model (user scope, trusted by default)
polymorph init --client ollama --scope user --model qwen2.5-coder:14b

# 2. Run zero-token offline preflight checks
polymorph doctor --check-ollama --offline

# 3. Drive a verified change with rollback, test protection, and hash-chained ledger
polymorph review drive --offline --tools --protect-tests \
  --goal "Reject empty frames in FrameBuffer::slice" \
  --artifact-file src/buffer.rs \
  --criteria "1) empty frame returns Err 2) existing tests pass" \
  --verify-cmd "cargo test" \
  --ledger .polymorph/ledger.jsonl \
  --receipt-out .polymorph/receipt.json
```

See [docs/OLLAMA-QUICKSTART.md](docs/OLLAMA-QUICKSTART.md) for local setup details: native
`/api/chat` with explicit `num_ctx`, JSON Schema reviewer verdicts, `--offline`
loopback-only egress, and automatic `str_replace` / `hashline` edit-format selection.

## Connect a harness

MCP over stdio, exposing `drive`, `synthesize_invariants`, and `recheck_certificate`:

```json
{"mcpServers":{"polymorph":{"command":"polymorph","args":["mcp","--allow-repo","/path/to/repo"]}}}
```

The CLI exposes the same contract:

```bash
polymorph review drive \
  --goal "Reject empty frames in FrameBuffer::slice" \
  --artifact-file src/buffer.rs \
  --criteria "1) an empty frame returns Err 2) existing tests pass" \
  --tools \
  --verify-cmd "cargo test" \
  --events-json .polymorph/events.json \
  --ledger .polymorph/ledger.jsonl
```

A successful drive exits `0`; with `--events-json`, the event list contains a `finished`
event whose verdict is `PASSED` (a `budget` event follows it). Every other outcome returns
the reviewer findings; an in-place drive that does not pass restores the files it changed
by default. The full event and exit-code contract is in
[docs/INTERPOSER.md](docs/INTERPOSER.md).

## What it provides

- **Clean-context review & deterministic gates:** Fresh reviewer grades nonce-framed
  artifact text, peripheral diffs, `--verify-cmd` output, and LSP diagnostics under strict
  JSON verdicts; failing commands, error-level LSP diagnostics (`--lsp-error-gate`), or
  failed proof gates veto `Pass`.
- **Trust-gated project config & safety boundaries:** Project config
  (`./.polymorph/config.toml`) is untrusted by default until hash-pinned with
  `polymorph trust add`; conjunctive user/system `policy.toml` ceilings, per-call credential
  injection, child env scrubbing, `--protect-tests`, and symlink/NTFS path containment
  protect the host and working tree. See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
- **Air-gapped local Ollama & guided onboarding:** Native Ollama `/api/chat` transport with
  explicit `num_ctx`, JSON Schema output, and `--offline` loopback-only enforcement;
  `edit_format = "auto"` picks `str_replace` for local coder models and `hashline` for
  cloud models. Set up with `polymorph init` and `polymorph doctor`. See
  [docs/OLLAMA-QUICKSTART.md](docs/OLLAMA-QUICKSTART.md).
- **Tamper-evident ledgers, SARIF, DSSE & offline HTML traces:** Append-only hash-chained
  `ledger-v1` JSONL (`--ledger`, `polymorph ledger verify`), atomic `receipt-v1`
  (`--receipt-out`) with exact token and microdollar cost accounting, SARIF 2.1.0
  (`--sarif-out`), Ed25519 DSSE/in-toto attestations (`--attest-out`), offline single-file
  HTML traces (`polymorph trace export`), and Markdown PR summaries
  (`polymorph report --format md`; CI template in
  [docs/examples/polymorph-verify.yml](docs/examples/polymorph-verify.yml)).
- **Crash-safe rollback & cross-process locking:** In-place drives hold
  `.polymorph/drive.lock` (exit `3` when busy) and persist originals under
  `.polymorph/active-rollback/` (recoverable via `polymorph rollback recover|discard`,
  exit `4` until cleared), restoring changed bytes automatically on failure or `Ctrl-C`.
- **Multi-backend proof gate with honest trust tiers:** Verifies `ais-core` (`z3`,
  `formal_deductive`), native Rust (`verus`, `formal_deductive`), and native C (`cbmc`,
  `bounded_bmc`) with re-checkable `ais-cert-v1`/`ais-cert-v2` certificates; companion
  `.ais` models always report `trust_tier: "modelled"`. See [docs/PROOF.md](docs/PROOF.md).
- **Role-routed models & plan DAG execution:** Per-role fallback chains, path `[[pins]]`,
  429 cooldowns, and `PLAN.md` topological task execution with honest exit codes.

## CLI reference

The complete flag reference is in [docs/CLI.md](docs/CLI.md).

| Command | Description |
|---------|-------------|
| `polymorph mcp` | MCP stdio server exposing `drive`, `synthesize_invariants`, and `recheck_certificate` (`--allow-repo`, `--no-verify-cmds`). |
| `polymorph init`, `doctor` | First-run setup wizard (Claude/Cursor/Codex/Ollama) and zero-token `doctor-v1` preflight. |
| `polymorph trust add\|list\|revoke` | Manage hash-pinned repository trust records (`~/.config/polymorph/trusted-repos.toml`). |
| `polymorph rollback recover\|discard` | Recover or discard an unrecovered `.polymorph/active-rollback/` crash journal. |
| `polymorph ledger verify` | Verify hash-chained `ledger-v1` JSONL files and optional Ed25519 DSSE attestations offline. |
| `polymorph trace export` | Export an offline, XSS-safe single-file HTML trace from events or ledger JSONL. |
| `polymorph report` | Render a deterministic GitHub-Flavored Markdown PR summary (`--format md`). |
| `polymorph review drive` | Drive one goal to a verdict (`--tools`, `--edit-format`, `--protect-tests`, `--verify-cmd`, `--lsp-error-gate`, `--proof-request`, `--ledger`, `--receipt-out`, `--sarif-out`, `--attest-out`). |
| `polymorph review plan-drive` | Drive a `PLAN.md` DAG task-by-task with honest exit codes, `--events-json`, and `--ledger`. |
| `polymorph review plan-show` | Validate and display a `PLAN.md` task board offline. |
| `polymorph review run` | Run the live reviewer/fixer loop and print the human summary board. |
| `polymorph review check` | Validate a reviewer verdict JSON file offline. |
| `polymorph review demo` | Run the reviewer loop offline against scripted doubles. |
| `polymorph review eval-ab` | Compare two reviewer models on one seeded artifact. |
| `polymorph review bench`, `bench-check` | Run the agent-bench corpus live, or re-score recordings offline. |
| `polymorph exec` | Run one headless prompt turn and stream the response. |
| `polymorph sessions` | List, create, switch, or delete SQLite sessions. |
| `polymorph config`, `providers`, `models` | Inspect and update configuration, providers, and the model catalog. |
| `polymorph delegate run` | Exercise the subagent bus with echo workers (offline demo). |
| `polymorph eval run`, `eval sweep`, `eval check` | Run one model-output evaluation, run the edit corpus live, or verify a recording offline. |
| `polymorph proof run`, `recheck`, `bench`, `backends` | Multi-backend proof gate: `ais-core` (`z3`), Rust (`verus`), and C (`cbmc`). |
| `polymorph clean` | Remove old local state under `.polymorph` (logs, rollback archives, spilled tool output). |
| `polymorph update-catalog` | Refresh the cached `models.dev` capability catalog (blocked under `--offline`). |

`polymorph` with no subcommand prints this command surface and exits.

### Watch a drive

`polymorph-watch` ships as its own installer and archive on the
[GitHub Releases page](https://github.com/walkthestars/polymorph/releases/latest)
(`polymorph-watch-installer.sh` / `.ps1`), alongside CycloneDX 1.5 SBOMs
(`polymorph-swe-v<version>.cdx.json`, `polymorph-watch-v<version>.cdx.json`) and
`SHA256SUMS.txt`. Build from source with `cargo build --release -p polymorph-watch`:

```bash
polymorph-watch --events .polymorph/events.json --follow
```

It shows rounds, verdicts, findings, budget, and the final status without calling a model.

### Proof gate

`polymorph proof` and `review drive --proof-request` verify units across three
statically registered backends: `ais-core` (`smtlib2`/`z3`), native Rust (`verus`,
`formal_deductive`), and native C (`cbmc`, `bounded_bmc`). Verifier binaries are
installed separately and are not included in release archives. See
[docs/PROOF.md](docs/PROOF.md).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg">
  <img alt="Polymorph execution loop: MCP or CLI caller starts a bounded drive under trust-gated config; fixer edits with hashline or str_replace snapshots, deterministic proof gates (Z3, Verus, CBMC), --verify-cmd, and LSP diagnostics enforce hard vetoes, and a clean-context nonce-framed reviewer returns Pass (keep changes, exit 0) or Fail (retry with findings, or byte-for-byte crash-safe rollback on non-pass), recording every round to a hash-chained --ledger with receipts, SARIF, Ed25519 DSSE, and offline HTML traces." src="docs/architecture-light.svg" width="880">
</picture>

## Configuration

Configuration uses six trust-aware layers, lowest to highest precedence:

1. **User:** `~/.config/polymorph/config.toml` (trusted)
2. **Project:** `./.polymorph/config.toml` (untrusted by default; stripped unless trusted via `polymorph trust add`)
3. **Environment:** `POLYMORPH_*` and provider key variables
4. **CLI flags:** `--db`, `--debug`, `--offline`, `--trust-repo-config`, `--no-project-config`, `--strict-config`
5. **User policy ceiling:** `~/.config/polymorph/policy.toml`
6. **System policy ceiling:** `/etc/polymorph/policy.toml` or `%ProgramData%\polymorph\policy.toml`

```toml
# ~/.config/polymorph/config.toml
[[providers]]
id = "openrouter"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
# Optional command-based secret injection (stdout trimmed, never logged):
# api_key_cmd = "op read op://vault/openrouter/token"

[roles]
default = ["openrouter::deepseek/deepseek-chat"]
act     = ["openrouter::deepseek/deepseek-chat"]
review  = ["openrouter::anthropic/claude-sonnet-4"]
smol    = ["openrouter::google/gemini-2.5-flash"]

[effort]
review = "high"

[permissions]
allow = ["read", "grep", "glob", "write", "edit", "bash"]
deny  = ["bash:rm", "bash:git push", "bash:git reset"]

[agent]
max_tool_rounds = 30
lsp_error_gate  = true
reviewer_tools  = true
drive_on_fail   = "rollback"

[[lsp_servers]]
id = "rust"
cmd = "rust-analyzer"
languages = ["rust"]
```

Providers, role chains, pins, permissions, hooks, MCP enrollment, LSP and DAP adapters, and
web search are documented in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## Workspace layout

| Crate | Responsibility |
|-------|----------------|
| `polymorph-core` | Trust-gated configuration, sessions, shared types, credential pools, path pins, env scrubbing, path/process guards, repo lock, usage/cost accounting |
| `polymorph-llm` | Streaming model client, native Ollama transport, per-call non-global auth, offline egress policy, role routing, 429 cooldown and fallback, catalog |
| `polymorph-tools` | Tool registry, conjunctive `LayeredGate`, `hashline` and `str_replace` editors, output spill, MCP client pool, LSP and DAP clients, hooks |
| `polymorph-delegate` | Subagent bus, turn budgets, worktree isolation |
| `polymorph-review` | Reviewer loop, convergence tracker, artifact sets, diff scopes, verify and LSP gates, plan driver |
| `polymorph-tasks` | Task DAG model and `PLAN.md` parser/renderer |
| `polymorph-skills` | `SKILL.md` parsing and progressive disclosure |
| `polymorph-drive` | Headless drive protocol: intents, events, driver contract |
| `polymorph-prompts` | Default prompt packs, embedded in the binary |
| `polymorph-ais` | Multi-backend proof gate: `ais-core` (`z3`), native Rust (`verus`), native C (`cbmc`), certificates |
| `polymorph-mcp` | MCP stdio server: `drive`, `synthesize_invariants`, and `recheck_certificate` tools |
| `polymorph-swe` | `polymorph` binary: CLI (`init`/`doctor`, `trust`, `rollback`, `ledger verify`, `trace export`, `report`), MCP wiring, review dispatch |
| `polymorph-watch` | Separate `polymorph-watch` binary (released alongside `polymorph`): read-only ledger viewer |

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

## Contributing

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Each commit needs a
`Signed-off-by` trailer (the [Developer Certificate of Origin](DCO), `git commit -s`), and
each contributor accepts the [Contributor License Agreement](CLA.md) once on their first
pull request.

## License

AGPL-3.0-only, with commercial and enterprise licensing available from the Project Owner
(<licensing@shienar.com>, <https://shienar.com>).
See [LICENSE](LICENSE), [COPYRIGHT](COPYRIGHT), [CLA.md](CLA.md), and
[docs/LICENSING.md](docs/LICENSING.md) for what the AGPL permits, when the commercial
license is required, and why contributions carry a CLA.

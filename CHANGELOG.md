# Changelog

All notable changes to Polymorph are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.2.0] — 2026-12-23

### Added

- **Trust-gated configuration:** Six-layer configuration with untrusted
  default-deny project config, hash-pinned `~/.config/polymorph/trusted-repos.toml`,
  `polymorph trust add|list|revoke`, and global flags `--trust-repo-config`,
  `--no-project-config`, `--strict-config`, and `--offline`.
- **Conjunctive permissions & host safety:** `LayeredGate` evaluation across user,
  project, and policy layers; tokenized `bash:` gating and URI scheme separation;
  per-call credential attachment with child environment scrubbing; hardened `git`
  execution on untrusted repos; canonical symlink/NTFS path containment;
  `--protect-tests`, `--allow-harness-edits`, and `--allow-gitignore-edit`;
  fail-closed `cite_or_drop`, strict `extract_verdict`, and per-turn 128-bit nonce
  framing.
- **Crash-safe rollback & process controls:** Persistent
  `.polymorph/active-rollback/` journal with `polymorph rollback recover|discard`
  (exit `4`), cross-process `drive.lock` (exit `3`), unified process-tree reaping,
  16 MiB LSP frame caps, `allow_tcp_attach = false` DAP default, and `0o700`/`0o600`
  Unix state permissions.
- **Local Ollama & onboarding:** Native Ollama `/api/chat` transport with explicit
  `num_ctx`, JSON Schema `format`, streaming thinking stripping, and deterministic
  call IDs; `str_replace` editor with `--edit-format <auto|hashline|str_replace>`;
  `polymorph init` and `polymorph doctor` (`doctor-v1` JSON preflight); `--offline`
  loopback-only egress enforcement; `docs/OLLAMA-QUICKSTART.md`.
- **Ledgers, receipts & CI exports:** Integer-microdollar token and cost
  accounting (`local_zero` for Ollama, `null` for unpriced cloud models); atomic
  `receipt-v1` (`--receipt-out`); append-only hash-chained `ledger-v1` (`--ledger`)
  and `polymorph ledger verify`; atomic `Ctrl-C` `interrupted` event flushing;
  SARIF 2.1.0 (`--sarif-out`); Ed25519 DSSE / in-toto attestations (`--attest-out`,
  `--signing-key`); offline single-file HTML traces (`polymorph trace export`);
  Markdown PR summaries (`polymorph report --format md`);
  `docs/examples/polymorph-verify.yml`.
- **MCP & plan-drive hardening:** `--allow-repo` and `--no-verify-cmds` flags on
  `polymorph mcp`, `0o600` RAII `--drive-spec-file`, `diff_base`/`workdir`/
  `isolated_worktree` parity, and honest `plan-drive` exit codes (`--events-json`,
  `--ledger`, `--allow-partial-exit-zero`).
- **Multi-backend proof gate:** Static backend registry covering `ais-core`
  (`smtlib2`/`z3`), native Rust (`verus`), and native C (`cbmc`) with explicit
  `TrustTier` (`formal_deductive`, `bounded_bmc`, `modelled`), `ais-cert-v2`
  certificates, Verus cheat/axiom scanning, mandatory CBMC `--unwinding-assertions`,
  vacuity probes, `--allow-version-family`, and MCP `recheck_certificate`.
- **Packaging & releases:** Lockstep `1.2.0` workspace version, cross-platform
  `prompts.toml` SHA-256 verification, dual-OS CI proof-backend checks,
  `polymorph-watch` sibling installers/archives, CycloneDX 1.5 SBOMs for both
  binaries, and `SHA256SUMS.txt` release artifacts.

### Changed

- Detached worktree flag renamed to `--worktree-repo` (retaining `--repo` alias).
- `polymorph-swe` exits via typed exit codes (`0`, `1`, `2`, `3`, `4`, `130`).
- `SECURITY.md` lists `1.2.x` as the supported line and documents trust-boundary
  and attestation controls.

### Removed

- Removed global environment mutation during provider key resolution.

## [1.1.4] — 2026-12-15

### Added

- Prebuilt `aarch64-unknown-linux-gnu` release binaries (built natively on `ubuntu-22.04-arm`).
- Keyless and custom `base_url` provider routing for `ollama::`, `openai::`, and custom `<id>::` OpenAI-compatible endpoints, with self-hosted Ollama examples in `docs/CONFIGURATION.md`.

### Changed

- `reqwest` builds with `default-features = false` and `rustls-tls`, removing the Linux `openssl-sys` and `native-tls` dynamic dependency.

### Fixed

- `extract_verdict` strips `<think>...</think>` blocks and inspects fenced JSON blocks before brace scanning.
- Fallback tool-call extraction parses bare and fenced JSON tool calls matching the active tool list when local models omit wrapper tags.
- `SECURITY.md` lists 1.1.x as the supported release line (it still named 1.0.x).

## [1.1.3] — 2026-11-18

### Changed

- Docs: `docs/LICENSING.md` no longer says a free evaluation licence is available on
  request; it gives `licensing@shienar.com` for evaluation and commercial licences.

## [1.1.2] — 2026-11-16

### Fixed

- The missing-`z3` message no longer contains runs of spaces.
- The console no longer shows the model client's per-chunk `EMPTY CHOICE CONTENT`
  warnings, which some gateways trigger by the hundred. They remain in the log file,
  and `RUST_LOG` still overrides the filter.
- Docs: the MCP server is described with both of its tools, the README command table
  lists `clean`, `proof` and `eval sweep`, and `docs/LICENSING.md` no longer says
  releases include crates.io packages.
- Docs: commercial and evaluation licence enquiries now go to `licensing@shienar.com`
  (previously "open an issue").

## [1.1.1] — 2026-11-14

### Fixed

- An `openai::` model claimed by a `[[providers]]` entry with a `base_url` is sent to
  that endpoint with the entry's `api_key_env`. It went to the default OpenAI endpoint.
- A missing `z3` is reported with install commands for each platform.
- A test that scanned the shared temp folder no longer races its sibling.
- Six tests that assumed Windows paths or `cmd` pass on Linux.

### Changed

- CI runs the whole test suite on Linux as well as Windows.

## [1.1.0] — 2026-11-14

### Added

- `polymorph proof` and `review drive --proof-request` (experimental): an SMT-checked
  proof gate over the `ais-core` fragment, with re-checkable certificates and
  `proof_round` / `proof` ledger events. Needs `z3` on `PATH`. `proof run` calls a
  model only with `--use-model` or `--model`.
- `deny.toml`: a permissive-only `cargo-deny` policy that reproduces the AGPL rejection
  an enterprise allowlist gives, as described in `docs/LICENSING.md`.
- MCP tool `synthesize_invariants` (experimental).
- `docs/PROOF.md`: the proof-gate guide, covering the `ais-core` language, verdicts,
  the trust boundary, certificates and what is not proved.
- `SECURITY.md`: a "Certificates" section on what a proof certificate contains.

### Changed

- The edit corpus moved to `crates/polymorph-tools/tests/edit_corpus/`, which is the
  new default of `eval sweep --corpus`. Its test prints `EDIT-CORPUS SCORE`.
- CI runs the proof-gate crates on Linux as well as the full suite on Windows, with
  `z3` required.

## [1.0.1] — 2026-11-14

### Added

- `polymorph clean`: reclaims `.polymorph/` logs, rollback archives and spilled tool
  output older than a cutoff (7 days by default), and session rows with `--force`.
  `--dry-run` reports without deleting.
- `SECURITY.md`: a data-handling section covering what is stored locally, what is
  sent to the model provider, and the execution boundary of `--tools`.

### Changed

- Drive logs record turn briefs, tool-call arguments, verdict previews and dropped
  findings as shapes and counts only. Raw text is written only when
  `POLYMORPH_FORENSIC_LOGS=1` is set.
- `docs/INTERPOSER.md` states the trust boundary of the MCP server.
- Source comments and prompt-pack headers describe behavior instead of citing
  internal work-item labels. The prompt manifest hashes are updated to match.

## [1.0.0] — 2026-10-30

### Added

- `polymorph-swe` 1.0.0: one `polymorph` binary that executes drives over the CLI
  (`review drive`, `review plan-drive`, `exec`) and over MCP.
- `polymorph mcp`: an MCP stdio server with one bounded tool, `drive`, returning the
  event ledger plus `exit_code`, `passed`, and round counts.
- `polymorph-drive`: the headless drive protocol (intents, events, driver contract)
  separated from any terminal dependency.
- `polymorph-prompts`: the default prompt packs compiled into the binary, so an
  installed binary resolves them without a checkout. A `prompts/` directory on disk
  still takes precedence.
- `polymorph-watch`: a separate, optional read-only terminal viewer for drive
  ledgers, with follow mode.
- AGPL-3.0-only licensing with a documented commercial path (`docs/LICENSING.md`),
  CLA and DCO inbound requirements, and the legal files at the repository root.
- `docs/INTERPOSER.md`: the orchestrator contract — MCP and CLI invocation, the
  event table, exit codes, and per-event actions.

### Changed

- Workspace version 1.0.0; the CLI package is named `polymorph-swe` while the binary
  keeps the name `polymorph`.
- Internal path dependencies carry explicit versions for publication.
- JSON ledgers keep stable key order (`serde_json/preserve_order` is enabled
  explicitly rather than inherited from an unrelated dependency).
- `--events-json` and MCP results share one ledger shape.

### Fixed

- Tool loops preserve provider reasoning content across follow-up requests
  (DeepSeek `reasoning_content`, Anthropic extended thinking), so multi-round tool
  use works with thinking-mode models.

### Removed

- The interactive terminal UI crate (`polymorph-tui`), the ACP server
  (`polymorph-acp`), the HTTP/SSE server (`polymorph-web`), the `polymorph-renderdoc`
  stub crate, their CLI subcommands (`acp`, `serve`), and `--theme`. The core binary
  carries no terminal-UI or editor-protocol dependency. The TUI's ledger rendering
  continues as the separate `polymorph-watch` binary.

## [0.1.0] — 2026-10-18 (initial public tree)

### Added

- Multi-crate Rust workspace (`polymorph-core`, `polymorph-llm`, `polymorph-tools`,
  `polymorph-delegate`, `polymorph-review`, `polymorph-tasks`, `polymorph-skills`,
  `polymorph-tui`, `polymorph-acp`, `polymorph-web`, `polymorph-renderdoc`,
  `polymorph-cli`).
- Clean-context reviewer/executor loop (`polymorph review drive`, `polymorph review
  run`) with consecutive-survival convergence, multi-artifact (`--artifact-files`) and
  worktree-diff (`--diff`) scopes, peripheral mutation tracking, `--verify-cmd` gates,
  `--lsp-error-gate`, read-only `--reviewer-tools`, and byte-exact rollback.
- Task DAG planner and executor (`polymorph review plan-show`, `polymorph review
  plan-drive`) over `PLAN.md` with checkpoint persistence.
- Content-addressed hashline editor with atomic writes and an offline edit corpus.
- Layered configuration with role-routed model chains, path pins, credential pools,
  `api_key_cmd` secret injection, and 429 cooldown/fallback.
- Tool registry with a prefix allow/deny Gate, script hooks, and output spill.
- MCP client pool, LSP client with post-write diagnostics, DAP inspection tools,
  RenderDoc capture, and Serica-backed web search.

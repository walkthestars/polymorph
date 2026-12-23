# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.2.x   | :white_check_mark: |
| 1.1.x   | :x:                |
| 1.0.x   | :x:                |

Fixes land in the latest 1.2 release; upgrade to it rather than expecting backports.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Use [GitHub Private Vulnerability Reporting](https://github.com/walkthestars/polymorph/security/advisories/new)
to submit a report privately to the maintainer. Include:

- The affected crate and module (for example, `polymorph-tools::gate`, `polymorph-core::config`, or `polymorph-mcp`).
- Configuration or command flags required to trigger the issue.
- A minimal reproducer and impact assessment.

You will receive an acknowledgment within 72 hours and a coordinated remediation timeline once the issue is reproduced.

## Security Model & Operating Boundaries

1. **Trust-Gated Six-Layer Config & `LayeredGate` (`[permissions]`)**: Project config (`./.polymorph/config.toml`) is untrusted by default with strict default-deny allowlisting unless hash-pinned in `~/.config/polymorph/trusted-repos.toml` (`polymorph trust add`) or passed via `--trust-repo-config`. Tool execution in agentic turns (`--tools`) is evaluated conjunctively across `user`, `project`, `user_policy`, and `system_policy` layers; deny rules always beat allow rules across all layers.
2. **Read-Only Reviewer Boundary & Prompt-Injection Framing**: When `--reviewer-tools` is enabled, the reviewer turn uses a hardcoded harness allowlist (`read`, `grep`, `glob`, and read-only LSP queries) while honoring operator `deny` rules and pre-hooks. Untrusted inputs are wrapped in per-turn 128-bit nonce tags, `cite_or_drop` fails closed, and `extract_verdict` accepts only strict single-object or single-fence JSON.
3. **Non-Global Credential Hygiene & Private State Perms**: Provider API keys resolved via `api_key_cmd` or `CredentialPool` are attached per call with zero global `std::env::set_var` mutation, scrubbed from child processes, redacted in `Debug` implementations, and excluded from `tracing` events. On Unix, harness state directories and files (`sessions.db`, logs, spills, ledgers, `--drive-spec-file`, `.polymorph/active-rollback/`, `trusted-repos.toml`) use `0o700` / `0o600` permissions.
4. **Worktree Isolation, Cross-Process Lock & Crash-Safe Rollback**: Driving with `--worktree-repo <DIR>` (alias `--repo`) isolates execution inside a temporary detached git worktree. In-place drives hold an exclusive `fs2` lock on `.polymorph/drive.lock` (exit `3` when busy) and persist an atomic crash-recovery journal under `.polymorph/active-rollback/` (exit `4` until cleared via `polymorph rollback recover | discard`). Neither is an OS sandbox; see *Execution boundary* below.

## Data Handling

Polymorph runs locally. It ships no telemetry, no analytics and no hosted
service. Network calls are limited to:

- Model providers configured in `[[providers]]`.
- The model catalog at `models.dev`, when `polymorph update-catalog` is run.
- An optional local or operator-configured [`serica`](https://github.com/walkthestars/serica)
  HTTP instance under `[web]` (`web_search`, `web_extract`, and `read` URI schemes such as
  `web://`, `https://`, `gh://`, `npm://`, and `arxiv://`; see
  [docs/CONFIGURATION.md](docs/CONFIGURATION.md#9-web-search--uri-schemes-web)).

For the full threat model and trust-boundary controls, see
[docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

### What is written to disk

Harness state lives under `.polymorph/` in the drive's working directory:

| Path | Contents | Retention |
|---|---|---|
| `logs/` | Daily JSON logs: rounds, verdicts, tool outcomes, and turn-brief metadata | 7 daily files |
| `sessions.db` | Chat and session history | Until deleted |
| `attempts/` | Rollback archives of files a failed in-place drive changed | Until deleted |
| `active-rollback/` | Atomic crash-recovery journal for an in-flight drive; cleared via `polymorph rollback recover\|discard` | Until recovered or discarded |
| `drive.lock` | Cross-process advisory lock preventing concurrent in-place drives | Held for drive duration |
| `ledger.jsonl` | Optional append-only hash-chained `ledger-v1` log when `--ledger` or `[agent] ledger_path` is set | Until deleted |
| `tool-output/` | Command output that exceeded the inline limit | 200 files per workdir |
| `backup-*/` | Pre-migration copy of the session database | Until deleted manually |

On Unix, harness state directories and files use `0o700` / `0o600` permissions.

Turn briefs carry the goal, the acceptance criteria and the artifact text;
tool calls carry their arguments; verdict previews and dropped findings
carry their text. The rolling log records only shapes and counts by default
(a brief's kind, byte and line counts; a tool call's argument bytes; a
preview's or a dropped finding's bytes); the raw text is written only when
`POLYMORPH_FORENSIC_LOGS=1` or `true` is set for the process.

`polymorph clean` reclaims the file classes older than a cutoff (7 days by
default):

```bash
polymorph clean --dry-run                 # report only
polymorph clean                           # logs, attempts, tool-output
polymorph clean --all --force             # add session rows
polymorph clean --root /path/to/project   # a different working tree
```

`clean` spares the newest log file so a running drive never loses its file.
For a full purge, stop all Polymorph processes and remove the current day's
log directly.

### What leaves the machine

Every reviewer, planner and fixer turn sends its brief to the model provider
configured for that role. The brief includes the goal, the acceptance
criteria, and the artifact text for the files under review (bounded per file
and per turn). The provider's own retention and training terms apply to that
request. Point `[[providers]] base_url` at a self-hosted OpenAI-compatible
endpoint when the code must not leave the network.

API keys are resolved process-local from `api_key_cmd` or `api_key_env`,
redacted in `Debug` output, and never written to logs or session rows.

### Execution boundary

`--tools` runs `bash` and `--verify-cmd` with the invoking user's privileges.
`--worktree-repo` (alias `--repo`) isolates a drive in a detached git worktree and `--on-fail rollback`
restores changed bytes, but neither is a sandbox: the process can read and
write anything the user can. Run untrusted repositories in a container or a
virtual machine.

### Certificates, Ledgers & Attestations

Proof certificates (`ais-cert-v1` for `ais-core`/`smtlib2` and `ais-cert-v2`
for native Rust `verus` and C `cbmc`) carry source file paths, annotations,
pinned toolchain digests, soundness guard flags, and verification obligations.
Treat certificates as source-derived material.

Append-only `ledger-v1` JSONL files (`--ledger`) chain SHA-256 hashes over
canonical sorted-key JSON records and flush atomically on `Ctrl-C`. Optional
DSSE v1 / in-toto Statement v1 attestations (`--attest-out`) bind `receipt-v1`
and `ledger_head_hash` with Ed25519 signatures (unsigned envelopes emit
`signatures: []` and warn explicitly). Verify offline with
`polymorph ledger verify <FILE> [--pubkey <PEM>] [--attest <DSSE>]`.

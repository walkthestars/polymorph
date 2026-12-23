# Polymorph Operational Workflows

Step-by-step guides for driving Polymorph: a single verified change
(`review drive`), a multi-task plan (`review plan-drive`), an MCP client
(`polymorph mcp`), trust/export workflows, and the read-only viewer
(`polymorph-watch`).

---

## Workflow 1: Drive a verified code change

Use `review drive` for an automated fixer + clean-context reviewer loop backed
by compiler, test, LSP, and optional proof gates.

### One file with ledger, receipt, SARIF, and attestation

```bash
polymorph review drive \
  --goal "Implement a thread-safe LRU cache with O(1) get and put" \
  --criteria "1) all unit tests in src/lru.rs pass 2) zero clippy warnings 3) no unwrap() on user input" \
  --artifact-file src/lru.rs \
  --tools \
  --protect-tests \
  --lsp-error-gate \
  --reviewer-tools \
  --verify-cmd "cargo test --workspace" \
  --verify-cmd "cargo clippy --workspace --all-targets -- -D warnings" \
  --events-json .polymorph/events.json \
  --ledger .polymorph/ledger.jsonl \
  --receipt-out .polymorph/receipt.json \
  --sarif-out .polymorph/results.sarif \
  --attest-out .polymorph/attestation.dsse.json
```

### Several files or a whole diff

```bash
polymorph review drive \
  --goal "Migrate error types in the parser subsystem to thiserror" \
  --artifact-files "src/parser/**/*.rs" \
  --diff HEAD \
  --tools \
  --lsp-error-gate \
  --reviewer-tools \
  --verify-cmd "cargo test --workspace"
```

Each round:

1. **Lock & journal.** Polymorph acquires `<repo>/.polymorph/drive.lock` (exit
   `3` if busy), checks for an unrecovered `.polymorph/active-rollback/` journal
   (exit `4` if present), and persists pre-drive originals atomically before
   the first mutation.
2. **Fixer turn.** The fixer reads and edits files using `--edit-format`
   (`auto` selects `str_replace` for Ollama/local coder models and `hashline`
   for cloud models) under conjunctive `LayeredGate` permissions and protected
   path guards.
3. **Harness gates.** Polymorph runs every `--verify-cmd`, collects LSP
   diagnostics, and runs `--proof-request` (`smtlib2`, `verus`, or `cbmc`) when
   configured.
4. **Reviewer turn.** A fresh reviewer grades the untrusted nonce-framed blobs
   and returns a strict schema-constrained JSON verdict. Any failed verify
   command, error-severity LSP diagnostic, or non-`proved` proof gate vetoes
   `Pass`.
5. **Outcome.** A pass keeps the edits and records post-drive SHA-256 digests.
   A failure, escalation, or `Ctrl-C` restores bytes atomically (`--on-fail
   rollback`), removes drive-created files (even if staged via `git add`),
   archives the attempt under `.polymorph/attempts/`, and flushes an
   `interrupted` terminal event on `Ctrl-C`.

`--worktree-repo <DIR>` (alias `--repo`) runs the whole drive in a detached
temporary worktree that is removed at the end; nothing is merged back.

---

## Workflow 2: Execute a multi-task DAG (`PLAN.md`)

```markdown
# Plan: Authentication Token Refresh

## [task-1] Add RefreshToken model and SQLite migration
Status: pending
Deps: none
Criteria:
- `RefreshToken` struct added in `src/auth/model.rs`
- Migration `004_refresh_tokens.sql` passes a round-trip test

## [task-2] Wire /auth/refresh endpoint
Status: pending
Deps: task-1
Criteria:
- `POST /auth/refresh` rotates expired tokens and rejects revoked tokens
- Integration tests in `tests/auth_refresh.rs` pass
```

1. **Validate the DAG offline**:
   ```bash
   polymorph review plan-show --plan PLAN.md
   ```

2. **Drive it in topological order with checkpointing, events, and ledger**:
   ```bash
   polymorph review plan-drive \
     --plan PLAN.md \
     --out PLAN.completed.md \
     --checkpoint .polymorph/plan-checkpoint.json \
     --events-json .polymorph/plan-events.json \
     --ledger .polymorph/ledger.jsonl \
     --max-rounds 3
   ```
   The input `PLAN.md` is never overwritten. Exit `0` is returned **only** when
   every DAG task completes (unless `--allow-partial-exit-zero` is passed); any
   failed, escalated, write-back-failed, or blocked task exits `1`.

---

## Workflow 3: Drive from an MCP client

`polymorph mcp` speaks MCP over stdio and exposes **three** tools: `drive`,
`synthesize_invariants`, and `recheck_certificate` (see [PROOF.md](PROOF.md)).
Restrict callable repositories with `--allow-repo` and optionally disable
caller-supplied verify commands with `--no-verify-cmds`:

```json
{
  "mcpServers": {
    "polymorph": {
      "command": "polymorph",
      "args": ["mcp", "--allow-repo", "/path/to/project"]
    }
  }
}
```

A `drive` call supports `diff_base`, `workdir` (alias `repo`),
`isolated_worktree`, and per-call overrides (`lsp_error_gate`, `reviewer_tools`,
`proof_request`, `edit_format`, `protect_tests`):

```json
{
  "goal": "Reject empty frames in FrameBuffer::slice",
  "artifact_files": ["src/buffer.rs"],
  "criteria": "1) an empty frame returns Err 2) existing tests pass",
  "verify_cmds": ["cargo test"],
  "workdir": "/path/to/project",
  "max_rounds": 3
}
```

Arguments are marshaled via a `0o600` RAII `--drive-spec-file`. The full event
and exit-code contract is in [INTERPOSER.md](INTERPOSER.md).

---

## Workflow 4: Verify ledgers & export CI / PR artifacts

```bash
# Verify hash-chained ledger integrity (and optional Ed25519 DSSE attestation)
polymorph ledger verify .polymorph/ledger.jsonl \
  --attest .polymorph/attestation.dsse.json \
  --pubkey ci-signing.pub.pem

# Export an offline, XSS-safe single-file HTML trace (zero external URLs)
polymorph trace export \
  --events .polymorph/ledger.jsonl \
  --out .polymorph/trace.html

# Generate a deterministic GitHub-Flavored Markdown PR report
polymorph report \
  --events .polymorph/ledger.jsonl \
  --format md \
  --out .polymorph/report.md
```

For a drop-in GitHub Actions workflow uploading SARIF, `trace.html`, and
`ledger.jsonl`, see
[`docs/examples/polymorph-verify.yml`](examples/polymorph-verify.yml).

---

## Workflow 5: Watch a drive

`polymorph-watch` is distributed as a separate installer and archive on the GitHub Releases page and
reads an event ledger without calling a model:

```bash
polymorph-watch --events .polymorph/events.json --follow
```

Press `q`, `Esc`, or `Ctrl-C` to exit.

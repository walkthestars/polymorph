# Polymorph Threat Model & Operating Boundaries

- **Applies to:** `v1.2.0`
- **Related:** [SECURITY.md](../SECURITY.md), [CONFIGURATION.md](CONFIGURATION.md), [INTERPOSER.md](INTERPOSER.md), [OLLAMA-QUICKSTART.md](OLLAMA-QUICKSTART.md), [PROOF.md](PROOF.md)

This document states the assets Polymorph protects, the adversaries in scope, the concrete security controls Polymorph enforces, and the explicit boundaries it **does not** claim to enforce.

---

## 1. Protected Assets

| Asset | Description | Compromise Impact |
| :--- | :--- | :--- |
| **Host execution authority** | Invoking user's OS account, filesystem, and shell privileges | Arbitrary code execution (RCE) from a cloned repository or rogue model output |
| **Provider & environment secrets** | LLM API keys (`api_key_cmd`, `api_key_env`), cloud/SCM tokens (`AWS_*`, `GITHUB_TOKEN`, etc.) | Credential theft via child process env inheritance, logs, or redirected `base_url` |
| **Repository & verification integrity** | Source files, `.git/`, `.polymorph/`, test suites, and build scripts | Silent test weakening, hook persistence, or rollback bypass |
| **Review & proof verdict integrity** | `PASSED` drive verdicts and `proved` proof-gate certificates | False-positive acceptance of buggy, unverified, or backdoored code |
| **Audit evidence integrity** | Event ledgers (`--events-json`, `ledger.jsonl`), receipts, and attestations | Undetected post-hoc tampering or missing evidence on crash/`Ctrl-C` |
| **Confidentiality / zero-egress boundary** | Proprietary source code and prompts under air-gapped / local-model operation | Unintended outbound network egress via proxies, redirects, or web tools |

---

## 2. Actors & Trust Boundaries

| Actor / Component | Trust Level | Notes |
| :--- | :---: | :--- |
| **Operator** | **Trusted** | Controls CLI flags, `~/.config/polymorph/config.toml`, `policy.toml`, and explicit `polymorph trust add` decisions. |
| **System administrator** | **Trusted (highest)** | Controls `/etc/polymorph/policy.toml` (`%ProgramData%\polymorph\policy.toml` on Windows). |
| **Target repository** (code, `.polymorph/config.toml`, `./prompts/`, `.git/config`, tests) | **Untrusted by default** | May be cloned from external sources or contain attacker-controlled commits and comments. |
| **LLM outputs** (fixer edits, tool arguments, reviewer replies, AIS invariant proposals) | **Untrusted** | Treated as fallible and prompt-injectable; only deterministic gates and verifiers establish truth. |
| **External tool subprocesses** (LSP, DAP, MCP, `verify_cmds`, `bash`, RenderDoc, SMT/Verus/CBMC) | **Semi-trusted / Fault-isolated** | Trusted only when configured by operator/trusted repo; framed/bounded against protocol OOM, hangs, and env leaks. |
| **Formal verifier binaries** (`z3`, `cvc5`, `verus`/`rust_verify`/`libvstd`, `cbmc`) | **Trusted Computing Base (TCB)** | Pinned by SHA-256 in certificates; bugs in the verifier binary itself remain residual trust until proof-term kernels are checked. |
| **MCP client orchestrator** | **Authorized caller (scoped)** | Confined to `--allow-repo` directories and optional `--no-verify-cmds`. |

---

## 3. Threat Matrix

| ID | Threat | Attack Vector | Enforced Control | Residual Risk |
| :--- | :--- | :--- | :--- | :--- |
| **T-01** | **Untrusted repo RCE & policy wipe** | Malicious `./.polymorph/config.toml` sets `api_key_cmd`, `[[hooks]]`, `[[mcp_servers]]`, `[[lsp_servers]]`, `[[dap_adapters]]`, `[renderdoc]`, `verify_cmds`, `base_url`, or `allow = []` / `deny = []`. | Strict default-deny untrusted allowlist, bounded clamps, conjunctive `LayeredGate`, hash-pinned `trusted-repos.toml`, remote HTTPS enforcement. | Trusted repos still execute their approved commands; re-review diff before `polymorph trust add`. |
| **T-02** | **Prompt-pack hijacking** | Repo commits `./prompts/.../review.md` overriding embedded reviewer instructions. | Untrusted repos always serve compiled-in embedded prompt packs; ledger headers record `pack_sha256`. | Explicit operator `--review-pack` / `POLYMORPH_PROMPTS_DIR` trusts operator-selected path. |
| **T-03** | **Secret leakage to child processes** | Global env mutation, inherited ambient secrets in tool/`git` subprocesses, or untrusted `.git/config` smudge filters and `core.fsmonitor`. | Per-call credential attachment with zero global env mutation; centralized child env scrubbing across all spawn families; hardened git execution disabling `fsmonitor`, `hooksPath`, and filters on untrusted repos. | Secrets explicitly added to trusted `[agent] env_passthrough` are exposed to children by operator choice. |
| **T-04** | **Read-tool egress & subprocess escape** | Default `allow = ["read", "grep", "glob"]` dispatches `web://`, `gh://`, `npm://`, `arxiv://` (via `serica`) and `git://` subprocesses under `read:`. | Web URI schemes gate on `web_extract:` (denied under `--offline`); `git://` gates on `split_plan:` with canonical containment; `renderdoc://` gates on `renderdoc:`; strict URL segment validation. | Configured `[web]` server must itself be trusted when `web_extract` is granted. |
| **T-05** | **Shell deny-rule bypass** | Fixer bypasses `deny = ["bash:rm"]` via leading spaces, `/bin/rm`, `&&`, `sh -c`, `git -C . push`, quotes, or `del`/`Remove-Item`. | Tokenized sub-command normalization, `git` global-flag stripping, wrapper inspection, and cross-platform default deny list. | **Not an OS sandbox.** Compiled binaries, scripts, or obfuscated interpreter payloads can still bypass string/token heuristics; use a container/VM for untrusted code. |
| **T-06** | **Verdict forgery & fail-open review** | Prompt injection in code/comments/verify output mimics `VERIFY RESULT: PASSED` or embeds `{"verdict":"pass",...}`; `cite_or_drop` drops all findings and flips `Fail` -> `Pass`. | Fail-closed `cite_or_drop`; strict single-object or single-fence `extract_verdict`; per-turn 128-bit `<untrusted-data-{nonce}>` framing; schema-constrained JSON output. | LLMs remain susceptible to semantic prompt injection; deterministic `--verify-cmd`, LSP, and proof gates are the authoritative vetoes. |
| **T-07** | **Verification-surface tampering & path escape** | Fixer edits `.git/hooks`, `.polymorph/`, `conftest.py`, `Cargo.toml`, or escapes workdir via symlink/junction/NTFS ADS or `hashline` `MV`. | Canonical symlink/NTFS path containment, non-overridable `.git`/`.polymorph`/ledger protection, `--protect-tests`, `MV`/`REM` gating, pre/post-`bash` protected snapshots, and proof-request path confinement. | Inside `bash`, a hostile command can still act with OS user privileges before post-call snapshot restoration; use container/VM for adversarial code. |
| **T-08** | **Rollback loss & crash corruption** | `SIGKILL` loses RAM-only rollback state; `git add` prevents deleting drive-created files; non-atomic writes corrupt targets; concurrent drives race. | Persistent atomic `.polymorph/active-rollback/<run_id>/` journal with `polymorph rollback recover|discard` (exit `4`), `git reset` on staged drive-created files, SHA-256 file stamps, and cross-process `fs2` `drive.lock` (exit `3`). | Host power loss before OS disk writeback cache flush remains hardware-dependent. |
| **T-09** | **Resource exhaustion & orphaned subprocesses** | Hostile LSP/DAP sends huge `Content-Length`; timed-out `bash`/MCP/solver leaves background grandchildren running; unauthenticated local DAP TCP port hijacking. | 16 MiB LSP frame and header caps, unified process-tree reaping (Unix process groups / Windows Job Objects), `allow_tcp_attach = false` DAP default, and MCP call timeouts. | Enabling `allow_tcp_attach = true` on a shared multi-user host exposes loopback TCP discovery to local users. |
| **T-10** | **Unintended network egress under local mode** | System proxy env vars (`HTTPS_PROXY`), HTTP 302 redirects, `userinfo@` URLs, `update-catalog`, or `serica` leak data off-box. | `--offline` / `network_egress = "localhost_only"` builds HTTP clients with `.no_proxy()` and redirects disabled, validates strict loopback URLs with empty userinfo, and denies web and catalog tools. | Does not restrict child `bash`/`verify_cmds` from opening sockets; pair with Linux `unshare -n` or OS firewall rules for hard network isolation. |
| **T-11** | **Audit ledger tampering or truncation** | `--events-json` is unsigned, overwritten per run, and lost on `Ctrl-C`. | Append-only `fsync`'d hash-chained `ledger.jsonl` (`ledger-v1`), offline `polymorph ledger verify`, atomic `Ctrl-C` flush, and optional Ed25519 DSSE/in-toto attestation. | Local user with write access to both the ledger and signing key can re-sign a fabricated chain; protect signing keys outside the workspace (e.g. CI secret/HSM). |
| **T-12** | **Proof-gate bypass / vacuous proof** | Dropped queries in `DigestOnly`/`differential` recheck; Verus `admit()`/`external_body`/`unsafe`/`macro_rules!`; CBMC insufficient `--unwind`; vacuous `requires`; companion `.ais` claimed as native proof. | Exact 1:1 obligation-to-query bijection on recheck, AST and token-stream Verus cheat scanner, mandatory CBMC `--unwinding-assertions` with zero-unwind-failure gate, vacuity probes across all backends, and explicit `TrustTier` classification (`formal_deductive`, `bounded_bmc`, `modelled`). | Soundness depends on the pinned verifier binaries (`z3`/`verus`/`cbmc`) and the specification's fidelity to operator intent. |

---

## 4. Cryptographic & Provenance Guarantees (What They Do and Do Not Prove)

- **Hash-chained `ledger.jsonl`:** Proves tamper-evidence (any 1-byte edit, deletion, or reordering breaks `event_hash` / `prev_hash` under `polymorph ledger verify`) and binds the run header (binary SHA-256, config SHA-256, trust state, prompt-pack SHA-256, `git HEAD`) to pre/post artifact SHA-256 digests. It does **not** prevent an attacker with host access from truncating and rewriting the entire file unless its `ledger_head_hash` is signed with an offline/external key or anchored externally.
- **DSSE / in-toto Ed25519 Attestation:** Binds the terminal `ledger_head_hash`, `receipt-v1`, and post-drive artifact SHA-256 digests to the holder of the Ed25519 private key. Verify with `polymorph ledger verify <ledger> --attest <dsse> --pubkey <pub>`.
- **Proof Certificates (`ais-cert-v1` / `ais-cert-v2`):** Independently re-checkable without trusting the proposer LLM or Polymorph's driver loop. `ais-cert-v1` binds `ais-core` obligations and pinned `z3` binary digest; `ais-cert-v2` binds multi-file source trees, multi-component verifier toolchains (`verus` + `rust_verify` + `libvstd` + `vstd.vir` + `z3` + `rustc`), explicit soundness guards, and honest `trust_tier`. Neither claims to verify properties outside the stated specification or verifier TCB.

---

## 5. Explicit Non-Goals & Deployment Guidance

1. **Polymorph is not an OS sandbox.** When `--tools` is enabled, `bash` and `--verify-cmd` execute with the invoking user's OS privileges. `bash:*` deny rules, protected paths, detached `--worktree-repo`, and `--on-fail rollback` are defense-in-depth guardrails against accidental or model-driven mistakes, **not** containment against malicious repositories or adversarial binaries. Always run untrusted code inside a rootless container (e.g., Podman/Docker with `--network=none` or loopback-only) or VM.
2. **Hard air-gap verification:** `--offline` prevents Polymorph's own HTTP clients from contacting non-loopback hosts or proxies, but does not intercept sockets opened by arbitrary `--verify-cmd` or `bash` subprocesses. For strict zero-egress assurance, run inside a loopback-only network namespace (`unshare -n` on Linux) or host firewall block rule.
3. **Shared multi-user workstations:** Localhost services (Ollama on `127.0.0.1:11434`, optional `serica` on `127.0.0.1:3000`, or opted-in DAP TCP ports) are reachable by other local users unless isolated by network namespace, container, or service authentication.
4. **LLM safety & semantic correctness:** Clean-context review and nonce framing reduce prompt-injection risk, but cannot mathematically guarantee an LLM reviewer catches every defect. Pair review with deterministic `--verify-cmd`, `--lsp-error-gate`, and (where applicable) `--proof-request`.

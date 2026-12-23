# Proof gate

The proof gate verifies properties of programs across three statically
registered backends in `polymorph-ais` (zero LLM dependencies, zero internal
workspace dependencies, zero dynamic `dlopen`):

| Language | Backend ID | Verifier Binary | Trust Tier | Certificate |
|---|---|---|---|---|
| `ais-core` | `smtlib2` | `z3` (override `POLYMORPH_AIS_SOLVER`) | `formal_deductive` | `ais-cert-v1` (byte-identical) |
| `rust` | `verus` | `verus` + 5-component toolchain (`POLYMORPH_VERUS_BIN`) | `formal_deductive` | `ais-cert-v2` |
| `c` | `cbmc` | `cbmc` (`POLYMORPH_CBMC_BIN`) | `bounded_bmc` | `ais-cert-v2` |

`polymorph proof backends` prints the active registry and resolved verifier
digests. Verifiers are resolved lazily per backend (following Scoop shims on
Windows), so missing one backend never blocks another.

## 1. Trust Tiers & Companion-Model Honesty Rule

Every proof result and `receipt-v1` entry carries an explicit `trust_tier`:

- **`formal_deductive`**: Unbounded deductive proof natively over the target
  artifact (standalone `ais-core` via `smtlib2`, or Rust via `verus`).
- **`bounded_bmc`**: Bounded model checking up to explicit pinned unwind bounds
  (`cbmc` on C). Requires mandatory `--unwinding-assertions` with all
  `*.unwind.*` properties reporting `SUCCESS` (`unwinding_assertions_discharged:
  true`).
- **`modelled`**: Proof over a companion `.ais` model alongside a non-`ais-core`
  target artifact (for example, Rust, Python, C, or TypeScript). The drive
  event and `receipt-v1` **must** emit `trust_tier: "modelled"` — a companion
  model never masquerades as a native proof of the implementation.

## 2. Requirements

Install only the verifier(s) you use (none are bundled in release archives):

- **SMT-LIB2 (`ais-core`):** `z3` on `PATH` (or `POLYMORPH_AIS_SOLVER="<cmd> {input}"`).
  Malformed `POLYMORPH_AIS_SOLVER` fails loudly instead of falling back
  silently to `z3`.
- **Rust (`verus`):** pinned `verus` release directory containing `verus`,
  `rust_verify`, `libvstd.rlib`, `vstd.vir`, and bundled `z3` (or
  `POLYMORPH_VERUS_BIN`).
- **C (`cbmc`):** `cbmc` on `PATH` (or `POLYMORPH_CBMC_BIN`).

Strict CI enforcement variables (when absent offline, live verifier tests print
`SKIPPED` and pass):

- `POLYMORPH_REQUIRE_Z3=1`
- `POLYMORPH_REQUIRE_VERUS=1`
- `POLYMORPH_REQUIRE_CBMC=1`

## 3. Native Rust (`verus`)

- **5-component `ToolchainPin`:** Hashes `verus`, `rust_verify`, `libvstd.rlib`,
  `vstd.vir`, and bundled `z3`, plus exact `rustc` `toolchain_id`.
- **Pre-admission AST & token-stream cheat scanner:** Built
  with `syn` + `proc-macro2` (walks outer Rust AST and recursive
  `verus! { ... }` token trees). Rejects fail-closed before invoking Verus:
  `admit` / `assume` (unqualified or qualified), bypass attributes
  (`#[verifier::external]`, `external_body`, `external_fn_specification`,
  `external_type_specification`, `external_trait_specification`,
  `assume_specification`, `trusted`, `exec_allows_no_decreases_clause`),
  `axiom fn`, `unsafe`, `macro_rules!`, `include!`/`include_str!`/`include_bytes!`,
  and `#[path = "..."]`.
- **Vacuity probe:** Injects a scratch-copy `proof fn` with the entry's
  `requires` asserting `false`; Verus must reject it (`errors >= 1`). If it
  passes, the preconditions are unsatisfiable (`spec_inconsistent`,
  `needs_human: true`).
- **Pass rule:** Exit `0`, JSON `errors == 0`, and `verified >= 1` (`0 verified,
  0 errors` is refused as `unsupported_feature`). Exit `1` never fabricates
  `witnessed: true` counterexamples.

## 4. Native C (`cbmc`)

- **Mandatory flags:** `--json-ui --unwind <N> --unwinding-assertions
  --bounds-check --pointer-check --signed-overflow-check --div-by-zero-check
  --function <entry>`. `#include` directives containing `..` or absolute host
  paths are refused at admission.
- **Unwinding assertion gate:** `--unwinding-assertions` cannot be disabled.
  Every `*.unwind.*` property must report `SUCCESS`; insufficient `--unwind`
  is refused (never `proved`).
- **Vacuity probe:** Injects `__CPROVER_assert(0, "polymorph_vacuity_probe");`
  after entry preconditions. Exit `0` indicates unreachable preconditions
  (`spec_inconsistent`, `needs_human: true`).
- **Verdict mapping:** Exit `0` with `>= 1` non-unwinding assertions and all
  unwinding assertions passing -> `proved` (`trust_tier: "bounded_bmc"`). Exit
  `10` -> `disproved` (`spec_bug`) with concrete counterexample trace
  (`witnessed: true`). Exit `6` or timeout -> `unsupported` / `timeout` with
  the process tree killed.

## 5. `ais-core` (`smtlib2`)

For units written in `ais-core` (`int`, `bool`, `array`, `while` loops with
`invariant`/`variant`, `if`, `assert`/`assume`, `requires`/`ensures`), `z3`
discharges every obligation (`loopN.initK`, `loopN.preserveK`, `<fn>.postK`,
`loopN.variant_nonneg`, `loopN.variant_decrease`, `<fn>.assertK`) after
precondition and invariant-consistency `sat` probes. `ais-core` uses unbounded
mathematical integers and Euclidean `/` and `%`.

`old(e)`, function calls, `lemma` blocks, and `property.kind: "refinement"`
are refused as `expressiveness_ceiling` (`needs_human: true`).

## 6. Certificates (`ais-cert-v1` & `ais-cert-v2`)

`CertificateDoc` dispatches deserialization explicitly on the `"format"` field
so malformed certificates surface exact per-variant errors.

- **`ais-cert-v1` (`smtlib2`):** Preserved byte-identical for `ais-core`. Binds
  property, entry, seed, timeout, source pins, annotations, solver binary
  digest, obligation hashes, and base64 SMT-LIB2 payload.
- **`ais-cert-v2` (`verus`, `cbmc`):** Contains `format: "ais-cert-v2"`,
  `ais_version: "ais-2.0"`, `trust_tier`, `mechanism` (`native_deductive` |
  `bounded_unwind` | `smt_verdict` | `proof_term_kernel`), `language`,
  `property`, `entry`, `seed`, `solver_timeout_s`, length-prefixed multi-file
  `source_digest` (`sha256(for (p,b) in sorted files: u64_be(p.len)||p||u64_be(b.len)||b)`),
  `source_files`, `annotations`, `toolchain` (sorted `components` +
  `toolchain_id`), `guards { vacuity_checked, consistency_checked,
  unwinding_assertions_discharged }`, `obligations`, `transcript_digest`, and
  `recheck`. `digest` is SHA-256 over canonical sorted-key JSON of `body` (zero
  timestamps).

## 7. Verification & Recheck (`proof recheck` and `--allow-version-family`)

```bash
polymorph proof backends
polymorph proof run --request request.json --cert-out cert.json --events-json events.json
polymorph proof recheck --cert cert.json --source file.rs [--source helper.rs]
polymorph proof recheck --cert cert.json --source unit.ais --differential "cvc5 {input}"
polymorph proof recheck --cert cert.json --source unit.ais --allow-version-family --differential "cvc5 {input}"
```

- **1:1 bijection:** Recheck enforces exact 1:1 bijection between
  `body.obligations` and decoded payload queries across `Full`, `DigestOnly`,
  and `differential` modes.
- **`--allow-version-family`:** Byte-exact binary digest pins stay strict by
  default. `--differential` is supported for `smtlib2` certificates; Verus and
  CBMC recheck uses byte-exact toolchain pins unless paired with a verified
  `proof_term_kernel` artifact (never weakened silently).

## 8. MCP Proof Tools

`polymorph mcp` exposes two proof tools:

- **`synthesize_invariants`**: Supports `ais-core`, `rust`, and `c`; accepts
  `property_kind: "refinement"` (returning `expressiveness_ceiling` /
  `needs_human: true`); returns the full re-checkable `certificate_doc` by
  default (`include_full_certificate: true`).
- **`recheck_certificate`**: Independently verifies an `ais-cert-v1` or
  `ais-cert-v2` certificate against supplied source files.

## 9. Gate inside `review drive`

```bash
polymorph review drive --goal "keep sum provable" --artifact-file src/lib.rs \
  --proof-request request.json --tools --events-json events.json
```

With `--proof-request`, the drive validates the request and resolves the
backend lazily before any model call, seeds a round-1 veto ("no proof evidence
this drive"), re-runs the check after every fix turn, and turns any non-`proved`
result into a blocking P1 finding with location `proof-gate:<backend.id>`.
Relative `source.files` paths are canonically confined inside the workdir.
`certificate_source_present` in the terminal `proof` event is re-read after any
rollback.

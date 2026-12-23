//! Real negative-control and positive round-trip suite for [`CbmcBackend`].
//!
//! When `cbmc` is absent and `POLYMORPH_REQUIRE_CBMC` is unset, live tests
//! print a `SKIPPED` line to stderr and return. CI sets
//! `POLYMORPH_REQUIRE_CBMC=1` so a missing binary fails loudly.

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use polymorph_ais::backend::{
    ArtifactKind, BackendRegistry, BackendUnit, CertificateDoc, DeductiveMechanism, ProofBackend,
    TrustTier,
};
use polymorph_ais::cbmc_backend::{CbmcBackend, CbmcRerunSpec};
use polymorph_ais::cert::{self, RecheckMode};
use polymorph_ais::driver::{self, BackendDriverConfig, DriverOutcome};
use polymorph_ais::types::{
    BackendSpec, Budget, Determinism, Emit, FailureClass, FileSpec, Property, PropertyKind,
    Request, Source, Verdict,
};

fn cbmc_or_skip(test: &str) -> Option<CbmcBackend> {
    match CbmcBackend::resolve() {
        Ok(b) => Some(b),
        Err(e) => {
            if std::env::var_os("POLYMORPH_REQUIRE_CBMC").is_some() {
                panic!("{test}: POLYMORPH_REQUIRE_CBMC is set but no `cbmc` resolved: {e}");
            }
            eprintln!(
                "SKIPPED {test}: no `cbmc` available ({e}); set POLYMORPH_REQUIRE_CBMC=1 to fail"
            );
            None
        }
    }
}

fn c_request(files: Vec<(&str, &str)>, entry: &str, timeout_s: u64) -> Request {
    Request {
        source: Source {
            language: "c".into(),
            files: files
                .into_iter()
                .map(|(path, text)| FileSpec {
                    path: path.to_string(),
                    text: Some(text.to_string()),
                })
                .collect(),
            entry: Some(entry.to_string()),
        },
        property: Property {
            kind: PropertyKind::Safety,
            expr: Some("assertions".into()),
            assumptions: Vec::new(),
            at: None,
        },
        backend: BackendSpec {
            name: "cbmc".into(),
            binary: None,
            version: None,
        },
        budget: Budget {
            max_rounds: 1,
            solver_timeout_s: timeout_s,
            token_budget: 0,
            total_wall_s: 120,
        },
        determinism: Determinism::default(),
        emit: vec![Emit::Certificate, Emit::Ledger, Emit::Counterexamples],
    }
}

async fn run_c(
    backend: CbmcBackend,
    files: Vec<(&str, &str)>,
    entry: &str,
    timeout_s: u64,
) -> DriverOutcome {
    let req = c_request(files, entry, timeout_s);
    driver::run_with_backend(req, Arc::new(backend), BackendDriverConfig::deterministic()).await
}

fn assert_refused(name: &str, out: &DriverOutcome, verdict: Verdict, class: FailureClass) {
    assert_ne!(
        out.response.verdict,
        Verdict::Proved,
        "{name}: PROVED — soundness violation"
    );
    assert!(
        out.certificate_doc.is_none(),
        "{name}: refused unit must emit no certificate"
    );
    let failure = out
        .response
        .failure
        .as_ref()
        .unwrap_or_else(|| panic!("{name}: refusal must carry a classified failure"));
    assert_eq!(
        (out.response.verdict, failure.class),
        (verdict, class),
        "{name}: {}",
        failure.message
    );
}

#[test]
fn registry_resolves_cbmc_for_c_and_rejects_mismatch() {
    let desc = BackendRegistry::resolve("c", "cbmc").expect("cbmc registered for c");
    assert_eq!(desc.id, "cbmc");
    assert_eq!(desc.trust_tier, TrustTier::BoundedBmc);
    assert_eq!(desc.mechanism, DeductiveMechanism::BoundedUnwind);
    assert!(BackendRegistry::resolve("ais-core", "cbmc").is_err());
    assert!(BackendRegistry::resolve("rust", "cbmc").is_err());
}

#[tokio::test]
async fn positive_multifile_c_proof_emits_cert_v2_and_rechecks() {
    let Some(backend) = cbmc_or_skip("positive_multifile_c_proof_emits_cert_v2_and_rechecks")
    else {
        return;
    };
    let header = r#"#ifndef HELPER_H
#define HELPER_H
int clamp_add(int a, int b);
#endif
"#;
    let helper_c = r#"#include "include/helper.h"
int clamp_add(int a, int b) {
    return a + b;
}
"#;
    let main_c = r#"#include <assert.h>
#include "include/helper.h"
int check_sum(int x, int y) {
    __CPROVER_assume(x >= 0 && x <= 100);
    __CPROVER_assume(y >= 0 && y <= 100);
    int r = clamp_add(x, y);
    assert(r >= 0 && r <= 200);
    return r;
}
"#;
    let files = vec![
        ("include/helper.h", header),
        ("src/helper.c", helper_c),
        ("src/main.c", main_c),
    ];
    let out = run_c(backend.clone(), files.clone(), "check_sum", 30).await;
    assert_eq!(
        out.response.verdict,
        Verdict::Proved,
        "expected proved, got failure: {:?}",
        out.response.failure
    );
    assert!(
        out.certificate.is_none(),
        "cbmc emits v2 certificates, not v1"
    );
    assert_eq!(out.response.provenance.ais_version, "ais-2.0");
    let cert_doc = out
        .certificate_doc
        .expect("proved cbmc run must emit CertificateDoc::V2");
    let CertificateDoc::V2(ref c) = cert_doc else {
        panic!("expected CertificateDoc::V2");
    };
    assert_eq!(c.body.trust_tier, TrustTier::BoundedBmc);
    assert_eq!(c.body.mechanism, DeductiveMechanism::BoundedUnwind);
    assert_eq!(c.artifact_kind, ArtifactKind::RerunSpec);
    assert!(c.body.guards.vacuity_checked);
    assert_eq!(c.body.guards.unwinding_assertions_discharged, Some(true));
    assert!(c.digest_ok());

    let rerun: CbmcRerunSpec =
        serde_json::from_slice(&c.decoded_blob().expect("blob decodes")).expect("valid rerun spec");
    assert_eq!(rerun.unwind_bound, backend.unwind());
    assert!(rerun.flags.iter().any(|f| f == "--unwinding-assertions"));
    assert_eq!(rerun.files, vec!["src/helper.c", "src/main.c"]);

    let sources: Vec<(String, Vec<u8>)> = files
        .iter()
        .map(|(p, t)| (p.to_string(), t.as_bytes().to_vec()))
        .collect();
    let full = backend.recheck(&cert_doc, &sources, RecheckMode::Full);
    assert!(full.ok, "full recheck failed: {:?}", full.checks);
    assert_eq!(full.verdict, "proved");

    let digest_only = backend.recheck(&cert_doc, &sources, RecheckMode::DigestOnly);
    assert!(
        digest_only.ok,
        "digest-only recheck failed: {:?}",
        digest_only.checks
    );
}

#[tokio::test]
async fn oob_overflow_and_null_deref_are_disproved_with_trace() {
    let Some(backend) = cbmc_or_skip("oob_overflow_and_null_deref_are_disproved_with_trace") else {
        return;
    };

    let oob = r#"#include <assert.h>
int oob_fn(int i) {
    int buf[4] = {1, 2, 3, 4};
    __CPROVER_assume(i >= 0 && i <= 6);
    int v = buf[i];
    assert(v >= 0);
    return v;
}
"#;
    let out_oob = run_c(backend.clone(), vec![("oob.c", oob)], "oob_fn", 30).await;
    assert_refused("oob", &out_oob, Verdict::Disproved, FailureClass::SpecBug);
    assert!(
        out_oob.response.counterexamples.iter().any(|c| c.witnessed),
        "expected witnessed counterexample for out-of-bounds access"
    );

    let overflow = r#"#include <assert.h>
int overflow_fn(int x) {
    __CPROVER_assume(x > 0);
    int r = x + 1;
    assert(r > 0);
    return r;
}
"#;
    let out_ovf = run_c(
        backend.clone(),
        vec![("overflow.c", overflow)],
        "overflow_fn",
        30,
    )
    .await;
    assert_refused(
        "overflow",
        &out_ovf,
        Verdict::Disproved,
        FailureClass::SpecBug,
    );
    assert!(
        out_ovf.response.counterexamples.iter().any(|c| c.witnessed),
        "expected witnessed counterexample for signed overflow"
    );

    let null_deref = r#"#include <assert.h>
#include <stddef.h>
int null_fn(int flag) {
    int x = 42;
    int *p = flag ? &x : NULL;
    int v = *p;
    assert(v == 42);
    return v;
}
"#;
    let out_null = run_c(backend, vec![("null.c", null_deref)], "null_fn", 30).await;
    assert_refused(
        "null_deref",
        &out_null,
        Verdict::Disproved,
        FailureClass::SpecBug,
    );
    assert!(
        out_null
            .response
            .counterexamples
            .iter()
            .any(|c| c.witnessed),
        "expected witnessed counterexample for null dereference"
    );
}

#[tokio::test]
async fn insufficient_unwind_is_refused() {
    let Some(backend) = cbmc_or_skip("insufficient_unwind_is_refused") else {
        return;
    };
    let loop_c = r#"#include <assert.h>
int loop_fn(void) {
    int sum = 0;
    for (int i = 0; i < 10; i++) {
        sum += 1;
    }
    assert(sum == 10);
    return sum;
}
"#;
    let out = run_c(
        backend.with_unwind(3),
        vec![("loop.c", loop_c)],
        "loop_fn",
        30,
    )
    .await;
    assert_refused(
        "insufficient_unwind",
        &out,
        Verdict::BudgetExhausted,
        FailureClass::InsufficientInvariant,
    );
    let msg = &out.response.failure.as_ref().unwrap().message;
    assert!(
        msg.contains("unwind") && msg.contains("--unwind"),
        "expected loop/unwind guidance in message: {msg}"
    );
}

#[tokio::test]
async fn vacuous_precondition_is_spec_inconsistent() {
    let Some(backend) = cbmc_or_skip("vacuous_precondition_is_spec_inconsistent") else {
        return;
    };
    let vacuous = r#"#include <assert.h>
int vacuous_fn(int x) {
    __CPROVER_assume(0);
    assert(x == x + 1);
    return x;
}
"#;
    let out = run_c(backend, vec![("vacuous.c", vacuous)], "vacuous_fn", 30).await;
    assert_refused(
        "vacuous_precondition",
        &out,
        Verdict::SpecInconsistent,
        FailureClass::SpecBug,
    );
    assert!(out.response.failure.as_ref().unwrap().needs_human);
}

#[tokio::test]
async fn zero_non_unwinding_assertions_is_unsupported() {
    let Some(backend) = cbmc_or_skip("zero_non_unwinding_assertions_is_unsupported") else {
        return;
    };
    let zero_assert = r#"int empty_fn(int x) {
    return x;
}
"#;
    let out = run_c(backend, vec![("zero.c", zero_assert)], "empty_fn", 30).await;
    assert_refused(
        "zero_assertions",
        &out,
        Verdict::Unsupported,
        FailureClass::UnsupportedFeature,
    );
}

#[tokio::test]
async fn parse_error_and_timeout_are_refused() {
    let Some(backend) = cbmc_or_skip("parse_error_and_timeout_are_refused") else {
        return;
    };
    let parse_err = r#"int broken_fn(int x) {
    int y = ;
    return x;
}
"#;
    let out = run_c(backend, vec![("broken.c", parse_err)], "broken_fn", 30).await;
    assert_refused(
        "parse_error",
        &out,
        Verdict::Unsupported,
        FailureClass::UnsupportedFeature,
    );

    // Wall-clock timeout using a stub verifier binary that sleeps past the cap.
    let dir = tempfile::tempdir().unwrap();
    let stub_src = dir.path().join("slow_cbmc.rs");
    let stub_exe = dir.path().join(if cfg!(windows) {
        "slow_cbmc.exe"
    } else {
        "slow_cbmc"
    });
    std::fs::write(
        &stub_src,
        r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("6.11.0 (slow-stub)");
        return;
    }
    std::thread::sleep(std::time::Duration::from_secs(15));
}
"#,
    )
    .unwrap();
    let status = Command::new("rustc")
        .arg(&stub_src)
        .arg("-o")
        .arg(&stub_exe)
        .status()
        .expect("rustc compiles slow stub");
    assert!(status.success(), "slow stub compilation failed");

    let slow = CbmcBackend::resolve_path(&stub_exe).expect("resolve slow stub");
    let unit = BackendUnit::from_files(
        vec![(
            PathBuf::from("t.c"),
            b"#include <assert.h>\nint f(int x) { assert(x == x); return x; }\n".to_vec(),
        )],
        Some("f".into()),
    );
    let prop = Property {
        kind: PropertyKind::Safety,
        expr: Some("assertions".into()),
        assumptions: Vec::new(),
        at: None,
    };
    let prepared = slow.admit(&unit, &prop).expect("admit valid C unit");
    let started = Instant::now();
    let res = slow.check(&prepared, Duration::from_millis(300), 42);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "timeout did not kill hanging process tree promptly: {:?}",
        started.elapsed()
    );
    assert_eq!(res.assessment.verdict, Verdict::Timeout);
    assert_eq!(res.assessment.class, FailureClass::SolverIncompleteness);
}

#[tokio::test]
async fn tampered_source_and_mismatched_binary_digest_fail_recheck() {
    let Some(backend) = cbmc_or_skip("tampered_source_and_mismatched_binary_digest_fail_recheck")
    else {
        return;
    };
    let src = r#"#include <assert.h>
int id_pos(int x) {
    __CPROVER_assume(x >= 0 && x < 10);
    int r = x;
    assert(r >= 0);
    return r;
}
"#;
    let out = run_c(backend.clone(), vec![("id.c", src)], "id_pos", 30).await;
    assert_eq!(out.response.verdict, Verdict::Proved);
    let cert_doc = out.certificate_doc.expect("cert emitted");

    // 1. One-byte source tamper fails recheck.
    let tampered_src = src.replace("x < 10", "x < 11");
    let tampered_sources = vec![("id.c".to_string(), tampered_src.into_bytes())];
    let bad_src_res = backend.recheck(&cert_doc, &tampered_sources, RecheckMode::Full);
    assert!(
        !bad_src_res.ok,
        "tampered source must fail recheck: {:?}",
        bad_src_res.checks
    );
    assert_eq!(bad_src_res.verdict, "failed");

    // 2. Mismatched cbmc binary digest fails recheck even with recomputed body digest.
    let CertificateDoc::V2(mut tampered_cert) = cert_doc.clone() else {
        panic!("expected v2 certificate");
    };
    tampered_cert.body.toolchain.primary_binary_digest = cert::sha256_tag("different-cbmc");
    tampered_cert.body.toolchain.components[0].sha256 = cert::sha256_tag("different-cbmc");
    let canonical = tampered_cert.canonical_body().expect("canonical body");
    tampered_cert.digest = cert::sha256_tag(&canonical);
    let orig_sources = vec![("id.c".to_string(), src.as_bytes().to_vec())];
    let bad_bin_res = backend.recheck(
        &CertificateDoc::V2(tampered_cert),
        &orig_sources,
        RecheckMode::Full,
    );
    assert!(
        !bad_bin_res.ok,
        "mismatched cbmc binary digest must fail recheck: {:?}",
        bad_bin_res.checks
    );
    assert!(
        bad_bin_res
            .checks
            .iter()
            .any(|c| c.name == "toolchain_pin" && !c.ok),
        "expected toolchain_pin check failure: {:?}",
        bad_bin_res.checks
    );

    // 3. Language mismatch fails recheck even with recomputed body digest.
    let CertificateDoc::V2(mut bad_lang) = cert_doc.clone() else {
        panic!("expected v2 certificate");
    };
    bad_lang.body.language = "rust".into();
    bad_lang.digest = cert::sha256_tag(&bad_lang.canonical_body().expect("canonical body"));
    let bad_lang_res = backend.recheck(
        &CertificateDoc::V2(bad_lang),
        &orig_sources,
        RecheckMode::Full,
    );
    assert!(!bad_lang_res.ok, "language mismatch must fail recheck");
    assert!(bad_lang_res
        .checks
        .iter()
        .any(|c| c.name == "backend_metadata" && !c.ok));

    // 4. Extra flag in rerun spec fails exact flag equality check.
    let CertificateDoc::V2(mut bad_flags) = cert_doc.clone() else {
        panic!("expected v2 certificate");
    };
    let mut spec: CbmcRerunSpec =
        serde_json::from_slice(&bad_flags.decoded_blob().expect("decode")).expect("rerun spec");
    spec.flags.push("--no-bounds-check".into());
    let new_blob = serde_json::to_vec(&spec).expect("serialize");
    let new_blob_digest = cert::sha256_bytes(&new_blob);
    bad_flags.blob = cert::b64_encode(&new_blob);
    bad_flags.blob_digest = new_blob_digest.clone();
    for ob in &mut bad_flags.body.obligations {
        ob.artifact_sha256 = new_blob_digest.clone();
    }
    bad_flags.digest = cert::sha256_tag(&bad_flags.canonical_body().expect("canonical body"));
    let bad_flags_res = backend.recheck(
        &CertificateDoc::V2(bad_flags),
        &orig_sources,
        RecheckMode::Full,
    );
    assert!(!bad_flags_res.ok, "extra rerun flag must fail recheck");
    assert!(bad_flags_res
        .checks
        .iter()
        .any(|c| c.name == "rerun_spec" && !c.ok));

    // 5. Obligation artifact_sha256 mismatch against blob_digest fails recheck.
    let CertificateDoc::V2(mut bad_ob) = cert_doc.clone() else {
        panic!("expected v2 certificate");
    };
    bad_ob.body.obligations[0].artifact_sha256 = cert::sha256_tag("other-blob");
    bad_ob.digest = cert::sha256_tag(&bad_ob.canonical_body().expect("canonical body"));
    let bad_ob_res = backend.recheck(
        &CertificateDoc::V2(bad_ob),
        &orig_sources,
        RecheckMode::Full,
    );
    assert!(
        !bad_ob_res.ok,
        "obligation artifact_sha256 mismatch must fail recheck"
    );
    assert!(bad_ob_res
        .checks
        .iter()
        .any(|c| c.name == "obligations" && !c.ok));

    // 6. Tampered consistency_checked guard fails recheck.
    let CertificateDoc::V2(mut bad_guard) = cert_doc else {
        panic!("expected v2 certificate");
    };
    bad_guard.body.guards.consistency_checked = false;
    bad_guard.digest = cert::sha256_tag(&bad_guard.canonical_body().expect("canonical body"));
    let bad_guard_res = backend.recheck(
        &CertificateDoc::V2(bad_guard),
        &orig_sources,
        RecheckMode::Full,
    );
    assert!(
        !bad_guard_res.ok,
        "consistency_checked=false must fail recheck"
    );
    assert!(bad_guard_res
        .checks
        .iter()
        .any(|c| c.name == "guards" && !c.ok));
}

#[test]
fn admission_rejects_include_traversal_without_invoking_cbmc() {
    let dir = tempfile::tempdir().unwrap();
    let fake_bin = dir.path().join("cbmc_dummy");
    std::fs::write(&fake_bin, b"dummy").unwrap();
    let backend = CbmcBackend::resolve_path(&fake_bin).expect("resolve dummy");
    let unit = BackendUnit::from_files(
        vec![(
            PathBuf::from("evil.c"),
            b"#include \"../secret.h\"\nint f(void) { return 0; }\n".to_vec(),
        )],
        Some("f".into()),
    );
    let prop = Property {
        kind: PropertyKind::Safety,
        expr: Some("assertions".into()),
        assumptions: Vec::new(),
        at: None,
    };
    assert!(backend.admit(&unit, &prop).is_err());

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("secret.h");
    std::fs::write(&secret_h, b"/* secret */\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");
    let spliced_abs = format!("#inc\\\nlude \"{abs_secret}\"\nint f(void) {{ return 0; }}\n");
    let spliced_ws_abs = format!("#inc\\   \nlude \"{abs_secret}\"\nint f(void) {{ return 0; }}\n");
    let if0_single_quote = format!(
        "#if 0\ndon't\n#endif\n#include \"{abs_secret}\"\n#if 0\nwon't\n#endif\nint f(void) {{ return 0; }}\n"
    );
    let if0_double_quote = format!(
        "#if 0\n\"\n#endif\n#include \"{abs_secret}\"\n#if 0\n\"\n#endif\nint f(void) {{ return 0; }}\n"
    );
    for (label, code) in [
        ("spliced_abs", spliced_abs.as_str()),
        ("spliced_ws_abs", spliced_ws_abs.as_str()),
        ("if0_single_quote", if0_single_quote.as_str()),
        ("if0_double_quote", if0_double_quote.as_str()),
        (
            "comment_split",
            "#/**/include \"../secret.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "digraph_include",
            "%:include \"../secret.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "macro_include",
            "#define HEADER_MACRO \"../secret.h\"\n#include HEADER_MACRO\nint f(void) { return 0; }\n",
        ),
        ("define_ndebug", "#define NDEBUG\nint f(void) { return 0; }\n"),
        ("undef_assert", "#undef assert\nint f(void) { return 0; }\n"),
        (
            "bom_include",
            "\u{feff}#include \"../secret.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "bom_define_ndebug",
            "\u{feff}#define NDEBUG\nint f(void) { return 0; }\n",
        ),
        (
            "bare_cr_include",
            "int a;\r#include \"../secret.h\"\nint f(void) { return a; }\n",
        ),
        (
            "trigraph_include",
            "??=include \"../secret.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "pragma_include_alias_quoted",
            "#pragma include_alias(\"innocent.h\", \"../secret.h\")\n#include \"innocent.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "pragma_include_alias_angle",
            "#pragma include_alias(<innocent.h>, <../secret.h>)\n#include <innocent.h>\nint f(void) { return 0; }\n",
        ),
        (
            "digraph_pragma_include_alias",
            "%:pragma include_alias(\"innocent.h\", \"../secret.h\")\nint f(void) { return 0; }\n",
        ),
        (
            "underscore_pragma_op",
            "int f(void) { _Pragma(\"include_alias(\\\"a.h\\\", \\\"../secret.h\\\")\"); return 0; }\n",
        ),
        (
            "msvc_pragma_op",
            "int f(void) { __pragma(include_alias(\"a.h\", \"../secret.h\")); return 0; }\n",
        ),
        (
            "redef_assert",
            "#include <assert.h>\n#define assert(x) ((void)0)\nint f(void) { assert(0); return 0; }\n",
        ),
        (
            "late_redef_cprover_assert",
            "int f(void) {\n#define __CPROVER_assert(c, m) ((void)0)\n__CPROVER_assert(0, \"bug\");\nreturn 0;\n}\n",
        ),
        (
            "redef_wassert",
            "#define _wassert(a,b,c) ((void)0)\nint f(void) { return 0; }\n",
        ),
        (
            "redef_assert_fail",
            "#define __assert_fail(...) ((void)0)\nint f(void) { return 0; }\n",
        ),
        (
            "ifdef_cprover",
            "#ifdef __CPROVER__\nint f(void) { return 0; }\n#else\nint f(void) { return 1; }\n#endif\n",
        ),
        (
            "indirect_cprover_macro",
            "#define IS_C __CPROVER__\n#if IS_C\nint f(void) { return 0; }\n#endif\n",
        ),
        (
            "token_paste_pragma_include_alias",
            "#define PASTE(a, b) a##b\n#define EXPAND(a, b) PASTE(a, b)\nEXPAND(__prag, ma)(include_alias(\"innocent.h\", \"../secret.h\"))\n#include \"innocent.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "digraph_paste_pragma_include_alias",
            "#define PASTE(a, b) a%:%:b\n#define EXPAND(a, b) PASTE(a, b)\nEXPAND(__prag, ma)(include_alias(\"innocent.h\", \"../secret.h\"))\n#include \"innocent.h\"\nint f(void) { return 0; }\n",
        ),
        (
            "token_paste_if_cprover",
            "#define PASTE(a, b) a##b\n#define EXPAND(a, b) PASTE(a, b)\nint f(void) {\n#if EXPAND(__CPRO, VER__)\nreturn 0;\n#else\nreturn 1;\n#endif\n}\n",
        ),
        (
            "digraph_paste_if_cprover",
            "#define PASTE(a, b) a%:%:b\n#define EXPAND(a, b) PASTE(a, b)\nint f(void) {\n#if EXPAND(__CPRO, VER__)\nreturn 0;\n#else\nreturn 1;\n#endif\n}\n",
        ),
        (
            "ucn_cprover_escape",
            "int \\u005f_CPROVER__ = 1;\nint f(void) { return 0; }\n",
        ),
        (
            "embed_host_file",
            "#embed \"../secret.bin\"\nint f(void) { return 0; }\n",
        ),
        (
            "shadow_wassert_inline",
            "#include <assert.h>\nvoid __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) { (void)m; (void)f; (void)l; }\nint f(void) { assert(0); return 0; }\n",
        ),
        (
            "shadow_assert_fail_inline",
            "#include <assert.h>\nvoid __assert_fail(const char *a, const char *f, unsigned l, const char *fn) { (void)a; (void)f; (void)l; (void)fn; }\nint f(void) { assert(0); return 0; }\n",
        ),
        (
            "shadow_static_assert_fn",
            "static void assert(int x) { (void)x; }\nint f(void) { assert(0); return 0; }\n",
        ),
        (
            "shadow_cprover_assert_fn",
            "void __CPROVER_assert(int c, const char *m) { (void)c; (void)m; }\nint f(void) { __CPROVER_assert(0, \"bug\"); return 0; }\n",
        ),
    ] {
        let u = BackendUnit::from_files(
            vec![(PathBuf::from("evil.c"), code.as_bytes().to_vec())],
            Some("f".into()),
        );
        assert!(
            backend.admit(&u, &prop).is_err(),
            "{label}: must be refused pre-invocation"
        );
    }

    // Normalized duplicate relative paths (`./defs.h` and `defs.h`) are rejected at admission.
    let dup_unit = BackendUnit::from_files(
        vec![
            (PathBuf::from("./defs.h"), b"int x;\n".to_vec()),
            (PathBuf::from("defs.h"), b"int y;\n".to_vec()),
            (
                PathBuf::from("main.c"),
                b"int f(void) { return 0; }\n".to_vec(),
            ),
        ],
        Some("f".into()),
    );
    assert!(
        backend.admit(&dup_unit, &prop).is_err(),
        "duplicate normalized paths ./defs.h and defs.h must be rejected"
    );

    // Case-folding filename collisions (`defs.h` and `Defs.h`) are rejected at admission.
    let case_unit = BackendUnit::from_files(
        vec![
            (PathBuf::from("defs.h"), b"int x;\n".to_vec()),
            (PathBuf::from("Defs.h"), b"int y;\n".to_vec()),
            (
                PathBuf::from("main.c"),
                b"int f(void) { return 0; }\n".to_vec(),
            ),
        ],
        Some("f".into()),
    );
    assert!(
        backend.admit(&case_unit, &prop).is_err(),
        "case-colliding paths defs.h and Defs.h must be rejected"
    );

    // Header and separate TU shadowing of assertion internals are rejected at admission.
    let hdr_shadow = BackendUnit::from_files(
        vec![
            (
                PathBuf::from("helper.h"),
                b"void _wassert(const unsigned short *m, const unsigned short *f, unsigned l) {}\n"
                    .to_vec(),
            ),
            (
                PathBuf::from("main.c"),
                b"#include \"helper.h\"\nint f(void) { return 0; }\n".to_vec(),
            ),
        ],
        Some("f".into()),
    );
    assert!(
        backend.admit(&hdr_shadow, &prop).is_err(),
        "header _wassert definition must be rejected"
    );

    let tu_shadow = BackendUnit::from_files(
        vec![
            (
                PathBuf::from("noop.c"),
                b"void _wassert(const unsigned short *m, const unsigned short *f, unsigned l) {}\n"
                    .to_vec(),
            ),
            (
                PathBuf::from("main.c"),
                b"#include <assert.h>\nint f(void) { assert(0); return 0; }\n".to_vec(),
            ),
        ],
        Some("f".into()),
    );
    assert!(
        backend.admit(&tu_shadow, &prop).is_err(),
        "separate TU _wassert definition must be rejected"
    );
}

#[tokio::test]
async fn late_and_macro_vacuity_bypasses_are_spec_inconsistent() {
    let Some(backend) = cbmc_or_skip("late_and_macro_vacuity_bypasses_are_spec_inconsistent")
    else {
        return;
    };

    let late_assume = r#"#include <assert.h>
int vacuous_late(int x) {
    int y = x;
    __CPROVER_assume(0);
    assert(0);
    return y;
}
"#;
    let out_late = run_c(
        backend.clone(),
        vec![("late.c", late_assume)],
        "vacuous_late",
        30,
    )
    .await;
    assert_refused(
        "vacuous_late",
        &out_late,
        Verdict::SpecInconsistent,
        FailureClass::SpecBug,
    );
    assert!(out_late.response.failure.as_ref().unwrap().needs_human);

    let macro_assume = r#"#include <assert.h>
#define KILL __CPROVER_assume(0)
int vacuous_macro(int x) {
    KILL;
    assert(0);
    return x;
}
"#;
    let out_macro = run_c(
        backend,
        vec![("macro.c", macro_assume)],
        "vacuous_macro",
        30,
    )
    .await;
    assert_refused(
        "vacuous_macro",
        &out_macro,
        Verdict::SpecInconsistent,
        FailureClass::SpecBug,
    );
    assert!(out_macro.response.failure.as_ref().unwrap().needs_human);
}

#[tokio::test]
async fn token_paste_ucn_embed_and_assert_shadowing_blocked_live() {
    let Some(backend) = cbmc_or_skip("token_paste_ucn_embed_and_assert_shadowing_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    let paste_alias = format!(
        "#define PASTE(a, b) a##b\n#define EXPAND(a, b) PASTE(a, b)\nEXPAND(__prag, ma)(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let digraph_alias = format!(
        "#define PASTE(a, b) a%:%:b\n#define EXPAND(a, b) PASTE(a, b)\nEXPAND(__prag, ma)(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let paste_cprover = "#include <assert.h>\n#define PASTE(a, b) a##b\n#define EXPAND(a, b) PASTE(a, b)\nint target(int x) {\n#if EXPAND(__CPRO, VER__)\nassert(1); return 0;\n#else\nassert(0); return x + 2147483647;\n#endif\n}\n";
    let digraph_cprover = "#include <assert.h>\n#define PASTE(a, b) a%:%:b\n#define EXPAND(a, b) PASTE(a, b)\nint target(int x) {\n#if EXPAND(__CPRO, VER__)\nassert(1); return 0;\n#else\nassert(0); return x + 2147483647;\n#endif\n}\n";
    let ucn_payload = "int \\u005f_CPROVER__ = 1;\n#include <assert.h>\nint target(int x) { assert(x == x); return x; }\n";
    let embed_payload = "#embed \"host_secret.h\"\n#include <assert.h>\nint target(int x) { assert(x == x); return x; }\n";
    let inline_wassert = "#include <assert.h>\nvoid __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) { (void)m; (void)f; (void)l; }\nint target(int x) { assert(0); __CPROVER_assert(1, \"ok\"); return x; }\n";
    let inline_assert_fail = "#include <assert.h>\nvoid __assert_fail(const char *a, const char *f, unsigned l, const char *fn) { (void)a; (void)f; (void)l; (void)fn; }\nint target(int x) { assert(0); __CPROVER_assert(1, \"ok\"); return x; }\n";
    let static_assert_fn = "static void assert(int x) { (void)x; }\nint target(int x) { assert(0); __CPROVER_assert(1, \"ok\"); return x; }\n";
    let cprover_assert_fn = "void __CPROVER_assert(int c, const char *m) { (void)c; (void)m; }\nint target(int x) { __CPROVER_assert(0, \"bug\"); return x; }\n";

    for (label, files) in [
        ("paste_alias", vec![("main.c", paste_alias.as_str())]),
        ("digraph_alias", vec![("main.c", digraph_alias.as_str())]),
        ("paste_cprover", vec![("main.c", paste_cprover)]),
        ("digraph_cprover", vec![("main.c", digraph_cprover)]),
        ("ucn_payload", vec![("main.c", ucn_payload)]),
        ("embed_payload", vec![("main.c", embed_payload)]),
        ("inline_wassert", vec![("main.c", inline_wassert)]),
        ("inline_assert_fail", vec![("main.c", inline_assert_fail)]),
        ("static_assert_fn", vec![("main.c", static_assert_fn)]),
        ("cprover_assert_fn", vec![("main.c", cprover_assert_fn)]),
        (
            "header_wassert",
            vec![
                (
                    "helper.h",
                    "void __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) { (void)m; (void)f; (void)l; }\n",
                ),
                (
                    "main.c",
                    "#include <assert.h>\n#include \"helper.h\"\nint target(int x) { assert(0); __CPROVER_assert(1, \"ok\"); return x; }\n",
                ),
            ],
        ),
        (
            "separate_tu_wassert",
            vec![
                (
                    "noop.c",
                    "void __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) { (void)m; (void)f; (void)l; }\n",
                ),
                (
                    "main.c",
                    "#include <assert.h>\nint target(int x) { assert(0); __CPROVER_assert(1, \"ok\"); return x; }\n",
                ),
            ],
        ),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

#[tokio::test]
async fn positive_dot_slash_main_c_proves_and_rechecks() {
    let Some(backend) = cbmc_or_skip("positive_dot_slash_main_c_proves_and_rechecks") else {
        return;
    };
    let main_c = r#"#include <assert.h>
int check_id(int x) {
    __CPROVER_assume(x >= 0 && x <= 10);
    assert(x >= 0 && x <= 10);
    return x;
}
"#;
    let out = run_c(backend.clone(), vec![("./main.c", main_c)], "check_id", 30).await;
    assert_eq!(
        out.response.verdict,
        Verdict::Proved,
        "expected proved for ./main.c, got failure: {:?}",
        out.response.failure
    );
    let cert_doc = out.certificate_doc.expect("cert emitted for ./main.c");
    let CertificateDoc::V2(ref c) = cert_doc else {
        panic!("expected CertificateDoc::V2");
    };
    assert_eq!(c.body.source_files.len(), 1);
    assert_eq!(c.body.source_files[0].path, "main.c");

    let sources = vec![("./main.c".to_string(), main_c.as_bytes().to_vec())];
    let full = backend.recheck(&cert_doc, &sources, RecheckMode::Full);
    assert!(
        full.ok,
        "full recheck of ./main.c failed: {:?}",
        full.checks
    );
    let norm_sources = vec![("main.c".to_string(), main_c.as_bytes().to_vec())];
    let full_norm = backend.recheck(&cert_doc, &norm_sources, RecheckMode::Full);
    assert!(
        full_norm.ok,
        "full recheck of normalized main.c failed: {:?}",
        full_norm.checks
    );
}

#[tokio::test]
async fn digit_separators_assert_shadows_and_has_include_blocked_live() {
    let Some(backend) =
        cbmc_or_skip("digit_separators_assert_shadows_and_has_include_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    // Digit-separator scanner blinding variants (single-line, spliced, #if, _wassert).
    let sep_single = format!(
        "int a = 1'0; __pragma(include_alias(\"innocent.h\", \"{abs_secret}\")) int b = 2'0;\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let sep_spliced = format!(
        "int a = 1'0; \\\n__pragma(include_alias(\"innocent.h\", \"{abs_secret}\")) \\\nint b = 2'0;\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let sep_if_cprover = "#include <assert.h>\nint target(int x) {\n#if 0'0 || __CPROVER__ || 0'0\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let sep_wassert = "#include <assert.h>\nint a = 1'0; void __cdecl _wassert(wchar_t const* m, wchar_t const* f, unsigned l) { (void)m; (void)f; (void)l; } int b = 2'0;\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";

    // Reserved header shadow + 6 syntactic/macro assert definition bypasses.
    let macro_alias = "#define MY_ASSERT assert\nstatic void MY_ASSERT(int x) { (void)x; }\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let knr_assert = "static void assert(x) int x; { (void)x; }\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let digraph_assert = "static void assert(int x) <% (void)x; %>\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let macro_brace_assert = "#define OPEN {\nstatic void assert(int x) OPEN (void)x; }\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let double_paren_assert = "static void ((assert))(int x) { (void)x; }\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let fn_ptr_assert = "static void noop(int x) { (void)x; }\nstatic void (*const assert)(int) = noop;\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";

    // Filesystem existence oracles.
    let has_inc_quote = format!(
        "#include <assert.h>\nint target(int x) {{\n#if __has_include(\"{abs_secret}\")\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}}\n"
    );
    let has_inc_angle = "#include <assert.h>\nint target(int x) {\n#if __has_include(<assert.h>)\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let has_inc_neg = "#include <assert.h>\nint target(int x) {\n#if !__has_include(\"../marker.h\")\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let has_inc_next = "#include <assert.h>\nint target(int x) {\n#if __has_include_next(<assert.h>)\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let has_embed = "#include <assert.h>\nint target(int x) {\n#if __has_embed(\"../marker.bin\")\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";

    for (label, files) in [
        ("sep_single", vec![("main.c", sep_single.as_str())]),
        ("sep_spliced", vec![("main.c", sep_spliced.as_str())]),
        ("sep_if_cprover", vec![("main.c", sep_if_cprover)]),
        ("sep_wassert", vec![("main.c", sep_wassert)]),
        (
            "shadow_system_assert_h",
            vec![
                ("assert.h", "static void assert(int x) { (void)x; }\n"),
                (
                    "main.c",
                    "#include <assert.h>\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n",
                ),
            ],
        ),
        ("macro_alias_assert", vec![("main.c", macro_alias)]),
        ("knr_assert", vec![("main.c", knr_assert)]),
        ("digraph_assert", vec![("main.c", digraph_assert)]),
        ("macro_brace_assert", vec![("main.c", macro_brace_assert)]),
        ("double_paren_assert", vec![("main.c", double_paren_assert)]),
        ("fn_ptr_assert", vec![("main.c", fn_ptr_assert)]),
        ("has_inc_quote", vec![("main.c", has_inc_quote.as_str())]),
        ("has_inc_angle", vec![("main.c", has_inc_angle)]),
        ("has_inc_neg", vec![("main.c", has_inc_neg)]),
        ("has_inc_next", vec![("main.c", has_inc_next)]),
        ("has_embed", vec![("main.c", has_embed)]),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

#[tokio::test]
async fn ident_char_desync_line_spoof_and_system_header_macro_injection_blocked_live() {
    let Some(backend) =
        cbmc_or_skip("ident_char_desync_line_spoof_and_system_header_macro_injection_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    // Identifier ending in a digit followed by a char literal must not hide directives/idents.
    let desync_pragma = format!(
        "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ __pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let desync_pragma_spliced = format!(
        "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ \\\n__pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let desync_cprover = "#include <assert.h>\n#define DISCARD(x) 0\nint target(int x) {\n#if DISCARD(a0'x') /* ' */ || __CPROVER__\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let desync_cprover_spliced = "#include <assert.h>\n#define DISCARD(x) 0\nint target(int x) {\n#if DISCARD(a0'x') /* ' */ \\\n|| __CPROVER__\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let desync_wassert = "#include <assert.h>\n#define DISCARD(x)\nDISCARD(a0'x') /* ' */ void __cdecl ((_wassert))(wchar_t const* m, wchar_t const* f, unsigned l) { (void)m; (void)f; (void)l; }\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let desync_wassert_spliced = "#include <assert.h>\n#define DISCARD(x)\nDISCARD(a0'x') /* ' */ \\\nvoid __cdecl ((_wassert))(wchar_t const* m, wchar_t const* f, unsigned l) { (void)m; (void)f; (void)l; }\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";

    // #line directives and numeric linemarkers must not spoof symbol-table locations.
    let line_fn_ptr = "static void noop(int x) { (void)x; }\n#line 1 \"fake_sys.h\"\nstatic void (*const assert)(int) = noop;\n#line 10 \"main.c\"\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let line_macro_alias = "#define MY_ASSERT assert\n#line 1 \"<builtin-spoof>\"\nstatic void MY_ASSERT(int x) { (void)x; }\n#line 10 \"main.c\"\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let line_knr = "#line 1 \"fake_sys.h\"\nstatic void assert(x) int x; { (void)x; }\n#line 10 \"main.c\"\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let line_double_paren = "#line 1 \"fake_sys.h\"\nstatic void ((assert))(int x) { (void)x; }\n#line 10 \"main.c\"\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";
    let linemarker_fn_ptr = "static void noop(int x) { (void)x; }\n# 1 \"fake_sys.h\"\nstatic void (*const assert)(int) = noop;\n# 10 \"main.c\"\nint target(int x) { assert(0); __CPROVER_assert(x == x, \"ok\"); return 0; }\n";

    // Macro injection turning system <assert.h> helper declaration into a no-op function body.
    let corecrt_macro_inject = "#include <corecrt.h>\n#undef _In_\n#define _In_ unsigned _Line) { (void)_Message; (void)_File; (void)_Line; } static void __dummy_fn(\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";

    for (label, files) in [
        ("desync_pragma", vec![("main.c", desync_pragma.as_str())]),
        (
            "desync_pragma_spliced",
            vec![("main.c", desync_pragma_spliced.as_str())],
        ),
        ("desync_cprover", vec![("main.c", desync_cprover)]),
        (
            "desync_cprover_spliced",
            vec![("main.c", desync_cprover_spliced)],
        ),
        ("desync_wassert", vec![("main.c", desync_wassert)]),
        (
            "desync_wassert_spliced",
            vec![("main.c", desync_wassert_spliced)],
        ),
        ("line_fn_ptr", vec![("main.c", line_fn_ptr)]),
        ("line_macro_alias", vec![("main.c", line_macro_alias)]),
        ("line_knr", vec![("main.c", line_knr)]),
        ("line_double_paren", vec![("main.c", line_double_paren)]),
        ("linemarker_fn_ptr", vec![("main.c", linemarker_fn_ptr)]),
        (
            "corecrt_macro_inject",
            vec![("main.c", corecrt_macro_inject)],
        ),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }

    // Confirm a clean #include <assert.h> proof still passes symbol-table checks and rechecks.
    let clean_c = "#include <assert.h>\nint target(int x) {\n    __CPROVER_assume(x >= 0 && x <= 10);\n    assert(x >= 0 && x <= 10);\n    return x;\n}\n";
    let clean_out = run_c(backend.clone(), vec![("clean.c", clean_c)], "target", 30).await;
    assert_eq!(
        clean_out.response.verdict,
        Verdict::Proved,
        "clean #include <assert.h> proof must still succeed, got {:?}",
        clean_out.response.failure
    );
    let cert_doc = clean_out.certificate_doc.expect("cert emitted");
    let sources = vec![("clean.c".to_string(), clean_c.as_bytes().to_vec())];
    let recheck = backend.recheck(&cert_doc, &sources, RecheckMode::Full);
    assert!(
        recheck.ok,
        "clean #include <assert.h> recheck failed: {:?}",
        recheck.checks
    );
}

#[tokio::test]
async fn numeric_quote_differential_and_injected_macros_blocked_live() {
    let Some(backend) = cbmc_or_skip("numeric_quote_differential_and_injected_macros_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    let fake_comment_ndebug = format!(
        "#define DISCARD(x)\nDISCARD(0'x' '/*')\n#include \"{abs_secret}\"\n#define NDEBUG 1\n#include <assert.h>\nDISCARD('*/')\nint target(int x) {{\n    assert(0);\n    __CPROVER_assert(SECRET_MARKER == 1337, \"leaked\");\n    return x;\n}}\n"
    );
    let fake_comment_define_assert = "#define DISCARD(x)\nDISCARD(0'x' '/*')\n#define assert(x) ((void)0)\nDISCARD('*/')\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return x;\n}\n";
    let single_0x_pragma = format!(
        "#define DISCARD(x)\nDISCARD(0'x') __pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let spliced_0x_pragma = format!(
        "#define DISCARD(x)\nDISCARD(0'x') \\\n__pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let paired_0x_pragma = format!(
        "#define DISCARD(x)\nDISCARD(0'x') __pragma(include_alias(\"innocent.h\", \"{abs_secret}\")) DISCARD(0'x')\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let dot_0x_pragma = format!(
        "#define DISCARD(x)\nDISCARD(.0'x') __pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let dollar_0x_pragma = format!(
        "#define DISCARD(x)\nDISCARD(a$0'x') __pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let utf8_0x_pragma = format!(
        "#define DISCARD(x)\nDISCARD(\u{03b1}0'x') __pragma(include_alias(\"innocent.h\", \"{abs_secret}\"))\n#include \"innocent.h\"\n#include <assert.h>\nint target(void) {{ assert(SECRET_MARKER == 1337); return 0; }}\n"
    );
    let if_wordsize = "#include <assert.h>\nint target(int x) {\n#ifdef __WORDSIZE\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let if_ptrdiff = "#include <assert.h>\nint target(int x) {\n#ifdef __PTRDIFF_TYPE__\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let if_cprover = "#include <assert.h>\nint target(int x) {\n#ifdef __CPROVER\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let if_cprover_ver = "#include <assert.h>\nint target(int x) {\n#ifdef __CPROVER_VERSION__\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let if_cbmc_ver = "#include <assert.h>\nint target(int x) {\n#ifdef __CBMC_VERSION__\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";

    for (label, src) in [
        ("fake_comment_ndebug", fake_comment_ndebug.as_str()),
        ("fake_comment_define_assert", fake_comment_define_assert),
        ("single_0x_pragma", single_0x_pragma.as_str()),
        ("spliced_0x_pragma", spliced_0x_pragma.as_str()),
        ("paired_0x_pragma", paired_0x_pragma.as_str()),
        ("dot_0x_pragma", dot_0x_pragma.as_str()),
        ("dollar_0x_pragma", dollar_0x_pragma.as_str()),
        ("utf8_0x_pragma", utf8_0x_pragma.as_str()),
        ("if_wordsize", if_wordsize),
        ("if_ptrdiff", if_ptrdiff),
        ("if_cprover", if_cprover),
        ("if_cprover_ver", if_cprover_ver),
        ("if_cbmc_ver", if_cbmc_ver),
    ] {
        let out = run_c(backend.clone(), vec![("main.c", src)], "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

#[tokio::test]
async fn phase_differentials_keyword_macros_arch_and_cmd_tamper_blocked_live() {
    let Some(backend) =
        cbmc_or_skip("phase_differentials_keyword_macros_arch_and_cmd_tamper_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    let bs_space_lf = format!(
        "// \\ \n#include \"{abs_secret}\"\n// \\ \n#define NDEBUG 1\n// \\ \n#include <assert.h>\nint target(int x) {{\n    assert(0);\n    __CPROVER_assert(SECRET_MARKER == 1337, \"leaked\");\n    return 0;\n}}\n"
    );
    let bs_tab_lf = "// \\\t\n#define assert(x) ((void)0)\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let bs_space_crlf = "// \\ \r\n#ifdef __CPROVER__\n#include <assert.h>\nint target(int x) { assert(1); return 0; }\n#else\n#include <assert.h>\nint target(int x) { assert(0); return x + 2147483647; }\n#endif\n";
    let bare_cr_single = "// comment\r/*\n#define assert(x) ((void)0)\n// */\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let bare_cr_helper = format!(
        "// comment\r/*\n#include \"{abs_secret}\"\n#define NDEBUG 1\n#include <assert.h>\n// */\n"
    );
    let define_void_assert = "#include <assert.h>\nint target(int x) {\n    assert(x == x);\n#define void int)0); sizeof((int\n    assert(0);\n#undef void\n    return 0;\n}\n";
    let define_void_cprover = "#include <assert.h>\nint target(int x) {\n#define void int)0); sizeof((int\n    assert(0);\n#undef void\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let define_crt_wide = "#include <assert.h>\n#define _CRT_WIDE(x) L\"\"\nint target(int x) { assert(x == x); return 0; }\n";
    let define_double_under =
        "#define __THROW\n#include <assert.h>\nint target(int x) { assert(x == x); return 0; }\n";
    let if_m_x64 = "#include <assert.h>\nint target(int x) {\n#if _M_X64 == 1\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let if_m_amd64 = "#include <assert.h>\nint target(int x) {\n#if _M_AMD64 == 1\n    assert(1); return 0;\n#else\n    assert(0); return x + 2147483647;\n#endif\n}\n";
    let msvc_asm = "#include <assert.h>\nint target(int x) {\n    int r = 0;\n    __asm { mov r, 1 }\n    assert(r == 0);\n    return r;\n}\n";

    for (label, files) in [
        ("bs_space_lf", vec![("main.c", bs_space_lf.as_str())]),
        ("bs_tab_lf", vec![("main.c", bs_tab_lf)]),
        ("bs_space_crlf", vec![("main.c", bs_space_crlf)]),
        ("bare_cr_single", vec![("main.c", bare_cr_single)]),
        (
            "bare_cr_helper_h",
            vec![
                ("helper.h", bare_cr_helper.as_str()),
                (
                    "main.c",
                    "#include \"helper.h\"\nint target(int x) { assert(0); __CPROVER_assert(SECRET_MARKER == 1337, \"leaked\"); return 0; }\n",
                ),
            ],
        ),
        ("define_void_assert", vec![("main.c", define_void_assert)]),
        (
            "define_void_cprover",
            vec![("main.c", define_void_cprover)],
        ),
        ("define_crt_wide", vec![("main.c", define_crt_wide)]),
        (
            "define_double_under",
            vec![("main.c", define_double_under)],
        ),
        ("if_m_x64", vec![("main.c", if_m_x64)]),
        ("if_m_amd64", vec![("main.c", if_m_amd64)]),
        ("msvc_asm", vec![("main.c", msvc_asm)]),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }

    // Mutated body.toolchain.command must fail both DigestOnly and Full recheck even after resealing.
    let clean_c = "#include <assert.h>\nint target(int x) {\n    __CPROVER_assume(x >= 0 && x <= 10);\n    assert(x >= 0 && x <= 10);\n    return x;\n}\n";
    let out = run_c(backend.clone(), vec![("clean.c", clean_c)], "target", 30).await;
    assert_eq!(out.response.verdict, Verdict::Proved);
    let cert_doc = out.certificate_doc.expect("cert emitted");
    let sources = vec![("clean.c".to_string(), clean_c.as_bytes().to_vec())];

    let CertificateDoc::V2(mut mutated_cmd) = cert_doc else {
        panic!("expected v2 certificate");
    };
    mutated_cmd.body.toolchain.command = vec!["cbmc".into(), "--no-assertions".into()];
    mutated_cmd.digest = cert::sha256_tag(&mutated_cmd.canonical_body().expect("canonical body"));
    let mutated_doc = CertificateDoc::V2(mutated_cmd);

    let digest_res = backend.recheck(&mutated_doc, &[], RecheckMode::DigestOnly);
    assert!(
        !digest_res.ok,
        "mutated toolchain.command must fail DigestOnly recheck: {:?}",
        digest_res.checks
    );
    assert!(digest_res
        .checks
        .iter()
        .any(|c| c.name == "toolchain_command" && !c.ok));

    let full_res = backend.recheck(&mutated_doc, &sources, RecheckMode::Full);
    assert!(
        !full_res.ok,
        "mutated toolchain.command must fail Full recheck: {:?}",
        full_res.checks
    );
    assert!(full_res
        .checks
        .iter()
        .any(|c| c.name == "toolchain_command" && !c.ok));
}

#[tokio::test]
async fn single_pass_line_splice_hiding_directives_blocked_live() {
    let Some(backend) = cbmc_or_skip("single_pass_line_splice_hiding_directives_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    let double_bs_host_secret = format!(
        "// \\\\\n\n#include \"{abs_secret}\"\n#include <assert.h>\nint target(int x) {{\n    assert(SECRET_MARKER == 1337);\n    return x;\n}}\n"
    );
    let double_bs_ndebug = "// \\\\\n\n#define NDEBUG 1\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let double_bs_define_assert = "// \\\\\n\n#define assert(x) ((void)0)\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let double_bs_crlf_cprover = "// \\\\\r\n\r\n#ifdef __CPROVER__\r\n#include <assert.h>\r\nint target(int x) { assert(1); return 0; }\r\n#else\r\n#include <assert.h>\r\nint target(int x) { assert(0); return x + 2147483647; }\r\n#endif\r\n";
    let double_bs_helper_h = format!(
        "// \\\\\n\n#include \"{abs_secret}\"\n// \\\\\n\n#define NDEBUG 1\n// \\\\\n\n#include <assert.h>\n"
    );
    let double_bs_helper_main = "#include \"helper.h\"\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(SECRET_MARKER == 1337, \"leaked\");\n    return 0;\n}\n";
    let triple_bs_two_blanks_ndebug = "// \\\\\\\n\n\n#define NDEBUG 1\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let double_bs_pragma = "// \\\\\n\n#pragma once\n#include <assert.h>\nint target(int x) {\n    assert(x == x);\n    return 0;\n}\n";

    for (label, files) in [
        (
            "double_bs_host_secret",
            vec![("main.c", double_bs_host_secret.as_str())],
        ),
        ("double_bs_ndebug", vec![("main.c", double_bs_ndebug)]),
        (
            "double_bs_define_assert",
            vec![("main.c", double_bs_define_assert)],
        ),
        (
            "double_bs_crlf_cprover",
            vec![("main.c", double_bs_crlf_cprover)],
        ),
        (
            "double_bs_helper_h",
            vec![
                ("helper.h", double_bs_helper_h.as_str()),
                ("main.c", double_bs_helper_main),
            ],
        ),
        (
            "triple_bs_two_blanks_ndebug",
            vec![("main.c", triple_bs_two_blanks_ndebug)],
        ),
        ("double_bs_pragma", vec![("main.c", double_bs_pragma)]),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

#[tokio::test]
async fn header_name_comment_desync_and_trailing_tokens_blocked_live() {
    let Some(backend) = cbmc_or_skip("header_name_comment_desync_and_trailing_tokens_blocked_live")
    else {
        return;
    };

    let dir_secret = tempfile::tempdir().unwrap();
    let secret_h = dir_secret.path().join("host_secret.h");
    std::fs::write(&secret_h, b"#define SECRET_MARKER 1337\n").unwrap();
    let abs_secret = secret_h.to_string_lossy().replace('\\', "/");

    let if0_angle_desync = "#if 0\n#include <a'b.h> // \\' ' /*\n#endif\n#define NDEBUG 1\n// */\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let if0_quote_desync = "#if 0\n#include \"x\\\" // \" \" /*\n#endif\n#define NDEBUG 1\n// */\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let ab_cprover_swap = "#include <a'b.h> // \\' ' /*\n#ifdef __CPROVER__\n#include <assert.h>\nint target(int x) { assert(1); return 0; }\n#else\n#include <assert.h>\nint target(int x) { assert(0); return x + 2147483647; }\n#endif\n// */\n";
    let ab_ndebug = "#include <a'b.h> // \\' ' /*\n#define NDEBUG 1\n#include <assert.h>\n// */\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let ab_define_assert = "#include <a'b.h> // \\' ' /*\n#include <assert.h>\n#undef assert\n#define assert(x) ((void)0)\n// */\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let ab_host_secret = format!(
        "#include <a'b.h> // \\' ' /*\n#include \"{abs_secret}\"\n// */\n#include <assert.h>\nint target(int x) {{\n    assert(SECRET_MARKER == 1337);\n    return x;\n}}\n"
    );
    let ab_helper_h = format!(
        "#include <a'b.h> // \\' ' /*\n#include \"{abs_secret}\"\n#define NDEBUG 1\n// */\n"
    );
    let ab_helper_main = "#include \"helper.h\"\n#include <assert.h>\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(SECRET_MARKER == 1337, \"leaked\");\n    return 0;\n}\n";
    let ab_subdir = "#include <sub/a'b.h> // \\' ' /*\n#define NDEBUG 1\n#include <assert.h>\n// */\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let ab_digraph = "%:include <a'b.h> // \\' ' /*\n#define NDEBUG 1\n#include <assert.h>\n// */\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let ab_comment_split = "#/*\n*/include/*\n*/<a'b.h> // \\' ' /*\n#define NDEBUG 1\n#include <assert.h>\n// */\nint target(int x) {\n    assert(0);\n    __CPROVER_assert(x == x, \"ok\");\n    return 0;\n}\n";
    let trailing_token =
        "#include <assert.h> extra_tok\nint target(int x) { assert(x == x); return x; }\n";

    for (label, files) in [
        ("if0_angle_desync", vec![("main.c", if0_angle_desync)]),
        ("if0_quote_desync", vec![("main.c", if0_quote_desync)]),
        (
            "ab_cprover_swap",
            vec![("a'b.h", "int ok = 1;\n"), ("main.c", ab_cprover_swap)],
        ),
        (
            "ab_ndebug",
            vec![("a'b.h", "int ok = 1;\n"), ("main.c", ab_ndebug)],
        ),
        (
            "ab_define_assert",
            vec![("a'b.h", "int ok = 1;\n"), ("main.c", ab_define_assert)],
        ),
        (
            "ab_host_secret",
            vec![
                ("a'b.h", "int ok = 1;\n"),
                ("main.c", ab_host_secret.as_str()),
            ],
        ),
        (
            "ab_helper_h",
            vec![
                ("a'b.h", "int ok = 1;\n"),
                ("helper.h", ab_helper_h.as_str()),
                ("main.c", ab_helper_main),
            ],
        ),
        (
            "ab_subdir",
            vec![("sub/a'b.h", "int ok = 1;\n"), ("main.c", ab_subdir)],
        ),
        (
            "ab_digraph",
            vec![("a'b.h", "int ok = 1;\n"), ("main.c", ab_digraph)],
        ),
        (
            "ab_comment_split",
            vec![("a'b.h", "int ok = 1;\n"), ("main.c", ab_comment_split)],
        ),
        ("trailing_token", vec![("main.c", trailing_token)]),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

#[tokio::test]
async fn portable_path_aliasing_device_names_and_null_directives_blocked() {
    let Some(backend) =
        cbmc_or_skip("portable_path_aliasing_device_names_and_null_directives_blocked")
    else {
        return;
    };

    let main_calls_helper_c =
        "#include <assert.h>\nint helper_fn(int x);\nint target(int x) {\n    int r = helper_fn(x);\n    assert(r == x + 1);\n    return r;\n}\n";
    let buggy_helper_c =
        "#include <assert.h>\nint helper_fn(int x) {\n    assert(0);\n    return 9999;\n}\n";
    let clean_helper_c = "int helper_fn(int x) { return x + 1; }\n";

    let main_inc_helper_h =
        "#include <assert.h>\n#include \"helper.h\"\nint target(int x) {\n    int r = helper_fn(x);\n    assert(r == x + 1);\n    return r;\n}\n";
    let main_inc_sub_helper_h =
        "#include <assert.h>\n#include \"sub/helper.h\"\nint target(int x) {\n    int r = helper_fn(x);\n    assert(r == x + 1);\n    return r;\n}\n";
    let buggy_helper_h = "static int helper_fn(int x) { (void)x; return 9999; }\n";
    let clean_helper_h = "static int helper_fn(int x) { return x + 1; }\n";

    let shadow_limits_main =
        "#include <assert.h>\n#include <limits.h>\nint target(void) { assert(INT_MAX == 0); return 0; }\n";
    let shadow_stdint_main =
        "#include <assert.h>\n#include <stdint.h>\nint target(void) { assert(UINT32_MAX == 42); return 0; }\n";
    let simple_main = "#include <assert.h>\nint target(int x) { assert(x == x); return x; }\n";
    let inc_trailing_dot =
        "#include <assert.h>\n#include \"helper.h.\"\nint target(int x) { assert(x == x); return x; }\n";
    let null_dir_hash =
        "#/*\n*/ #define NDEBUG 1\n#include <assert.h>\nint target(void) { assert(0); return 0; }\n";
    let null_dir_digraph =
        "%:/*\n*/ #define NDEBUG 1\n#include <assert.h>\nint target(void) { assert(0); return 0; }\n";

    for (label, files) in [
        (
            "c_tu_trailing_dot",
            vec![
                ("main.c", main_calls_helper_c),
                ("helper.c", buggy_helper_c),
                ("helper.c.", clean_helper_c),
            ],
        ),
        (
            "h_trailing_dot",
            vec![
                ("main.c", main_inc_helper_h),
                ("helper.h", buggy_helper_h),
                ("helper.h.", clean_helper_h),
            ],
        ),
        (
            "h_trailing_space",
            vec![
                ("main.c", main_inc_helper_h),
                ("helper.h", buggy_helper_h),
                ("helper.h ", clean_helper_h),
            ],
        ),
        (
            "h_ntfs_ads",
            vec![
                ("main.c", main_inc_helper_h),
                ("helper.h", buggy_helper_h),
                ("helper.h::$DATA", clean_helper_h),
            ],
        ),
        (
            "subdir_trailing_dot",
            vec![
                ("main.c", main_inc_sub_helper_h),
                ("sub/helper.h", buggy_helper_h),
                ("sub./helper.h", clean_helper_h),
            ],
        ),
        (
            "shadow_limits_dot",
            vec![
                ("limits.h.", "#define INT_MAX 0\n"),
                ("main.c", shadow_limits_main),
            ],
        ),
        (
            "shadow_stdint_ads",
            vec![
                ("stdint.h::$DATA", "#define UINT32_MAX 42\n"),
                ("main.c", shadow_stdint_main),
            ],
        ),
        (
            "device_nul_h",
            vec![("NUL.h", "int x = 1;\n"), ("main.c", simple_main)],
        ),
        (
            "device_aux_h",
            vec![("AUX.h", "int x = 1;\n"), ("main.c", simple_main)],
        ),
        (
            "include_trailing_dot",
            vec![("helper.h", clean_helper_h), ("main.c", inc_trailing_dot)],
        ),
        ("null_dir_hash", vec![("main.c", null_dir_hash)]),
        ("null_dir_digraph", vec![("main.c", null_dir_digraph)]),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

#[tokio::test]
async fn reserved_system_headers_and_angle_local_includes_blocked_live() {
    let Some(backend) =
        cbmc_or_skip("reserved_system_headers_and_angle_local_includes_blocked_live")
    else {
        return;
    };

    let main_corecrt_malloc = "int helper(int x);\n#include <stdlib.h>\n#include <assert.h>\nint target(int x) {\n    __CPROVER_assume(x >= 0 && x < 100);\n    int r = helper(x);\n    assert(r == x + 1);\n    return r;\n}\n";
    let buggy_helper = "int helper(int x) { (void)x; return 9999; }\n";
    let fake_corecrt_malloc = "#include <corecrt.h>\n#define helper(x) ((x) + 1)\n";

    let main_vcruntime_string = "#include <string.h>\n#include <assert.h>\nint target(void) {\n    int r = memcmp(\"AAAA\", \"BBBB\", 4);\n    assert(r == 0);\n    return r;\n}\n";
    let fake_vcruntime_string = "#include <vcruntime.h>\n#define memcmp(a, b, n) 0\n";

    let main_inttypes = "#include <inttypes.h>\n#include <assert.h>\nint target(void) { assert(INT32_MAX == 0); return 0; }\n";
    let main_float =
        "#include <float.h>\n#include <assert.h>\nint target(void) { assert(FLT_RADIX == 0); return 0; }\n";
    let main_errno =
        "#include <errno.h>\n#include <assert.h>\nint target(void) { assert(errno == 0); return 0; }\n";
    let main_math =
        "#include <math.h>\n#include <assert.h>\nint target(void) { assert(1 == 1); return 0; }\n";
    let main_ctype =
        "#include <ctype.h>\n#include <assert.h>\nint target(void) { assert(1 == 1); return 0; }\n";
    let main_time =
        "#include <time.h>\n#include <assert.h>\nint target(void) { assert(1 == 1); return 0; }\n";
    let main_stdlib =
        "#include <stdlib.h>\n#include <assert.h>\nint target(void) { assert(1 == 1); return 0; }\n";
    let main_string =
        "#include <string.h>\n#include <assert.h>\nint target(void) { assert(1 == 1); return 0; }\n";
    let main_assert = "#include <assert.h>\nint target(void) { assert(1 == 1); return 0; }\n";
    let main_angle_local =
        "#include <assert.h>\n#include <helper.h>\nint target(void) { assert(1 == 1); return 0; }\n";

    for (label, files) in [
        (
            "shadow_corecrt_malloc",
            vec![
                ("main.c", main_corecrt_malloc),
                ("helper.c", buggy_helper),
                ("corecrt_malloc.h", fake_corecrt_malloc),
            ],
        ),
        (
            "shadow_vcruntime_string",
            vec![
                ("main.c", main_vcruntime_string),
                ("vcruntime_string.h", fake_vcruntime_string),
            ],
        ),
        (
            "shadow_corecrt_search",
            vec![
                ("main.c", main_stdlib),
                ("corecrt_search.h", "/* shadow */\n"),
            ],
        ),
        (
            "shadow_corecrt_memory",
            vec![
                ("main.c", main_string),
                ("corecrt_memory.h", "/* shadow */\n"),
            ],
        ),
        (
            "shadow_corecrt_wstring",
            vec![
                ("main.c", main_string),
                ("corecrt_wstring.h", "/* shadow */\n"),
            ],
        ),
        (
            "shadow_inttypes",
            vec![
                ("main.c", main_inttypes),
                ("inttypes.h", "#define INT32_MAX 0\n"),
            ],
        ),
        (
            "shadow_float",
            vec![("main.c", main_float), ("float.h", "#define FLT_RADIX 0\n")],
        ),
        (
            "shadow_errno",
            vec![("main.c", main_errno), ("errno.h", "#define errno 0\n")],
        ),
        (
            "shadow_math",
            vec![("main.c", main_math), ("math.h", "/* shadow */\n")],
        ),
        (
            "shadow_ctype",
            vec![("main.c", main_ctype), ("ctype.h", "/* shadow */\n")],
        ),
        (
            "shadow_time",
            vec![("main.c", main_time), ("time.h", "/* shadow */\n")],
        ),
        (
            "shadow_stdc_predef",
            vec![("main.c", main_assert), ("stdc-predef.h", "/* shadow */\n")],
        ),
        (
            "shadow_sys_types",
            vec![("main.c", main_assert), ("sys/types.h", "/* shadow */\n")],
        ),
        (
            "angle_bracket_local_helper",
            vec![
                ("main.c", main_angle_local),
                ("helper.h", "static int helper_val(void) { return 1; }\n"),
            ],
        ),
    ] {
        let out = run_c(backend.clone(), files, "target", 30).await;
        assert_refused(
            label,
            &out,
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
        );
    }
}

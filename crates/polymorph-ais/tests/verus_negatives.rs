//! Live integration and negative-control suite for the native Rust `VerusBackend`.
//!
//! Mirrors `POLYMORPH_REQUIRE_Z3=1`: when `verus` is absent and
//! `POLYMORPH_REQUIRE_VERUS` is unset, live tests emit a `SKIPPED` line on
//! stderr and return cleanly. When `POLYMORPH_REQUIRE_VERUS=1` is set, a
//! missing or broken `verus` installation panics loudly.

use std::sync::Arc;

use polymorph_ais::backend::{BackendRegistry, BackendUnit, ProofBackend};
use polymorph_ais::cert::{
    sha256_tag, ArtifactKind, CertificateDoc, DeductiveMechanism, RecheckMode, TrustTier,
    CERT_V2_FORMAT,
};
use polymorph_ais::driver::{self, BackendDriverConfig};
use polymorph_ais::types::{
    BackendSpec, Budget, Determinism, Emit, FailureClass, FileSpec, Property, PropertyKind,
    Request, Source, Verdict,
};
use polymorph_ais::verus_backend::{self, VerusBackend};

fn verus_or_skip(test: &str) -> Option<Arc<VerusBackend>> {
    match VerusBackend::resolve() {
        Ok(b) => Some(Arc::new(b)),
        Err(e) => {
            if std::env::var_os("POLYMORPH_REQUIRE_VERUS").is_some() {
                panic!("{test}: POLYMORPH_REQUIRE_VERUS is set but no `verus` resolved: {e}");
            }
            eprintln!(
                "SKIPPED {test}: no `verus` available ({e}); set POLYMORPH_REQUIRE_VERUS=1 to make this a failure"
            );
            None
        }
    }
}

fn rust_request(files: Vec<(&str, &str)>, entry: Option<&str>) -> Request {
    Request {
        source: Source {
            language: "rust".into(),
            files: files
                .into_iter()
                .map(|(path, text)| FileSpec {
                    path: path.into(),
                    text: Some(text.into()),
                })
                .collect(),
            entry: entry.map(ToOwned::to_owned),
        },
        property: Property {
            kind: PropertyKind::Postcondition,
            expr: None,
            assumptions: Vec::new(),
            at: None,
        },
        backend: BackendSpec {
            name: "verus".into(),
            binary: None,
            version: None,
        },
        budget: Budget {
            max_rounds: 2,
            solver_timeout_s: 30,
            token_budget: 0,
            total_wall_s: 120,
        },
        determinism: Determinism::default(),
        emit: vec![Emit::Certificate, Emit::Ledger],
    }
}

fn reseal_v2(cert: &mut polymorph_ais::cert::CertificateV2) {
    let canonical = cert.canonical_body().expect("canonical body");
    cert.digest = sha256_tag(&canonical);
}

#[test]
fn registry_resolves_verus_for_rust_only() {
    let desc = BackendRegistry::resolve("rust", "verus").expect("verus registered for rust");
    assert_eq!(desc.id, "verus");
    assert_eq!(desc.trust_tier, TrustTier::FormalDeductive);
    assert_eq!(desc.mechanism, DeductiveMechanism::NativeDeductive);
    assert!(BackendRegistry::resolve("ais-core", "verus").is_err());
    assert!(BackendRegistry::resolve("c", "verus").is_err());
    assert!(BackendRegistry::resolve("rust", "smtlib2").is_err());
}

#[tokio::test]
async fn positive_proof_emits_pinned_cert_v2_and_passes_recheck() {
    let Some(backend) = verus_or_skip("positive_proof_emits_pinned_cert_v2_and_passes_recheck")
    else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub fn sum_to(n: u64) -> (r: u64)
        requires n < 1000,
        ensures r == n * (n + 1) / 2,
    {
        let mut i: u64 = 0;
        let mut acc: u64 = 0;
        while i < n
            invariant
                i <= n,
                n < 1000,
                acc == i * (i + 1) / 2,
                2 * acc == i * (i + 1),
                acc <= i * 1000,
            decreases n - i,
        {
            let prev = i;
            i = i + 1;
            acc = acc + i;
            assert(i * (i + 1) == prev * (prev + 1) + 2 * i) by (nonlinear_arith)
                requires i == prev + 1;
        }
        acc
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("lib.rs", src)], Some("sum_to")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;

    assert_eq!(
        out.response.verdict,
        Verdict::Proved,
        "expected proved, got {:?}",
        out.response.failure
    );
    assert!(out.response.is_pass());
    assert_eq!(out.response.provenance.ais_version, "ais-2.0");
    assert!(out.certificate.is_none(), "verus emits v2, not v1");

    let doc = out.certificate_doc.expect("v2 certificate doc");
    let CertificateDoc::V2(ref c) = doc else {
        panic!("expected CertificateDoc::V2, got {}", doc.format());
    };
    assert_eq!(c.format, CERT_V2_FORMAT);
    assert_eq!(c.artifact_kind, ArtifactKind::RerunSpec);
    assert_eq!(c.body.trust_tier, TrustTier::FormalDeductive);
    assert_eq!(c.body.mechanism, DeductiveMechanism::NativeDeductive);
    assert_eq!(c.body.language, "rust");
    assert!(c.body.guards.vacuity_checked);
    assert!(c.body.guards.consistency_checked);
    assert_eq!(c.body.guards.unwinding_assertions_discharged, None);
    assert!(c.digest_ok());
    assert!(!c.body.obligations.is_empty());

    // Exact 5-component ToolchainPin sorted canonically with basename-only path hints.
    let roles: Vec<&str> = c
        .body
        .toolchain
        .components
        .iter()
        .map(|cp| cp.role.as_str())
        .collect();
    assert_eq!(
        roles,
        vec!["libvstd", "rust_verify", "verus", "vstd_vir", "z3"]
    );
    for cp in &c.body.toolchain.components {
        assert!(
            !cp.path_hint.contains('/'),
            "path_hint must be basename: {}",
            cp.path_hint
        );
        assert!(
            !cp.path_hint.contains('\\'),
            "path_hint must be basename: {}",
            cp.path_hint
        );
        assert!(cp.sha256.starts_with("sha256:"));
    }
    let tc_id = c
        .body
        .toolchain
        .toolchain_id
        .as_deref()
        .expect("toolchain_id must be present");
    assert!(
        !tc_id.contains("overridden by"),
        "toolchain_id must strip override suffix: {tc_id}"
    );

    let rerun: verus_backend::VerusRerunSpec =
        serde_json::from_slice(&c.decoded_blob().expect("decode blob")).expect("parse rerun spec");
    assert!(rerun.crate_type_lib);
    assert_eq!(rerun.entry_file, "lib.rs");
    assert_eq!(rerun.entry_fn, "sum_to");
    assert!(rerun.argv_template.iter().any(|a| a == "--crate-type=lib"));
    assert!(rerun
        .argv_template
        .iter()
        .any(|a| a == "--no-external-by-default"));
    assert!(rerun.argv_template.iter().any(|a| a == "--no-cheating"));
    assert!(c
        .body
        .toolchain
        .command
        .iter()
        .any(|a| a == "--no-external-by-default"));
    assert!(c
        .body
        .toolchain
        .command
        .iter()
        .any(|a| a == "--no-cheating"));

    let sources = vec![("lib.rs".to_string(), src.as_bytes().to_vec())];
    let full = backend.recheck(&doc, &sources, RecheckMode::Full);
    assert!(full.ok, "full recheck failed: {:?}", full.checks);
    assert!(full.checks.iter().any(|r| r.name == "verus_scan" && r.ok));
    assert!(full
        .checks
        .iter()
        .any(|r| r.name == "vacuity_probe" && r.ok));
    assert!(full.checks.iter().any(|r| r.name == "replay" && r.ok));

    let digest_only = backend.recheck(&doc, &[], RecheckMode::DigestOnly);
    assert!(
        digest_only.ok,
        "digest-only recheck failed: {:?}",
        digest_only.checks
    );
}

#[tokio::test]
async fn false_ensures_postcondition_refused_without_witnessed_ce() {
    let Some(backend) = verus_or_skip("false_ensures_postcondition_refused_without_witnessed_ce")
    else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub fn bad_add(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x + 2,
    {
        x + 1
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("bad_post.rs", src)], Some("bad_add")),
        backend,
        BackendDriverConfig::deterministic(),
    )
    .await;

    assert_eq!(out.response.verdict, Verdict::Disproved);
    assert!(!out.response.is_pass());
    assert!(out.certificate_doc.is_none());
    assert!(
        out.response.counterexamples.is_empty(),
        "must never fabricate counterexamples: {:?}",
        out.response.counterexamples
    );
    let failure = out.response.failure.expect("failure details");
    assert_eq!(failure.class, FailureClass::InsufficientInvariant);
    assert!(
        failure.message.contains("postcondition"),
        "expected postcondition span message, got: {}",
        failure.message
    );
}

#[tokio::test]
async fn unchecked_integer_overflow_refused() {
    let Some(backend) = verus_or_skip("unchecked_integer_overflow_refused") else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub fn overflow_add(x: u32) -> (r: u32)
        ensures r >= x,
    {
        x + 1
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("overflow.rs", src)], Some("overflow_add")),
        backend,
        BackendDriverConfig::deterministic(),
    )
    .await;

    assert_eq!(out.response.verdict, Verdict::Disproved);
    assert!(!out.response.is_pass());
    assert!(out.response.counterexamples.is_empty());
    let failure = out.response.failure.expect("failure details");
    assert!(
        failure.message.contains("arithmetic underflow/overflow"),
        "expected arithmetic overflow diagnostic, got: {}",
        failure.message
    );
}

#[tokio::test]
async fn cheat_and_axiom_smuggling_refused_pre_invocation() {
    let Some(backend) = verus_or_skip("cheat_and_axiom_smuggling_refused_pre_invocation") else {
        return;
    };

    let cases = [
        (
            "admit_call",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { admit(); } }\n",
        ),
        (
            "assume_call",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { assume(false); } }\n",
        ),
        (
            "qualified_admit",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { vstd::pervasive::admit(); } }\n",
        ),
        (
            "qualified_assume",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { verus_builtin::assume(false); } }\n",
        ),
        (
            "external_body_modern",
            "use vstd::prelude::*;\nverus! { #[verifier::external_body] pub fn f() ensures false {} }\n",
        ),
        (
            "external_legacy",
            "use vstd::prelude::*;\nverus! { #[verifier(external)] pub fn f() ensures false {} }\n",
        ),
        (
            "axiom_fn",
            "use vstd::prelude::*;\nverus! { pub axiom fn fake() ensures false; pub fn f() {} }\n",
        ),
        (
            "unsafe_block",
            "use vstd::prelude::*;\nverus! { pub fn f() { unsafe { let _ = 1; } } }\n",
        ),
        (
            "macro_rules",
            "use vstd::prelude::*;\nmacro_rules! sneak { () => {}; }\nverus! { pub fn f() { sneak!(); } }\n",
        ),
        (
            "include_macro",
            "use vstd::prelude::*;\nverus! { pub fn f() { include!(\"other.rs\"); } }\n",
        ),
        (
            "path_attr",
            "#[path = \"other.rs\"]\nmod other;\nuse vstd::prelude::*;\nverus! { pub fn f() {} }\n",
        ),
        (
            "paren_admit_call",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { proof { (admit)(); } } }\n",
        ),
        (
            "paren_assume_call",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { proof { ((assume))(false); } } }\n",
        ),
        (
            "raw_ident_admit",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { proof { r#admit(); } } }\n",
        ),
        (
            "fn_ptr_admit",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { let g = admit; g(); } }\n",
        ),
        (
            "raw_attr_external_body",
            "use vstd::prelude::*;\nverus! { #[verifier::r#external_body] pub fn f() ensures false {} }\n",
        ),
        (
            "raw_cfg_attr_external_body",
            "use vstd::prelude::*;\nverus! { #[r#cfg_attr(all(), verifier::external_body)] pub fn f() ensures false {} }\n",
        ),
        (
            "leading_colons_cfg_attr_external_body",
            "use vstd::prelude::*;\nverus! { #[::cfg_attr(all(), verifier::external_body)] pub fn f() ensures false {} }\n",
        ),
        (
            "verus_builtin_external_body",
            "use vstd::prelude::*;\nverus! { #[verus_builtin::external_body] pub fn f() ensures false {} }\n",
        ),
        (
            "builtin_external_body",
            "use vstd::prelude::*;\nverus! { #[builtin::external_body] pub fn f() ensures false {} }\n",
        ),
        (
            "leading_colons_verifier_trusted",
            "use vstd::prelude::*;\nverus! { #[::verifier::trusted] pub fn f() ensures false {} }\n",
        ),
        (
            "decl_macro_admit",
            "#![feature(decl_macro)]\nuse vstd::prelude::*;\nmacro cheat() { admit() }\nverus! { pub fn f() ensures false { proof { cheat!(); } } }\n",
        ),
        (
            "decl_macro_include",
            "#![feature(decl_macro)]\nuse vstd::prelude::*;\nmacro smuggle() { include!(\"other.rs\") }\nverus! { pub fn f() ensures false { proof { smuggle!(); } } }\n",
        ),
        (
            "decl_macro_unsafe",
            "#![feature(decl_macro)]\nuse vstd::prelude::*;\nmacro bad() { unsafe { let _ = 1; } }\nverus! { pub fn f() { bad!(); } }\n",
        ),
        (
            "use_include_alias_outer",
            "use core::include as my_inc;\nuse vstd::prelude::*;\nverus! { pub fn f() { my_inc!(\"other.rs\"); } }\n",
        ),
        (
            "use_include_alias_inner",
            "use vstd::prelude::*;\nverus! { use core::include as my_inc; pub fn f() { my_inc!(\"other.rs\"); } }\n",
        ),
        (
            "use_include_str_alias",
            "use core::include_str as grab;\nuse vstd::prelude::*;\nverus! { pub fn f() { let _ = grab!(\"secret.txt\"); } }\n",
        ),
        (
            "cfg_not_verus_keep_ghost",
            "use vstd::prelude::*;\nverus! { #[cfg(not(verus_keep_ghost))] pub fn f() ensures false {} pub fn decoy() ensures true {} }\n",
        ),
        (
            "cfg_false_with_decoy",
            "use vstd::prelude::*;\nverus! { #[cfg(false)] pub fn f() ensures false {} pub fn decoy() ensures true {} }\n",
        ),
        (
            "verus_builtin_assume_underscore",
            "use vstd::prelude::*;\nverus! { pub fn f() ensures false { proof { verus_builtin::assume_(false); } } }\n",
        ),
        (
            "use_assume_underscore_alias",
            "use verus_builtin::assume_ as sneak;\nuse vstd::prelude::*;\nverus! { pub fn f() ensures false { proof { sneak(false); } } }\n",
        ),
        (
            "assume_termination_loop",
            "use vstd::prelude::*;\nverus! { #[verifier::assume_termination] pub fn f() ensures false { loop {} } }\n",
        ),
        (
            "assume_termination_recursion",
            "use vstd::prelude::*;\nverus! { #[verifier::assume_termination] pub fn f() ensures false { f(); } }\n",
        ),
        (
            "outer_doc_include_str",
            "#[doc = include_str!(\"secret.txt\")]\nuse vstd::prelude::*;\nverus! { pub fn f() ensures true {} }\n",
        ),
        (
            "outer_cfg_attr_doc_include_str",
            "#[cfg_attr(all(), doc = include_str!(\"secret.txt\"))]\nuse vstd::prelude::*;\nverus! { pub fn f() ensures true {} }\n",
        ),
        (
            "inner_doc_include_str",
            "use vstd::prelude::*;\nverus! { #[doc = include_str!(\"secret.txt\")] pub fn f() ensures true {} }\n",
        ),
        (
            "inner_cfg_attr_doc_include_str",
            "use vstd::prelude::*;\nverus! { #[cfg_attr(all(), doc = include_str!(\"secret.txt\"))] pub fn f() ensures true {} }\n",
        ),
        (
            "cfg_macro_verus_keep_ghost",
            "use vstd::prelude::*;\nverus! { pub fn f(x: u32) -> (r: u32) ensures r == x { if cfg!(verus_keep_ghost) { x } else { x + 999999999 } } }\n",
        ),
        (
            "core_cfg_macro_verus_keep_ghost",
            "use vstd::prelude::*;\nverus! { pub fn f(x: u32) -> (r: u32) ensures r == x { if core::cfg!(verus_keep_ghost) { x } else { x + 999999999 } } }\n",
        ),
        (
            "use_core_cfg_alias",
            "use core::cfg as c;\nuse vstd::prelude::*;\nverus! { pub fn f(x: u32) -> (r: u32) ensures r == x { if c!(verus_keep_ghost) { x } else { x + 1 } } }\n",
        ),
        (
            "verus_keep_ghost_macro",
            "use vstd::prelude::*;\nverus_builtin_macros::verus_keep_ghost! { pub fn f() {} }\n",
        ),
        (
            "cfg_attr_not_verus_keep_ghost",
            "use vstd::prelude::*;\nverus! { #[cfg_attr(not(verus_keep_ghost), allow(dead_code))] pub fn f() ensures true {} }\n",
        ),
    ];

    for (label, src) in cases {
        let out = driver::run_with_backend(
            rust_request(vec![("cheat.rs", src)], Some("f")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?}",
            out.response.verdict
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let failure = out.response.failure.expect("failure");
        assert_eq!(
            failure.class,
            FailureClass::UnsupportedFeature,
            "{label}: unexpected failure class {:?}",
            failure.class
        );
        assert!(
            failure.message.contains("pre-admission scan"),
            "{label}: expected pre-admission refusal before Verus ran, got {}",
            failure.message
        );
        assert!(
            !failure.message.contains("unparseable_syntax"),
            "{label}: expected policy rule refusal, not syntax failure: {}",
            failure.message
        );
    }

    // Path traversal rejection at admission.
    for bad_path in ["../escape.rs", "/etc/passwd", "C:\\temp\\a.rs", "a\0b.rs"] {
        let unit = BackendUnit::from_files(
            vec![(bad_path.into(), b"verus! { pub fn f() {} }".to_vec())],
            Some("f".into()),
        );
        assert!(
            backend.admit(&unit, &Property::default()).is_err(),
            "must reject unsafe path {bad_path:?}"
        );
    }
}

#[tokio::test]
async fn vacuous_requires_spec_inconsistent_via_probe() {
    let Some(backend) = verus_or_skip("vacuous_requires_spec_inconsistent_via_probe") else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub fn impossible(x: i32) -> (r: i32)
        requires x < 0 && x > 5,
        ensures r == 42,
    {
        x
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("vacuous.rs", src)], Some("impossible")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;

    assert_eq!(
        out.response.verdict,
        Verdict::SpecInconsistent,
        "expected SpecInconsistent, got {:?} ({:?})",
        out.response.verdict,
        out.response.failure
    );
    let failure = out.response.failure.expect("failure");
    assert_eq!(failure.class, FailureClass::SpecBug);
    assert!(failure.needs_human);
    assert!(
        failure.message.contains("vacuity probe"),
        "expected vacuity probe explanation, got: {}",
        failure.message
    );

    let brace_cases = [
        (
            "single_brace_false",
            r#"use vstd::prelude::*;
verus! {
    pub fn impossible(x: i32)
        requires { false },
        ensures false,
    {
    }
}
"#,
        ),
        (
            "mixed_comma_and_brace_false",
            r#"use vstd::prelude::*;
verus! {
    pub fn impossible(x: i32)
        requires x >= 0, { x < 0 },
        ensures false,
    {
    }
}
"#,
        ),
    ];

    for (label, brace_src) in brace_cases {
        let out_brace = driver::run_with_backend(
            rust_request(vec![("vacuous_brace.rs", brace_src)], Some("impossible")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_eq!(
            out_brace.response.verdict,
            Verdict::SpecInconsistent,
            "{label}: expected SpecInconsistent, got {:?} ({:?})",
            out_brace.response.verdict,
            out_brace.response.failure
        );
        assert!(
            out_brace.certificate_doc.is_none(),
            "{label}: must not emit cert"
        );
        let f = out_brace.response.failure.expect("failure");
        assert_eq!(f.class, FailureClass::SpecBug, "{label}");
        assert!(f.needs_human, "{label}: must set needs_human");
    }

    let kw_ident_cases = [
        (
            "requires_unwinding_ident",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(unwinding: bool)
        requires unwinding == true, false,
        ensures false,
    {
    }
}
"#,
        ),
        (
            "requires_recommends_ident",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(recommends: bool)
        requires recommends == true, false,
        ensures false,
    {
    }
}
"#,
        ),
    ];

    for (label, kw_src) in kw_ident_cases {
        let out_kw = driver::run_with_backend(
            rust_request(vec![("vacuous_kw.rs", kw_src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_eq!(
            out_kw.response.verdict,
            Verdict::SpecInconsistent,
            "{label}: expected SpecInconsistent, got {:?} ({:?})",
            out_kw.response.verdict,
            out_kw.response.failure
        );
        assert!(
            out_kw.certificate_doc.is_none(),
            "{label}: must not emit cert"
        );
        let f = out_kw.response.failure.expect("failure");
        assert_eq!(f.class, FailureClass::SpecBug, "{label}");
        assert!(f.needs_human, "{label}: must set needs_human");
    }

    // Verus rejects `ensures` used as a parameter identifier in `requires` directly;
    // Confirm the scanner neither truncates it nor certifies it as proved.
    let ensures_ident_src = r#"use vstd::prelude::*;
verus! {
    pub fn target(ensures: bool)
        requires ensures == true, false,
        ensures false,
    {
    }
}
"#;
    let out_ens = driver::run_with_backend(
        rust_request(vec![("vacuous_ens.rs", ensures_ident_src)], Some("target")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(
        out_ens.response.verdict,
        Verdict::Unsupported,
        "requires_ensures_ident: expected Unsupported, got {:?} ({:?})",
        out_ens.response.verdict,
        out_ens.response.failure
    );
    assert!(
        out_ens.certificate_doc.is_none(),
        "requires_ensures_ident: must not emit cert"
    );
    let ens_msg = out_ens.response.failure.expect("failure").message;
    assert!(
        ens_msg.contains("expected an expression"),
        "requires_ensures_ident: expected Verus parse refusal, got: {ens_msg}"
    );

    // Nested mod `verus!` decoy + top-level `verus!` target must be rejected fail-closed.
    let nested_dup = r#"use vstd::prelude::*;
pub mod decoy {
    use vstd::prelude::*;
    verus! { pub fn target() ensures true {} }
}
verus! { pub fn target() requires false, ensures false {} }
"#;
    let out_dup = driver::run_with_backend(
        rust_request(vec![("nested_dup.rs", nested_dup)], Some("target")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(
        out_dup.response.verdict,
        Verdict::Unsupported,
        "duplicate nested entry_fn must be refused: {:?}",
        out_dup.response.failure
    );
    assert!(out_dup.certificate_doc.is_none());
    let dup_msg = out_dup.response.failure.expect("failure").message;
    assert!(
        dup_msg.contains("ambiguous"),
        "expected ambiguous entry refusal, got: {dup_msg}"
    );
}

#[tokio::test]
async fn vacuity_probe_structural_integrity_live() {
    let Some(backend) = verus_or_skip("vacuity_probe_structural_integrity_live") else {
        return;
    };

    // 1. Nested `mod` inside `verus!` shadowing `cond()` (direct + `use super::bad as cond;`) must be refused.
    let nested_shadow_cases = [
        (
            "nested_mod_inside_verus_shadow",
            r#"use vstd::prelude::*;
verus! {
    pub open spec fn cond() -> bool { true }
    pub mod inner {
        pub open spec fn cond() -> bool { false }
        pub fn target()
            requires cond(),
            ensures false,
        {}
    }
}
"#,
        ),
        (
            "nested_mod_inside_verus_use_alias",
            r#"use vstd::prelude::*;
verus! {
    pub open spec fn cond() -> bool { true }
    pub open spec fn bad() -> bool { false }
    pub mod inner {
        use super::bad as cond;
        pub fn target()
            requires cond(),
            ensures false,
        {}
    }
}
"#,
        ),
    ];
    for (label, src) in nested_shadow_cases {
        let out = driver::run_with_backend(
            rust_request(vec![("nested_shadow.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let msg = out.response.failure.expect("failure").message;
        assert!(
            msg.contains("nested"),
            "{label}: expected nested mod refusal, got: {msg}"
        );
    }

    // 2. Qualified `verus!` and raw byte/C string block-shift payloads must never prove.
    let block_shift_cases = [
        (
            "qualified_vstd_prelude_verus",
            r#"use vstd::prelude::*;
pub mod decoy {
    vstd::prelude::verus! {
        pub open spec fn cond() -> bool { true }
    }
}
verus! {
    pub open spec fn cond() -> bool { false }
    pub fn target()
        requires cond(),
        ensures false,
    {}
}
"#,
            Verdict::SpecInconsistent,
        ),
        (
            "qualified_builtin_macros_verus",
            r#"use vstd::prelude::*;
pub mod decoy {
    verus_builtin_macros::verus! {
        pub open spec fn cond() -> bool { true }
    }
}
verus! {
    pub open spec fn cond() -> bool { false }
    pub fn target()
        requires cond(),
        ensures false,
    {}
}
"#,
            Verdict::SpecInconsistent,
        ),
        (
            "raw_byte_string_shift",
            r##"use vstd::prelude::*;
pub mod decoy {
    use vstd::prelude::*;
    verus! {
        pub fn decoy_lit() {
            let _a = br#" " verus! { } " "#;
        }
        pub open spec fn cond() -> bool { true }
    }
}
verus! {
    pub open spec fn cond() -> bool { false }
    pub fn target()
        requires cond(),
        ensures false,
    {}
}
"##,
            Verdict::SpecInconsistent,
        ),
        (
            "raw_c_string_shift",
            r##"use vstd::prelude::*;
pub mod decoy {
    use vstd::prelude::*;
    verus! {
        pub fn decoy_lit() {
            let _a = cr#" " verus! { } " "#;
        }
        pub open spec fn cond() -> bool { true }
    }
}
verus! {
    pub open spec fn cond() -> bool { false }
    pub fn target()
        requires cond(),
        ensures false,
    {}
}
"##,
            Verdict::Unsupported,
        ),
    ];
    for (label, src, expected_verdict) in block_shift_cases {
        let out = driver::run_with_backend(
            rust_request(vec![("shift.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: MUST NOT prove vacuous ensures false"
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        assert_eq!(
            out.response.verdict, expected_verdict,
            "{label}: expected {expected_verdict:?}, got {:?} ({:?})",
            out.response.verdict, out.response.failure
        );
    }

    // 3. `no_unwind_when` parameter with `is` / `matches` must not truncate `requires`.
    let kw_cont_cases = [
        (
            "no_unwind_when_is_some",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(no_unwind_when: Option<u32>)
        requires true, no_unwind_when is Some, false,
        ensures false,
    {}
}
"#,
        ),
        (
            "no_unwind_when_matches_some",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(no_unwind_when: Option<u32>)
        requires true, no_unwind_when matches Some(_), false,
        ensures false,
    {}
}
"#,
        ),
    ];
    for (label, src) in kw_cont_cases {
        let out = driver::run_with_backend(
            rust_request(vec![("kw_cont.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: MUST NOT prove vacuous ensures false"
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        assert_eq!(
            out.response.verdict,
            Verdict::SpecInconsistent,
            "{label}: expected SpecInconsistent, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
    }

    // 4. Positive control: outer `pub mod inner { use vstd::prelude::*; verus! { pub fn target() ... } }` still proves and rechecks cleanly.
    let outer_mod_ok = r#"use vstd::prelude::*;
pub mod inner {
    use vstd::prelude::*;
    verus! {
        pub fn target(x: u32) -> (r: u32)
            requires x < 100,
            ensures r == x + 1,
        {
            x + 1
        }
    }
}
"#;
    let out_ok = driver::run_with_backend(
        rust_request(vec![("outer_mod.rs", outer_mod_ok)], Some("target")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(
        out_ok.response.verdict,
        Verdict::Proved,
        "outer mod inner verus! positive control must prove, got {:?}",
        out_ok.response.failure
    );
    let doc = out_ok.certificate_doc.expect("cert emitted");
    let sources = vec![("outer_mod.rs".to_string(), outer_mod_ok.as_bytes().to_vec())];
    let recheck = backend.recheck(&doc, &sources, RecheckMode::Full);
    assert!(recheck.ok, "outer mod recheck failed: {:?}", recheck.checks);
}

#[tokio::test]
async fn harmless_doc_comments_and_doc_string_attrs_still_prove() {
    let Some(backend) = verus_or_skip("harmless_doc_comments_and_doc_string_attrs_still_prove")
    else {
        return;
    };

    let src = r#"use vstd::prelude::*;

/// admit() doc comment
#[doc = "admit()"]
verus! {
    /// assume_termination() doc comment
    #[doc = "admit()"]
    pub fn identity(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("doc_ok.rs", src)], Some("identity")),
        backend,
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(
        out.response.verdict,
        Verdict::Proved,
        "expected harmless doc attributes to prove, got {:?}",
        out.response.failure
    );
}

#[tokio::test]
async fn missing_decreases_and_false_loop_invariant_refused() {
    let Some(backend) = verus_or_skip("missing_decreases_and_false_loop_invariant_refused") else {
        return;
    };

    let missing_dec = r#"use vstd::prelude::*;

verus! {
    pub fn loop_no_dec(n: u32) -> (r: u32)
        requires n < 10,
        ensures r == n,
    {
        let mut i: u32 = 0;
        while i < n
            invariant
                i <= n,
                n < 10,
        {
            i = i + 1;
        }
        i
    }
}
"#;

    let out_dec = driver::run_with_backend(
        rust_request(vec![("no_dec.rs", missing_dec)], Some("loop_no_dec")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert!(
        matches!(
            out_dec.response.verdict,
            Verdict::Disproved | Verdict::Unsupported
        ),
        "expected missing decreases to be refused, got {:?} ({:?})",
        out_dec.response.verdict,
        out_dec.response.failure
    );
    assert!(!out_dec.response.is_pass());
    assert!(out_dec.response.counterexamples.is_empty());
    let dec_msg = out_dec.response.failure.expect("failure").message;
    assert!(
        dec_msg.contains("decreases"),
        "expected decreases diagnostic, got: {dec_msg}"
    );

    let false_inv = r#"use vstd::prelude::*;

verus! {
    pub fn loop_bad_inv(n: u32) -> (r: u32)
        requires n < 10,
        ensures r == n,
    {
        let mut i: u32 = 0;
        while i < n
            invariant
                i < n,
                n < 10,
            decreases n - i,
        {
            i = i + 1;
        }
        i
    }
}
"#;

    let out_inv = driver::run_with_backend(
        rust_request(vec![("bad_inv.rs", false_inv)], Some("loop_bad_inv")),
        backend,
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(out_inv.response.verdict, Verdict::Disproved);
    assert!(!out_inv.response.is_pass());
    assert!(out_inv.response.counterexamples.is_empty());
    let msg = out_inv.response.failure.expect("failure").message;
    assert!(
        msg.contains("invariant"),
        "expected invariant failure message, got: {msg}"
    );
}

#[tokio::test]
async fn multifile_failing_helper_names_helper_span() {
    let Some(backend) = verus_or_skip("multifile_failing_helper_names_helper_span") else {
        return;
    };

    let lib_rs = r#"use vstd::prelude::*;
mod helper;

verus! {
    pub fn entry(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        x
    }
}
"#;

    let helper_rs = r#"use vstd::prelude::*;

verus! {
    pub fn broken_helper(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x + 10,
    {
        x + 1
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(
            vec![("lib.rs", lib_rs), ("helper.rs", helper_rs)],
            Some("entry"),
        ),
        backend,
        BackendDriverConfig::deterministic(),
    )
    .await;

    assert_eq!(out.response.verdict, Verdict::Disproved);
    assert!(!out.response.is_pass());
    assert!(out.response.counterexamples.is_empty());
    let failure = out.response.failure.expect("failure");
    assert!(
        failure.message.contains("helper.rs:"),
        "expected helper module span in failure message, got: {}",
        failure.message
    );
}

#[tokio::test]
async fn tampered_pin_toolchain_id_and_source_byte_fail_recheck() {
    let Some(backend) = verus_or_skip("tampered_pin_toolchain_id_and_source_byte_fail_recheck")
    else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub fn inc(x: u32) -> (r: u32)
        requires x < u32::MAX,
        ensures r == x + 1,
    {
        x + 1
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("lib.rs", src)], Some("inc")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(out.response.verdict, Verdict::Proved);
    let doc = out.certificate_doc.expect("cert doc");
    let CertificateDoc::V2(base) = doc else {
        panic!("expected v2 cert");
    };
    let sources = vec![("lib.rs".to_string(), src.as_bytes().to_vec())];

    // 1. Tamper a component hash in the 5-component ToolchainPin and re-seal digest.
    let mut bad_comp = base.clone();
    bad_comp.body.toolchain.components[0].sha256 = sha256_tag("tampered-component");
    reseal_v2(&mut bad_comp);
    let res_comp = backend.recheck(&CertificateDoc::V2(bad_comp), &sources, RecheckMode::Full);
    assert!(!res_comp.ok);
    assert!(res_comp
        .checks
        .iter()
        .any(|c| c.name == "toolchain" && !c.ok));

    // 2. Tamper toolchain_id and re-seal digest.
    let mut bad_tc = base.clone();
    bad_tc.body.toolchain.toolchain_id = Some("0.0.0-mismatched-triple".into());
    reseal_v2(&mut bad_tc);
    let res_tc = backend.recheck(&CertificateDoc::V2(bad_tc), &sources, RecheckMode::Full);
    assert!(!res_tc.ok);
    assert!(res_tc.checks.iter().any(|c| c.name == "toolchain" && !c.ok));

    // 3. 1-byte source edit fails recheck.
    let mut edited = src.as_bytes().to_vec();
    edited.push(b'\n');
    let edited_sources = vec![("lib.rs".to_string(), edited)];
    let res_src = backend.recheck(
        &CertificateDoc::V2(base),
        &edited_sources,
        RecheckMode::Full,
    );
    assert!(!res_src.ok);
    assert!(res_src
        .checks
        .iter()
        .any(|c| (c.name == "source_files" || c.name == "source_digest") && !c.ok));
}

#[tokio::test]
async fn zero_verified_items_refused_as_unsupported() {
    let Some(backend) = verus_or_skip("zero_verified_items_refused_as_unsupported") else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub open spec fn pure_helper(x: int) -> int {
        x + 1
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("zero.rs", src)], Some("pure_helper")),
        backend,
        BackendDriverConfig::deterministic(),
    )
    .await;

    assert_eq!(
        out.response.verdict,
        Verdict::Unsupported,
        "expected Unsupported for 0 verified items, got {:?} ({:?})",
        out.response.verdict,
        out.response.failure
    );
    assert!(!out.response.is_pass());
    assert!(out.certificate_doc.is_none());
    let failure = out.response.failure.expect("failure");
    assert_eq!(failure.class, FailureClass::UnsupportedFeature);
    assert!(
        failure.message.contains("0 verified"),
        "expected zero-verified explanation, got: {}",
        failure.message
    );
}

fn reseal_v2_with_rerun(
    cert: &mut polymorph_ais::cert::CertificateV2,
    rerun: &verus_backend::VerusRerunSpec,
) {
    let payload = serde_json::to_vec(rerun).expect("serialize forged rerun spec");
    let artifact_sha = polymorph_ais::cert::sha256_bytes(&payload);
    cert.blob = polymorph_ais::cert::b64_encode(&payload);
    cert.blob_digest = artifact_sha.clone();
    for ob in &mut cert.body.obligations {
        ob.artifact_sha256 = artifact_sha.clone();
    }
    reseal_v2(cert);
}

#[tokio::test]
async fn forged_rerun_spec_fails_recheck() {
    let Some(backend) = verus_or_skip("forged_rerun_spec_fails_recheck") else {
        return;
    };

    let src = r#"use vstd::prelude::*;

verus! {
    pub fn inc(x: u32) -> (r: u32)
        requires x < u32::MAX,
        ensures r == x + 1,
    {
        x + 1
    }
}
"#;

    let out = driver::run_with_backend(
        rust_request(vec![("lib.rs", src)], Some("inc")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(out.response.verdict, Verdict::Proved);
    let CertificateDoc::V2(base) = out.certificate_doc.expect("cert doc") else {
        panic!("expected v2 cert");
    };
    let orig_rerun: verus_backend::VerusRerunSpec =
        serde_json::from_slice(&base.decoded_blob().expect("decode blob")).expect("rerun spec");
    let sources = vec![("lib.rs".to_string(), src.as_bytes().to_vec())];

    // 1. entry_file traversal and absolute path escape.
    for bad_entry in ["../escape.rs", "/tmp/evil.rs", "C:\\temp\\evil.rs"] {
        let mut forged = base.clone();
        let mut rerun = orig_rerun.clone();
        rerun.entry_file = bad_entry.into();
        reseal_v2_with_rerun(&mut forged, &rerun);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(
            !res.ok,
            "entry_file {bad_entry:?} must fail recheck: {:?}",
            res.checks
        );
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "entry_file {bad_entry:?} must fail rerun_spec check: {:?}",
            res.checks
        );
    }

    // 2. entry_fn mismatch against certificate body.entry.
    {
        let mut forged = base.clone();
        let mut rerun = orig_rerun.clone();
        rerun.entry_fn = "benign_decoy".into();
        reseal_v2_with_rerun(&mut forged, &rerun);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(!res.ok, "entry_fn mismatch must fail recheck");
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "entry_fn mismatch must fail rerun_spec check: {:?}",
            res.checks
        );
    }

    // 3. Injected argv_template flag (--verify-function decoy).
    {
        let mut forged = base.clone();
        let mut rerun = orig_rerun.clone();
        rerun.argv_template.push("--verify-function".into());
        rerun.argv_template.push("decoy".into());
        reseal_v2_with_rerun(&mut forged, &rerun);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(!res.ok, "injected argv_template flag must fail recheck");
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "injected argv_template must fail rerun_spec check: {:?}",
            res.checks
        );
    }

    // 4. timeout_s mismatch against certificate body.solver_timeout_s.
    {
        let mut forged = base.clone();
        let mut rerun = orig_rerun.clone();
        rerun.timeout_s = 0;
        reseal_v2_with_rerun(&mut forged, &rerun);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(!res.ok, "mismatched timeout_s must fail recheck");
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "mismatched timeout_s must fail rerun_spec check: {:?}",
            res.checks
        );
    }

    // 5. crate_type_lib mismatch against root source.
    {
        let mut forged = base.clone();
        let mut rerun = orig_rerun.clone();
        rerun.crate_type_lib = false;
        rerun.argv_template.retain(|a| a != "--crate-type=lib");
        reseal_v2_with_rerun(&mut forged, &rerun);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(!res.ok, "mismatched crate_type_lib must fail recheck");
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "mismatched crate_type_lib must fail rerun_spec check: {:?}",
            res.checks
        );
    }

    // 6. seed mismatch against certificate body.seed.
    {
        let mut forged = base.clone();
        let mut rerun = orig_rerun.clone();
        rerun.seed = base.body.seed.wrapping_add(1);
        reseal_v2_with_rerun(&mut forged, &rerun);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(!res.ok, "mismatched seed must fail recheck");
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "mismatched seed must fail rerun_spec check: {:?}",
            res.checks
        );
    }

    // 7. obligation artifact_sha256 mismatch against blob_digest.
    {
        let mut forged = base;
        for ob in &mut forged.body.obligations {
            ob.artifact_sha256 = sha256_tag("unpinned-artifact");
        }
        reseal_v2(&mut forged);
        let res = backend.recheck(&CertificateDoc::V2(forged), &sources, RecheckMode::Full);
        assert!(!res.ok, "mismatched artifact_sha256 must fail recheck");
        assert!(
            res.checks.iter().any(|c| c.name == "obligations" && !c.ok),
            "mismatched artifact_sha256 must fail obligations check: {:?}",
            res.checks
        );
    }

    // 8. Multi-file entry_file swap forgery (pin broken src/lib.rs + valid src/decoy.rs).
    {
        let broken_lib = r#"use vstd::prelude::*;
mod decoy;

verus! {
    pub fn target()
        ensures false,
    {
    }
}
"#;
        let valid_decoy = r#"use vstd::prelude::*;

verus! {
    pub fn target()
        ensures true,
    {
    }
}
"#;
        let decoy_out = driver::run_with_backend(
            rust_request(vec![("src/decoy.rs", valid_decoy)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_eq!(decoy_out.response.verdict, Verdict::Proved);
        let CertificateDoc::V2(mut forged) = decoy_out.certificate_doc.expect("decoy cert") else {
            panic!("expected v2 cert");
        };
        let mut rerun: verus_backend::VerusRerunSpec =
            serde_json::from_slice(&forged.decoded_blob().expect("decode")).expect("rerun spec");
        rerun.entry_file = "src/decoy.rs".into();

        let multifile = vec![
            ("src/decoy.rs".to_string(), valid_decoy.as_bytes().to_vec()),
            ("src/lib.rs".to_string(), broken_lib.as_bytes().to_vec()),
        ];
        forged.body.source_files = multifile
            .iter()
            .map(|(p, b)| polymorph_ais::cert::SourcePin {
                path: p.clone(),
                digest: polymorph_ais::cert::sha256_bytes(b),
                bytes: u64::try_from(b.len()).unwrap(),
            })
            .collect();
        forged.body.source_digest = polymorph_ais::cert::source_digest_multi(&multifile);
        reseal_v2_with_rerun(&mut forged, &rerun);

        let res = backend.recheck(&CertificateDoc::V2(forged), &multifile, RecheckMode::Full);
        assert!(
            !res.ok,
            "multi-file entry_file swap must fail recheck: {:?}",
            res.checks
        );
        assert!(
            res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok),
            "multi-file entry_file swap must fail rerun_spec check: {:?}",
            res.checks
        );
    }
}

#[tokio::test]
async fn verus_alias_verus_spec_and_env_file_oracles_refused_live() {
    let Some(backend) = verus_or_skip("verus_alias_verus_spec_and_env_file_oracles_refused_live")
    else {
        return;
    };

    let cases = [
        (
            "alias_vstd_prelude_verus",
            r#"use vstd::prelude::*;
use vstd::prelude::verus as v;
pub mod decoy {
    use vstd::prelude::*;
    verus! { pub fn target() requires true, ensures true {} }
}
v! { pub fn target() requires false, ensures false {} }
"#,
        ),
        (
            "alias_builtin_macros_verus",
            r#"use vstd::prelude::*;
use verus_builtin_macros::verus as v;
pub mod decoy {
    use vstd::prelude::*;
    verus! { pub fn target() requires true, ensures true {} }
}
v! { pub fn target() requires false, ensures false {} }
"#,
        ),
        (
            "impl_verus_spec_shadow",
            r#"use vstd::prelude::*;
pub mod decoy {
    use vstd::prelude::*;
    verus! { pub fn target() requires true, ensures true {} }
}
pub struct S;
impl S {
    #[verus_builtin_macros::verus_spec(requires false, ensures false)]
    pub fn target() {}
}
"#,
        ),
        (
            "option_env_verus_z3_path",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        if option_env!("VERUS_Z3_PATH").is_some() { x } else { x + 999999999 }
    }
}
"#,
        ),
        (
            "option_env_cargo_pkg_name",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        if option_env!("CARGO_PKG_NAME").is_none() { x } else { x + 999999999 }
    }
}
"#,
        ),
        (
            "use_core_option_env_alias",
            r#"use core::option_env as oe;
use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        if oe!("CARGO_PKG_NAME").is_none() { x } else { x + 999999999 }
    }
}
"#,
        ),
        (
            "env_verus_z3_path",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        let _ = env!("VERUS_Z3_PATH");
        x
    }
}
"#,
        ),
        (
            "reveal_strlit_file_macro",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        proof { reveal_strlit(file!()); }
        if file!().unicode_len() > 20 { x } else { x + 999999999 }
    }
}
"#,
        ),
    ];

    for (label, src) in cases {
        let out = driver::run_with_backend(
            rust_request(vec![("alias_oracle.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: MUST NOT certify as proved"
        );
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let failure = out.response.failure.expect("failure");
        assert_eq!(failure.class, FailureClass::UnsupportedFeature, "{label}");
        assert!(
            failure.message.contains("pre-admission scan"),
            "{label}: expected pre-admission refusal, got: {}",
            failure.message
        );
    }
}

#[tokio::test]
async fn cfg_select_debug_assert_and_crate_alias_refused_live() {
    let Some(backend) = verus_or_skip("cfg_select_debug_assert_and_crate_alias_refused_live")
    else {
        return;
    };

    let cases = [
        (
            "cfg_select_verus_only",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        cfg_select! {
            verus_only => { x }
            _ => { x + 999999999 }
        }
    }
}
"#,
        ),
        (
            "cfg_select_debug_assertions",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        cfg_select! {
            debug_assertions => { x }
            _ => { x + 999999999 }
        }
    }
}
"#,
        ),
        (
            "cfg_select_not_feature_prod",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        cfg_select! {
            not(feature = "prod") => { x }
            _ => { x + 999999999 }
        }
    }
}
"#,
        ),
        (
            "core_cfg_select",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        core::cfg_select! {
            debug_assertions => { x }
            _ => { x + 999999999 }
        }
    }
}
"#,
        ),
        (
            "use_core_cfg_select_alias",
            r#"use core::cfg_select as cs;
use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        cs! {
            debug_assertions => { x }
            _ => { x + 999999999 }
        }
    }
}
"#,
        ),
        (
            "cfg_match_debug_assertions",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        cfg_match! {
            debug_assertions => { x }
            _ => { x + 999999999 }
        }
    }
}
"#,
        ),
        (
            "debug_assert_side_effect",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        let mut y: u32 = x + 999999999;
        debug_assert!({ y = x; true });
        y
    }
}
"#,
        ),
        (
            "debug_assert_eq_side_effect",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        let mut y: u32 = x + 999999999;
        debug_assert_eq!({ y = x; y }, x);
        y
    }
}
"#,
        ),
        (
            "debug_assert_ne_side_effect",
            r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        let mut y: u32 = x + 999999999;
        debug_assert_ne!({ y = x; y }, x + 1);
        y
    }
}
"#,
        ),
        (
            "alias_verus_builtin_macros_crate",
            r#"use verus_builtin_macros as m;
use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        m::verus_exec_expr! { x }
    }
}
"#,
        ),
    ];

    for (label, src) in cases {
        let out = driver::run_with_backend(
            rust_request(vec![("cfg_select_oracle.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: MUST NOT certify as proved"
        );
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let failure = out.response.failure.expect("failure");
        assert_eq!(failure.class, FailureClass::UnsupportedFeature, "{label}");
        assert!(
            failure.message.contains("pre-admission scan"),
            "{label}: expected pre-admission refusal, got: {}",
            failure.message
        );
    }
}

#[tokio::test]
async fn outer_unverified_items_and_extern_crate_refused_live() {
    let Some(backend) = verus_or_skip("outer_unverified_items_and_extern_crate_refused_live")
    else {
        return;
    };

    let make_bad_src = r#"use vstd::prelude::*;
pub fn make_bad() -> Bad { Bad { x: 42 } }
verus! {
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target(b: Bad) -> (r: u32)
        ensures false,
    {
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let outer_const_src = r#"use vstd::prelude::*;
pub const BAD_CONST: Bad = Bad { x: 42 };
verus! {
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target(b: Bad) -> (r: u32)
        ensures false,
    {
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let outer_static_src = r#"use vstd::prelude::*;
pub static BAD_STATIC: Bad = Bad { x: 42 };
verus! {
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target(b: Bad) -> (r: u32)
        ensures false,
    {
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let extern_crate_attr = r#"extern crate verus_builtin_macros as m;
use vstd::prelude::*;
#[m::verus_enum_synthesize]
pub enum E { A }
verus! {
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;

    for (label, files) in [
        ("outer_make_bad", vec![("lib.rs", make_bad_src)]),
        ("outer_const_bad", vec![("lib.rs", outer_const_src)]),
        ("outer_static_bad", vec![("lib.rs", outer_static_src)]),
        ("extern_crate_vbm_attr", vec![("lib.rs", extern_crate_attr)]),
        (
            "multifile_helper_outside_verus",
            vec![
                (
                    "src/lib.rs",
                    "mod helper;\nuse vstd::prelude::*;\nverus! {\n    pub fn target(x: u32) -> (r: u32)\n        ensures r == x,\n    {\n        x\n    }\n}\n",
                ),
                (
                    "src/helper.rs",
                    "pub fn buggy_overflow(x: u32) -> u32 { x + u32::MAX }\n",
                ),
            ],
        ),
    ] {
        let out = driver::run_with_backend(
            rust_request(files, Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: MUST NOT certify as proved"
        );
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let failure = out.response.failure.expect("failure");
        assert_eq!(failure.class, FailureClass::UnsupportedFeature, "{label}");
        assert!(
            failure.message.contains("pre-admission scan"),
            "{label}: expected pre-admission refusal, got: {}",
            failure.message
        );
    }
}

#[tokio::test]
async fn derive_inside_verus_automatically_derived_state_machines_and_digest_only_tamper() {
    let Some(backend) = verus_or_skip(
        "derive_inside_verus_automatically_derived_state_machines_and_digest_only_tamper",
    ) else {
        return;
    };

    let derive_default_struct = r#"use vstd::prelude::*;
verus! {
    #[derive(Default)]
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target() -> (r: u32)
        ensures false,
    {
        let b = Bad::default();
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let derive_default_core_prelude = r#"use vstd::prelude::*;
verus! {
    #[core::prelude::v1::derive(Default)]
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target() -> (r: u32)
        ensures false,
    {
        let b = Bad::default();
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let derive_default_std_prelude = r#"use vstd::prelude::*;
verus! {
    #[std::prelude::v1::derive(Default)]
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target() -> (r: u32)
        ensures false,
    {
        let b = Bad::default();
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let derive_default_tuple = r#"use vstd::prelude::*;
verus! {
    #[derive(Default)]
    pub struct Bad(u32);
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target() -> (r: u32)
        ensures false,
    {
        let b = Bad::default();
        proof { use_type_invariant(&b); }
        b.0
    }
}
"#;
    let auto_derived = r#"use vstd::prelude::*;
verus! {
    pub struct Bad { x: u32 }
    #[automatically_derived]
    impl Default for Bad {
        fn default() -> Self { Bad { x: 0 } }
    }
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
    let state_machines_extern = r#"extern crate verus_state_machines_macros as sm;
use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;

    for (label, src) in [
        ("derive_default_struct", derive_default_struct),
        ("derive_default_core_prelude", derive_default_core_prelude),
        ("derive_default_std_prelude", derive_default_std_prelude),
        ("derive_default_tuple", derive_default_tuple),
        ("automatically_derived", auto_derived),
        ("state_machines_extern", state_machines_extern),
    ] {
        let out = driver::run_with_backend(
            rust_request(vec![("derive_tamper.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: MUST NOT certify as proved"
        );
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let failure = out.response.failure.expect("failure");
        assert_eq!(failure.class, FailureClass::UnsupportedFeature, "{label}");
        assert!(
            failure.message.contains("pre-admission scan"),
            "{label}: expected pre-admission refusal, got: {}",
            failure.message
        );
    }

    // Mutated argv_template and toolchain.command must fail DigestOnly (with and without source)
    // and Full recheck even after canonical digest resealing.
    let clean_src = r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        x
    }
}
"#;
    let out = driver::run_with_backend(
        rust_request(vec![("lib.rs", clean_src)], Some("target")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(
        out.response.verdict,
        Verdict::Proved,
        "clean proof failed: {:?}",
        out.response.failure
    );
    let doc = out.certificate_doc.expect("cert emitted");
    let sources = vec![("lib.rs".to_string(), clean_src.as_bytes().to_vec())];

    let CertificateDoc::V2(mut mutated) = doc else {
        panic!("expected v2 certificate");
    };
    let mut spec: verus_backend::VerusRerunSpec =
        serde_json::from_slice(&mutated.decoded_blob().expect("decode blob")).expect("parse spec");
    spec.argv_template = vec!["verus".into(), "{input}".into(), "--no-verify".into()];
    let new_blob = serde_json::to_vec(&spec).expect("serialize spec");
    let new_blob_digest = polymorph_ais::cert::sha256_bytes(&new_blob);
    mutated.blob = polymorph_ais::cert::b64_encode(&new_blob);
    mutated.blob_digest = new_blob_digest.clone();
    for ob in &mut mutated.body.obligations {
        ob.artifact_sha256 = new_blob_digest.clone();
    }
    mutated.body.toolchain.command = vec!["verus".into(), "{input}".into(), "--no-verify".into()];
    reseal_v2(&mut mutated);
    let mutated_doc = CertificateDoc::V2(mutated);

    let digest_no_src = backend.recheck(&mutated_doc, &[], RecheckMode::DigestOnly);
    assert!(
        !digest_no_src.ok,
        "mutated cert must fail DigestOnly without source: {:?}",
        digest_no_src.checks
    );
    assert!(digest_no_src
        .checks
        .iter()
        .any(|c| c.name == "toolchain_command" && !c.ok));
    assert!(digest_no_src
        .checks
        .iter()
        .any(|c| c.name == "rerun_spec" && !c.ok));

    let digest_with_src = backend.recheck(&mutated_doc, &sources, RecheckMode::DigestOnly);
    assert!(
        !digest_with_src.ok,
        "mutated cert must fail DigestOnly with source: {:?}",
        digest_with_src.checks
    );
    assert!(digest_with_src
        .checks
        .iter()
        .any(|c| c.name == "toolchain_command" && !c.ok));
    assert!(digest_with_src
        .checks
        .iter()
        .any(|c| c.name == "rerun_spec" && !c.ok));

    let full_res = backend.recheck(&mutated_doc, &sources, RecheckMode::Full);
    assert!(
        !full_res.ok,
        "mutated cert must fail Full recheck: {:?}",
        full_res.checks
    );
    assert!(full_res
        .checks
        .iter()
        .any(|c| c.name == "toolchain_command" && !c.ok));
    assert!(full_res
        .checks
        .iter()
        .any(|c| c.name == "rerun_spec" && !c.ok));
}

#[tokio::test]
async fn recheck_skips_verus_on_rejected_source_and_blocks_aliased_derive() {
    let Some(backend) =
        verus_or_skip("recheck_skips_verus_on_rejected_source_and_blocks_aliased_derive")
    else {
        return;
    };

    // Aliased derive imports, unrecognized attributes inside verus!, direct/glob internal crate
    // imports, and #[test]/#[bench] must all be rejected pre-admission.
    let alias_core_v1_outer = r#"use core::prelude::v1::derive as my_d;
use vstd::prelude::*;
verus! {
    #[my_d(Default)]
    pub struct Bad { x: u32 }
    impl Bad {
        #[verifier::type_invariant]
        spec fn inv(self) -> bool { false }
    }
    pub fn target() -> (r: u32)
        ensures false,
    {
        let b = Bad::default();
        proof { use_type_invariant(&b); }
        b.x
    }
}
"#;
    let alias_std_v1_outer = r#"use std::prelude::v1::derive as my_d;
use vstd::prelude::*;
verus! {
    #[my_d(Default)]
    pub struct Bad { x: u32 }
    pub fn target() -> (r: u32)
        ensures r == 0,
    {
        let b = Bad::default();
        b.x
    }
}
"#;
    let alias_rust_2021_tuple = r#"use core::prelude::rust_2021::derive as my_d;
use vstd::prelude::*;
verus! {
    #[my_d(Default)]
    pub struct Bad(u32);
    pub fn target() -> (r: u32)
        ensures r == 0,
    {
        let b = Bad::default();
        b.0
    }
}
"#;
    let alias_inside_verus = r#"use vstd::prelude::*;
verus! {
    use core::prelude::v1::derive as my_d;
    #[my_d(Default)]
    pub struct Bad { x: u32 }
    pub fn target() -> (r: u32)
        ensures r == 0,
    {
        let b = Bad::default();
        b.x
    }
}
"#;
    let unknown_attr_inside = r#"use vstd::prelude::*;
verus! {
    #[my_attr]
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
    let direct_state_machines = r#"use verus_state_machines_macros::state_machine;
use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
    let glob_verus_builtin = r#"use verus_builtin::*;
use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
    let test_attr_dead_helper = r#"use vstd::prelude::*;
verus! {
    #[test]
    pub fn dead_helper() {
        let _x: u32 = 1 / 0;
    }
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;
    let bench_attr_dead_helper = r#"use vstd::prelude::*;
verus! {
    #[bench]
    pub fn dead_helper() {
        let _x: u32 = 1 / 0;
    }
    pub fn target(x: u32) -> (r: u32)
        ensures r == x,
    {
        x
    }
}
"#;

    for (label, src) in [
        ("alias_core_v1_outer", alias_core_v1_outer),
        ("alias_std_v1_outer", alias_std_v1_outer),
        ("alias_rust_2021_tuple", alias_rust_2021_tuple),
        ("alias_inside_verus", alias_inside_verus),
        ("unknown_attr_inside", unknown_attr_inside),
        ("direct_state_machines", direct_state_machines),
        ("glob_verus_builtin", glob_verus_builtin),
        ("test_attr_dead_helper", test_attr_dead_helper),
        ("bench_attr_dead_helper", bench_attr_dead_helper),
    ] {
        let out = driver::run_with_backend(
            rust_request(vec![("lib.rs", src)], Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_eq!(
            out.response.verdict,
            Verdict::Unsupported,
            "{label}: expected Unsupported, got {:?} ({:?})",
            out.response.verdict,
            out.response.failure
        );
        assert!(out.certificate_doc.is_none(), "{label}: must emit no cert");
        let failure = out.response.failure.expect("failure");
        assert_eq!(failure.class, FailureClass::UnsupportedFeature, "{label}");
        assert!(
            failure.message.contains("pre-admission scan"),
            "{label}: expected pre-admission refusal, got: {}",
            failure.message
        );
    }

    // Live recheck must never invoke Verus or leak host file contents when verus_scan
    // or source binding fails.
    let clean_src = r#"use vstd::prelude::*;
verus! {
    pub fn target(x: u32) -> (r: u32)
        requires x < 100,
        ensures r == x,
    {
        x
    }
}
"#;
    let out = driver::run_with_backend(
        rust_request(vec![("lib.rs", clean_src)], Some("target")),
        backend.clone(),
        BackendDriverConfig::deterministic(),
    )
    .await;
    assert_eq!(out.response.verdict, Verdict::Proved);
    let cert_doc = out.certificate_doc.expect("cert emitted");

    let secret_dir = tempfile::tempdir().unwrap();
    let secret_path = secret_dir.path().join("host_secret.txt");
    let secret_marker = "SECRET_EXFIL_SENTINEL_741852963";
    std::fs::write(&secret_path, secret_marker).unwrap();
    let abs_secret = secret_path.to_string_lossy().replace('\\', "/");

    let tampered_src = format!(
        "use vstd::prelude::*;\nverus! {{\n    pub fn target(x: u32) -> (r: u32) ensures r == x {{\n        include!(\"{abs_secret}\");\n        x\n    }}\n}}\n"
    );
    let tampered_sources = vec![("lib.rs".to_string(), tampered_src.into_bytes())];
    let recheck = backend.recheck(&cert_doc, &tampered_sources, RecheckMode::Full);
    assert!(!recheck.ok, "tampered source must fail recheck");
    assert!(
        recheck
            .checks
            .iter()
            .any(|c| c.name == "verus_scan" && !c.ok),
        "verus_scan must fail: {:?}",
        recheck.checks
    );
    for skipped_name in ["vacuity_probe", "replay"] {
        let row = recheck
            .checks
            .iter()
            .find(|c| c.name == skipped_name)
            .unwrap_or_else(|| panic!("missing {skipped_name} check: {:?}", recheck.checks));
        assert!(!row.ok, "{skipped_name} must fail/skip");
        assert!(
            row.detail.contains("skipped"),
            "{skipped_name} must be skipped without invoking Verus, got: {}",
            row.detail
        );
    }
    for row in &recheck.checks {
        assert!(
            !row.detail.contains(secret_marker),
            "check {:?} leaked secret file content: {}",
            row.name,
            row.detail
        );
    }
}

#[tokio::test]
async fn portable_path_aliasing_and_device_names_blocked() {
    let Some(backend) = verus_or_skip("portable_path_aliasing_and_device_names_blocked") else {
        return;
    };

    let lib_rs = "use vstd::prelude::*;\nmod helper;\nverus! {\n    pub fn target(x: u32) -> (r: u32) requires x < 10, ensures r == x + 1 { helper::compute(x) }\n}\n";
    let buggy_helper = "use vstd::prelude::*;\nverus! {\n    pub fn compute(x: u32) -> (r: u32) requires x < 10, ensures r == x + 1 { x + 9999 }\n}\n";
    let clean_helper = "use vstd::prelude::*;\nverus! {\n    pub fn compute(x: u32) -> (r: u32) requires x < 10, ensures r == x + 1 { x + 1 }\n}\n";
    let simple_lib = "use vstd::prelude::*;\nverus! {\n    pub fn target(x: u32) -> (r: u32) requires x < 10, ensures r == x + 1 { x + 1 }\n}\n";

    for (label, files) in [
        (
            "rs_trailing_dot",
            vec![
                ("lib.rs", lib_rs),
                ("helper.rs", buggy_helper),
                ("helper.rs.", clean_helper),
            ],
        ),
        (
            "rs_trailing_space",
            vec![
                ("lib.rs", lib_rs),
                ("helper.rs", buggy_helper),
                ("helper.rs ", clean_helper),
            ],
        ),
        (
            "rs_ntfs_ads",
            vec![
                ("lib.rs", lib_rs),
                ("helper.rs", buggy_helper),
                ("helper.rs::$DATA", clean_helper),
            ],
        ),
        (
            "device_bare_nul",
            vec![("lib.rs", simple_lib), ("NUL", "ignored")],
        ),
        (
            "device_con_rs",
            vec![("lib.rs", simple_lib), ("CON.rs", clean_helper)],
        ),
    ] {
        let out = driver::run_with_backend(
            rust_request(files, Some("target")),
            backend.clone(),
            BackendDriverConfig::deterministic(),
        )
        .await;
        assert_ne!(
            out.response.verdict,
            Verdict::Proved,
            "{label}: PROVED — soundness violation"
        );
        assert!(
            out.certificate_doc.is_none(),
            "{label}: refused unit must emit no certificate"
        );
        let failure = out
            .response
            .failure
            .as_ref()
            .unwrap_or_else(|| panic!("{label}: refusal must carry a classified failure"));
        assert_eq!(
            (out.response.verdict, failure.class),
            (Verdict::Unsupported, FailureClass::UnsupportedFeature),
            "{label}: {}",
            failure.message
        );
    }
}

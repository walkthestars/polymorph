//! What the proof gate records for the drive ledger: one summary per
//! invocation, trust-tier honesty, canonical workdir containment, multi-backend
//! dispatch (`smtlib2`, `verus`, `cbmc`), and whether the last certificate's
//! source bytes are still on disk at drive end.

#[path = "../../polymorph-ais/tests/support/fake_solver.rs"]
mod fake_solver;

use std::path::PathBuf;
use std::time::Duration;

use polymorph_ais::cbmc_backend::CbmcBackend;
use polymorph_ais::types::{
    BackendSpec, Budget, Determinism, FileSpec, Property, PropertyKind, Request, Source,
};
use polymorph_ais::verus_backend::VerusBackend;
use polymorph_core::Severity;
use polymorph_review::ProofGate;

const UNIT: &str = "fn inc(x: int) -> int\n  ensures result == x + 1\n{\n  return x + 1;\n}\n";

/// A request that reads `unit.ais` from the drive's workdir, as `--proof-request`
/// does for a file the fixer edits.
fn request(file: FileSpec) -> Request {
    Request {
        source: Source {
            language: "ais-core".into(),
            files: vec![file],
            entry: None,
        },
        property: Property {
            kind: PropertyKind::Postcondition,
            expr: None,
            assumptions: Vec::new(),
            at: None,
        },
        backend: BackendSpec {
            name: "smtlib2".into(),
            binary: None,
            version: None,
        },
        budget: Budget {
            max_rounds: 1,
            solver_timeout_s: 5,
            token_budget: 0,
            total_wall_s: 60,
        },
        determinism: Determinism::default(),
        emit: Vec::new(),
    }
}

fn on_disk() -> FileSpec {
    FileSpec {
        path: "unit.ais".into(),
        text: None,
    }
}

fn gate(file: FileSpec, flags: &[&str]) -> ProofGate {
    ProofGate::new(
        request(file),
        fake_solver::checker(flags, Duration::from_secs(10)),
        4,
    )
}

#[tokio::test]
async fn every_invocation_is_recorded_in_order() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("unit.ais"), UNIT).unwrap();
    let g = gate(on_disk(), &["--answer", "unsat"]);
    assert!(g.history().is_empty());
    assert!(g.summary().is_none());
    assert_eq!(g.certificate_source_present(), None);

    g.check(dir.path()).await;
    g.check(dir.path()).await;
    let history = g.history();
    assert_eq!(history.len(), 2);
    assert!(history.iter().all(|s| s.verdict == "proved"));
    assert!(history.iter().all(|s| s.backend == "smtlib2"));
    assert!(history.iter().all(|s| s.trust_tier == "formal_deductive"));
    assert!(history.iter().all(|s| s.certificate_digest.is_some()));
    assert_eq!(g.summary().as_ref(), history.last());
}

#[tokio::test]
async fn the_certificate_source_is_present_until_the_bytes_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("unit.ais");
    std::fs::write(&path, UNIT).unwrap();
    let g = gate(on_disk(), &["--answer", "unsat"]);
    assert!(g.check(dir.path()).await.is_empty());
    assert_eq!(g.certificate_source_present(), Some(true));

    // A rollback that restores different bytes: the certificate no longer
    // describes the tree.
    std::fs::write(&path, UNIT.replace("x + 1;", "x + 1 ;")).unwrap();
    assert_eq!(g.certificate_source_present(), Some(false));

    // A discarded worktree: the file is gone.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(g.certificate_source_present(), Some(false));

    // The original bytes back: present again (the check re-reads, it does
    // not latch).
    std::fs::write(&path, UNIT).unwrap();
    assert_eq!(g.certificate_source_present(), Some(true));
}

#[tokio::test]
async fn no_certificate_means_no_presence_claim() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("unit.ais"), UNIT).unwrap();

    // Proved first, then a failing invocation: the last word wins.
    let g = gate(on_disk(), &["--answer", "unsat"]);
    g.check(dir.path()).await;
    assert_eq!(g.certificate_source_present(), Some(true));

    let g = gate(on_disk(), &["--answer", "unknown"]);
    let findings = g.check(dir.path()).await;
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].file, "proof-gate:smtlib2");
    assert_eq!(g.certificate_source_present(), None);
    let last = g.summary().unwrap();
    assert_eq!(last.verdict, "timeout");
    assert_eq!(last.backend, "smtlib2");
    assert_eq!(last.trust_tier, "formal_deductive");
    assert_eq!(last.class.as_deref(), Some("solver_incompleteness"));
}

#[tokio::test]
async fn inline_source_is_carried_by_the_request_and_always_present() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(
        FileSpec {
            path: "unit.ais".into(),
            text: Some(UNIT.into()),
        },
        &["--answer", "unsat"],
    );
    assert!(g.check(dir.path()).await.is_empty());
    assert_eq!(g.certificate_source_present(), Some(true));
}

#[tokio::test]
async fn companion_ais_model_reports_modelled_trust_tier() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("unit.ais"), UNIT).unwrap();

    let standalone =
        gate(on_disk(), &["--answer", "unsat"]).with_target_artifacts(vec![PathBuf::from("a.ais")]);
    assert!(standalone.check(dir.path()).await.is_empty());
    assert_eq!(standalone.summary().unwrap().trust_tier, "formal_deductive");

    let with_rust = gate(on_disk(), &["--answer", "unsat"])
        .with_target_artifacts(vec![PathBuf::from("src/lib.rs")]);
    assert!(with_rust.check(dir.path()).await.is_empty());
    assert_eq!(with_rust.summary().unwrap().trust_tier, "modelled");

    let with_python = gate(on_disk(), &["--answer", "unsat"])
        .with_target_artifacts(vec![PathBuf::from("pkg/app.py")]);
    assert!(with_python.check(dir.path()).await.is_empty());
    assert_eq!(with_python.summary().unwrap().trust_tier, "modelled");
}

#[tokio::test]
async fn containment_rejects_traversal_absolute_ads_and_symlink_escape() {
    let dir = tempfile::tempdir().unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside_file = outside_dir.path().join("secret.ais");
    std::fs::write(&outside_file, UNIT).unwrap();

    // Use a request with lazy resolution and no solver binary: containment must
    // reject every unsafe path before touching any backend.
    async fn check_rejected(dir_path: &std::path::Path, path: String, label: &str) {
        let req = request(FileSpec { path, text: None });
        let g = ProofGate::from_request(req, None, 4);
        let findings = g.check(dir_path).await;
        assert_eq!(findings.len(), 1, "{label}: expected veto finding");
        assert_eq!(findings[0].severity, Severity::P1, "{label}");
        assert_eq!(findings[0].file, "proof-gate:smtlib2", "{label}");
        let s = g.summary().expect("summary recorded");
        assert_eq!(s.verdict, "unsupported", "{label}");
        assert_eq!(s.class.as_deref(), Some("unsupported_feature"), "{label}");
        assert_eq!(s.backend, "smtlib2", "{label}");
        assert_eq!(g.certificate_source_present(), None, "{label}");
    }

    check_rejected(dir.path(), "../secret.ais".into(), "parent traversal").await;
    check_rejected(
        dir.path(),
        outside_file.to_string_lossy().into_owned(),
        "outside absolute path",
    )
    .await;
    check_rejected(dir.path(), "unit.ais:stream".into(), "NTFS ADS").await;
    check_rejected(dir.path(), "CON.ais".into(), "reserved device name").await;
    check_rejected(dir.path(), "unit.ais\0.rs".into(), "NUL byte").await;

    // Create a symlink (or directory junction on unprivileged Windows) escaping workdir.
    #[cfg(unix)]
    {
        let link = dir.path().join("escape.ais");
        std::os::unix::fs::symlink(&outside_file, &link).unwrap();
        check_rejected(dir.path(), "escape.ais".into(), "symlink file escape").await;
    }
    #[cfg(windows)]
    {
        let link_file = dir.path().join("escape.ais");
        if std::os::windows::fs::symlink_file(&outside_file, &link_file).is_ok() {
            check_rejected(dir.path(), "escape.ais".into(), "symlink file escape").await;
        } else {
            // Unprivileged Windows allows directory junctions via mklink /J.
            let junction = dir.path().join("escape_dir");
            let status = std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &outside_dir.path().to_string_lossy(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .expect("spawn mklink /J");
            assert!(status.success(), "mklink /J failed");
            check_rejected(
                dir.path(),
                "escape_dir/secret.ais".into(),
                "junction escape",
            )
            .await;
        }
    }
}

#[tokio::test]
async fn live_verus_through_proof_gate() {
    if let Err(e) = VerusBackend::resolve() {
        if std::env::var_os("POLYMORPH_REQUIRE_VERUS").is_some() {
            panic!("POLYMORPH_REQUIRE_VERUS is set but no `verus` resolved: {e}");
        }
        eprintln!("SKIPPED live_verus_through_proof_gate: {e}");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let rs_path = dir.path().join("lib.rs");
    let good_rs = r#"use vstd::prelude::*;

verus! {
    pub fn add_one(x: u64) -> (r: u64)
        requires x < 1000,
        ensures r == x + 1,
    {
        x + 1
    }
}
"#;
    std::fs::write(&rs_path, good_rs).unwrap();

    let req = Request {
        source: Source {
            language: "rust".into(),
            files: vec![FileSpec {
                path: "lib.rs".into(),
                text: None,
            }],
            entry: Some("add_one".into()),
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
            max_rounds: 1,
            solver_timeout_s: 30,
            token_budget: 0,
            total_wall_s: 120,
        },
        determinism: Determinism::default(),
        emit: Vec::new(),
    };

    let g = ProofGate::from_request(req.clone(), None, 4)
        .with_target_artifacts(vec![PathBuf::from("lib.rs")]);
    let findings = g.check(dir.path()).await;
    assert!(findings.is_empty(), "good verus unit vetoed: {findings:?}");
    let s = g.summary().expect("summary recorded");
    assert_eq!(s.verdict, "proved");
    assert_eq!(s.backend, "verus");
    assert_eq!(s.trust_tier, "formal_deductive");
    assert!(s.certificate_digest.is_some());
    assert_eq!(g.certificate_source_present(), Some(true));

    // Mutate the file on disk: source presence must immediately become false.
    let bad_rs = good_rs.replace("x + 1\n    }", "x + 2\n    }");
    std::fs::write(&rs_path, &bad_rs).unwrap();
    assert_eq!(g.certificate_source_present(), Some(false));

    let g_bad = ProofGate::from_request(req, None, 4);
    let bad_findings = g_bad.check(dir.path()).await;
    assert_eq!(bad_findings.len(), 1, "bad verus unit not vetoed");
    assert_eq!(bad_findings[0].file, "proof-gate:verus");
    let s_bad = g_bad.summary().expect("summary recorded");
    assert_eq!(s_bad.verdict, "disproved");
    assert_eq!(s_bad.backend, "verus");
    assert_eq!(s_bad.trust_tier, "formal_deductive");
    assert_eq!(g_bad.certificate_source_present(), None);
}

#[tokio::test]
async fn live_cbmc_through_proof_gate() {
    if let Err(e) = CbmcBackend::resolve() {
        if std::env::var_os("POLYMORPH_REQUIRE_CBMC").is_some() {
            panic!("POLYMORPH_REQUIRE_CBMC is set but no `cbmc` resolved: {e}");
        }
        eprintln!("SKIPPED live_cbmc_through_proof_gate: {e}");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let c_path = dir.path().join("check.c");
    let good_c = r#"#include <assert.h>
int check_inc(int x) {
    __CPROVER_assume(x >= 0 && x <= 100);
    int r = x + 1;
    assert(r >= 1 && r <= 101);
    return r;
}
"#;
    std::fs::write(&c_path, good_c).unwrap();

    let req = Request {
        source: Source {
            language: "c".into(),
            files: vec![FileSpec {
                path: "check.c".into(),
                text: None,
            }],
            entry: Some("check_inc".into()),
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
            solver_timeout_s: 30,
            token_budget: 0,
            total_wall_s: 120,
        },
        determinism: Determinism::default(),
        emit: Vec::new(),
    };

    let g = ProofGate::from_request(req.clone(), None, 4)
        .with_target_artifacts(vec![PathBuf::from("check.c")]);
    let findings = g.check(dir.path()).await;
    assert!(findings.is_empty(), "good cbmc unit vetoed: {findings:?}");
    let s = g.summary().expect("summary recorded");
    assert_eq!(s.verdict, "proved");
    assert_eq!(s.backend, "cbmc");
    assert_eq!(s.trust_tier, "bounded_bmc");
    assert!(s.certificate_digest.is_some());
    assert_eq!(g.certificate_source_present(), Some(true));

    // Mutate the file on disk: source presence must immediately become false.
    let bad_c = good_c.replace("r <= 101", "r <= 50");
    std::fs::write(&c_path, &bad_c).unwrap();
    assert_eq!(g.certificate_source_present(), Some(false));

    let g_bad = ProofGate::from_request(req, None, 4);
    let bad_findings = g_bad.check(dir.path()).await;
    assert_eq!(bad_findings.len(), 1, "bad cbmc unit not vetoed");
    assert_eq!(bad_findings[0].file, "proof-gate:cbmc");
    let s_bad = g_bad.summary().expect("summary recorded");
    assert_eq!(s_bad.verdict, "disproved");
    assert_eq!(s_bad.backend, "cbmc");
    assert_eq!(s_bad.trust_tier, "bounded_bmc");
    assert_eq!(g_bad.certificate_source_present(), None);
}

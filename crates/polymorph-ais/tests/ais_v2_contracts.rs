//! Contract tests for certificate bijection, versioned certificates,
//! toolchain verification options, multi-file digests, and sandboxed execution.

#[path = "support/fake_solver.rs"]
mod fake_solver;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use polymorph_ais::backend::{BackendRegistry, BackendUnit, SmtLib2Backend};
use polymorph_ais::cert::{
    self, b64_encode, sha256_bytes, sha256_tag, verify_toolchain_pin, ArtifactKind, CertObligation,
    CertV2Obligation, Certificate, CertificateDoc, CertificateGuards, CertificateV2, ComponentPin,
    DeductiveMechanism, PayloadQuery, RecheckMode, RecheckOptions, ToolchainPin, TrustTier,
    CERT_FORMAT, CERT_V2_FORMAT,
};
use polymorph_ais::driver::{self, DriverConfig};
use polymorph_ais::solver::{self, STDERR_TAIL_BYTES};
use polymorph_ais::types::{
    Annotation, BackendSpec, Budget, Determinism, Emit, FileSpec, ObligationStatus, Property,
    PropertyKind, Request, Source, Verdict,
};

const ID_SRC: &str = "fn id(n: int) -> int\n  ensures result == n\n{\n  return n;\n}\n";

fn id_request() -> Request {
    Request {
        source: Source {
            language: "ais-core".into(),
            files: vec![FileSpec {
                path: "id.ais".into(),
                text: Some(ID_SRC.to_string()),
            }],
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
            max_rounds: 2,
            solver_timeout_s: 10,
            token_budget: 0,
            total_wall_s: 60,
        },
        determinism: Determinism::default(),
        emit: vec![Emit::Certificate, Emit::Ledger],
    }
}

fn reseal_cert(cert: &mut Certificate, payload: &[PayloadQuery]) {
    let payload_bytes = serde_json::to_vec(payload).expect("serialize payload");
    cert.blob = b64_encode(&payload_bytes);
    cert.blob_digest = sha256_bytes(&payload_bytes);
    let canonical = cert.canonical_body().expect("canonical body");
    cert.digest = sha256_tag(&canonical);
}

async fn valid_fake_cert() -> (Certificate, polymorph_ais::solver::Checker) {
    let checker = fake_solver::checker(&["--answer", "unsat"], Duration::from_secs(10));
    let out = driver::run(id_request(), DriverConfig::deterministic(checker.clone())).await;
    assert_eq!(out.response.verdict, Verdict::Proved);
    let cert = out.certificate.expect("v1 certificate");
    assert_eq!(cert.format, CERT_FORMAT);
    assert!(matches!(out.certificate_doc, Some(CertificateDoc::V1(_))));
    (cert, checker)
}

#[tokio::test]
async fn bijection_rejects_duplicate_extra_and_missing_payload_queries() {
    let (base, checker) = valid_fake_cert().await;
    let second = fake_solver::checker(&["--answer", "unsat"], Duration::from_secs(10));
    let base_payload = base.payload().expect("decode base payload");
    assert!(!base_payload.is_empty());

    // Control: valid cert passes Full, DigestOnly, and differential.
    let src_pairs = vec![("id.ais".to_string(), ID_SRC.as_bytes().to_vec())];
    assert!(cert::recheck_sources(&base, Some(&src_pairs), &checker, RecheckMode::Full).ok);
    assert!(cert::recheck_sources(&base, Some(&src_pairs), &checker, RecheckMode::DigestOnly).ok);
    assert!(cert::differential(&base, &second).ok);

    // 1. Duplicate query id in payload.
    let mut dup_cert = base.clone();
    let mut dup_payload = base_payload.clone();
    dup_payload.push(base_payload[0].clone());
    reseal_cert(&mut dup_cert, &dup_payload);
    for mode in [RecheckMode::Full, RecheckMode::DigestOnly] {
        let outcome = cert::recheck_sources(&dup_cert, Some(&src_pairs), &checker, mode);
        assert!(!outcome.ok, "duplicate query id must fail in {mode:?}");
        assert!(
            outcome.checks.iter().any(|c| c.name == "payload" && !c.ok),
            "expected failing payload row in {mode:?}: {:?}",
            outcome.checks
        );
    }
    let diff = cert::differential(&dup_cert, &second);
    assert!(!diff.ok, "duplicate query id must fail differential");
    assert!(diff.detail.contains("duplicate"), "{}", diff.detail);

    // 2. Extra payload query with no obligation entry.
    let mut extra_cert = base.clone();
    let mut extra_payload = base_payload.clone();
    extra_payload.push(PayloadQuery {
        id: "forged.extra".into(),
        smt: "(assert false)\n(check-sat)\n".into(),
    });
    reseal_cert(&mut extra_cert, &extra_payload);
    for mode in [RecheckMode::Full, RecheckMode::DigestOnly] {
        let outcome = cert::recheck_sources(&extra_cert, Some(&src_pairs), &checker, mode);
        assert!(!outcome.ok, "extra payload query must fail in {mode:?}");
        assert!(
            outcome.checks.iter().any(|c| c.name == "payload" && !c.ok),
            "expected failing payload row in {mode:?}: {:?}",
            outcome.checks
        );
    }
    let diff = cert::differential(&extra_cert, &second);
    assert!(!diff.ok, "extra payload query must fail differential");
    assert!(
        diff.detail.contains("no obligation entry"),
        "{}",
        diff.detail
    );

    // 3. Missing payload query (obligation present in body, absent from payload).
    let mut missing_cert = base.clone();
    let mut missing_payload = base_payload.clone();
    missing_cert.body.obligations.push(CertObligation {
        id: "phantom.missing".into(),
        function: "id".into(),
        kind: "exit".into(),
        status: ObligationStatus::Discharged,
        smt_sha256: sha256_tag("(assert false)\n(check-sat)\n"),
    });
    // Ensure payload lacks phantom.missing even with sealed digests.
    missing_payload.retain(|q| q.id != "phantom.missing");
    reseal_cert(&mut missing_cert, &missing_payload);
    for mode in [RecheckMode::Full, RecheckMode::DigestOnly] {
        let outcome = cert::recheck_sources(&missing_cert, Some(&src_pairs), &checker, mode);
        assert!(!outcome.ok, "missing payload query must fail in {mode:?}");
        assert!(
            outcome.checks.iter().any(|c| c.name == "payload" && !c.ok),
            "expected failing payload row in {mode:?}: {:?}",
            outcome.checks
        );
    }
    let diff = cert::differential(&missing_cert, &second);
    assert!(!diff.ok, "missing payload query must fail differential");
    assert!(
        diff.detail.contains("missing from payload"),
        "{}",
        diff.detail
    );
}

fn sandbox_probe_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let source = r#"
use std::io::Write;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("spawn-grandchild") => {
            let pid_file = &args[1];
            let sentinel = &args[2];
            let exe = std::env::current_exe().expect("current exe");
            let child = std::process::Command::new(exe)
                .args(["grandchild", sentinel])
                .spawn()
                .expect("spawn grandchild");
            std::fs::write(pid_file, child.id().to_string()).expect("write pid");
            std::thread::sleep(Duration::from_secs(30));
        }
        Some("grandchild") => {
            let sentinel = &args[1];
            std::thread::sleep(Duration::from_millis(2500));
            let _ = std::fs::write(sentinel, "survived");
        }
        Some("echo-env") => {
            for key in &args[1..] {
                match std::env::var(key) {
                    Ok(v) => println!("{key}=SET:{v}"),
                    Err(_) => println!("{key}=UNSET"),
                }
            }
        }
        Some("flood-stderr") => {
            let mut err = std::io::stderr().lock();
            for i in 0..400 {
                let _ = writeln!(err, "line-{i:04}-abcdefghijklmnopqrstuvwxyz");
            }
            let _ = write!(err, "FINAL-STDERR-TAIL-MARKER");
            let _ = err.flush();
            std::process::exit(7);
        }
        other => panic!("unexpected mode: {other:?}"),
    }
}
"#;
        let exe_stem = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "tests".into());
        let root = option_env!("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join("sandbox_probe").join(exe_stem);
        std::fs::create_dir_all(&dir).expect("create probe dir");
        let src = dir.join("probe.rs");
        std::fs::write(&src, source).expect("write probe source");
        let out = dir.join(format!("sandbox_probe{}", std::env::consts::EXE_SUFFIX));
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let status = Command::new(rustc)
            .args(["--edition", "2021", "--crate-name", "sandbox_probe", "-o"])
            .arg(&out)
            .arg(&src)
            .status()
            .expect("compile probe");
        assert!(status.success(), "rustc failed to compile probe");
        out
    })
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: signal 0 probes existence without delivering a signal.
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output();
        match out {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                text.contains(&pid.to_string())
            }
            Err(_) => false,
        }
    }
}

#[test]
fn run_sandboxed_kills_grandchild_tree_on_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pid_file = dir.path().join("grandchild.pid");
    let sentinel = dir.path().join("sentinel.txt");
    let args = vec![
        "spawn-grandchild".to_string(),
        pid_file.to_string_lossy().into_owned(),
        sentinel.to_string_lossy().into_owned(),
    ];
    let started = Instant::now();
    let out = solver::run_sandboxed(
        sandbox_probe_binary(),
        &args,
        dir.path(),
        Duration::from_millis(800),
    )
    .expect("run_sandboxed succeeds");
    let elapsed = started.elapsed();

    assert!(out.timed_out, "expected timeout");
    assert!(out.exit_code.is_none());
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");

    let pid_text = std::fs::read_to_string(&pid_file).expect("grandchild pid should be written");
    let pid: u32 = pid_text.trim().parse().expect("valid pid");

    std::thread::sleep(Duration::from_millis(2800));
    assert!(
        !sentinel.exists(),
        "grandchild survived timeout and wrote sentinel file"
    );
    assert!(!pid_alive(pid), "grandchild pid {pid} is still alive");
}

#[test]
fn run_sandboxed_scrubs_secrets_and_bounds_stderr_tail() {
    let dir = tempfile::tempdir().expect("tempdir");
    let secrets = [
        ("TEST_AIS_OPENAI_API_KEY", "sk-dummy-1"),
        ("TEST_AIS_CUSTOM_TOKEN", "tok-dummy-2"),
        ("TEST_AIS_APP_SECRET", "sec-dummy-3"),
        ("TEST_AIS_DB_PASSWORD", "pwd-dummy-4"),
        ("TEST_AIS_DEPLOY_PRIVATE_KEY", "pk-dummy-5"),
        ("AWS_TEST_AIS_KEY", "aws-dummy-6"),
        ("AZURE_TEST_AIS_KEY", "az-dummy-7"),
        ("GCP_TEST_AIS_KEY", "gcp-dummy-8"),
        ("GOOGLE_APPLICATION_CREDENTIALS", "gac-dummy-9"),
        ("GITHUB_TOKEN", "gh-dummy-10"),
        ("GH_TOKEN", "gh-dummy-11"),
    ];
    let prev: Vec<(&str, Option<std::ffi::OsString>)> = secrets
        .iter()
        .map(|(k, v)| {
            let p = std::env::var_os(k);
            std::env::set_var(k, v);
            (*k, p)
        })
        .collect();

    let mut args = vec!["echo-env".to_string(), "PATH".to_string()];
    for (k, _) in &secrets {
        args.push((*k).to_string());
    }
    let out = solver::run_sandboxed(
        sandbox_probe_binary(),
        &args,
        dir.path(),
        Duration::from_secs(10),
    )
    .expect("run_sandboxed echo-env");

    for (k, p) in prev {
        match p {
            Some(v) => std::env::set_var(k, v),
            None => std::env::remove_var(k),
        }
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("PATH=SET:"), "PATH missing: {stdout}");
    for (k, _) in &secrets {
        assert!(
            stdout.contains(&format!("{k}=UNSET")),
            "secret {k} leaked: {stdout}"
        );
    }

    let tail_out = solver::run_sandboxed(
        sandbox_probe_binary(),
        &["flood-stderr".to_string()],
        dir.path(),
        Duration::from_secs(10),
    )
    .expect("run_sandboxed flood-stderr");
    assert_eq!(tail_out.exit_code, Some(7));
    assert_eq!(tail_out.stderr_tail_bytes.len(), STDERR_TAIL_BYTES);
    assert!(
        tail_out.stderr_tail.ends_with("FINAL-STDERR-TAIL-MARKER"),
        "stderr tail lost suffix: {}",
        tail_out.stderr_tail
    );
    assert!(
        !tail_out.stderr_tail.contains("line-0000-"),
        "stderr tail did not drop prefix"
    );
}

fn sample_toolchain(
    version: &str,
    primary_digest: &str,
    components: Vec<ComponentPin>,
) -> ToolchainPin {
    ToolchainPin {
        name: "verus".into(),
        version: version.into(),
        primary_binary_digest: primary_digest.into(),
        components,
        toolchain_id: Some("1.88.0-x86_64-pc-windows-msvc".into()),
        command: vec!["verus".into(), "{input}".into()],
    }
}

#[test]
fn recheck_options_gate_version_family_matching() {
    let comp_a = vec![ComponentPin {
        role: "z3".into(),
        path_hint: "z3".into(),
        sha256: sha256_tag("z3-win"),
    }];
    let comp_b = vec![ComponentPin {
        role: "z3".into(),
        path_hint: "z3".into(),
        sha256: sha256_tag("z3-linux"),
    }];
    let pinned = sample_toolchain("0.2025.6-win", &sha256_tag("bin-win"), comp_a);
    let other_os = sample_toolchain("0.2025.9-linux", &sha256_tag("bin-linux"), comp_b.clone());
    let wrong_minor = sample_toolchain("0.2026.1-linux", &sha256_tag("bin-linux2"), comp_b);

    // Default strict mode rejects any binary/component mismatch.
    assert!(verify_toolchain_pin(
        &pinned,
        &other_os,
        DeductiveMechanism::NativeDeductive,
        RecheckOptions::default()
    )
    .is_err());

    // allow_version_family without differential or ProofTermKernel is refused.
    let unsafe_opts = RecheckOptions {
        allow_version_family: true,
        differential: false,
    };
    for mech in [
        DeductiveMechanism::SmtVerdict,
        DeductiveMechanism::NativeDeductive,
        DeductiveMechanism::BoundedUnwind,
    ] {
        assert!(
            verify_toolchain_pin(&pinned, &other_os, mech, unsafe_opts).is_err(),
            "must refuse allow_version_family for {mech:?} without differential"
        );
    }

    // Properly paired with differential == true accepts matching version family.
    let diff_opts = RecheckOptions {
        allow_version_family: true,
        differential: true,
    };
    assert!(verify_toolchain_pin(
        &pinned,
        &other_os,
        DeductiveMechanism::NativeDeductive,
        diff_opts
    )
    .is_ok());

    // Properly paired with ProofTermKernel accepts matching version family.
    assert!(verify_toolchain_pin(
        &pinned,
        &other_os,
        DeductiveMechanism::ProofTermKernel,
        unsafe_opts
    )
    .is_ok());

    // Still refuses mismatched version family even when differential is true.
    assert!(verify_toolchain_pin(
        &pinned,
        &wrong_minor,
        DeductiveMechanism::ProofTermKernel,
        diff_opts
    )
    .is_err());
}

#[test]
fn cert_v2_digest_determinism_tamper_detection_and_explicit_dispatch() {
    let comps_unsorted = vec![
        ComponentPin {
            role: "z3".into(),
            path_hint: "z3".into(),
            sha256: sha256_tag("z3"),
        },
        ComponentPin {
            role: "libvstd".into(),
            path_hint: "libvstd.rlib".into(),
            sha256: sha256_tag("vstd"),
        },
    ];
    let comps_sorted = vec![comps_unsorted[1].clone(), comps_unsorted[0].clone()];

    let unit = BackendUnit::from_files(
        vec![(PathBuf::from("src/lib.rs"), b"pub fn f() {}".to_vec())],
        Some("f".into()),
    );
    let make = |comps| {
        CertificateV2::build(
            TrustTier::FormalDeductive,
            DeductiveMechanism::NativeDeductive,
            "rust".into(),
            Property::default(),
            "f".into(),
            42,
            20,
            unit.source_digest.clone(),
            unit.source_pins.clone(),
            vec![Annotation {
                target: "src/lib.rs:f:loop1".into(),
                kind: "invariant".into(),
                text: "i >= 0".into(),
            }],
            sample_toolchain("0.2025.6", &sha256_tag("verus"), comps),
            CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: None,
            },
            vec![CertV2Obligation {
                id: "f.post0".into(),
                target: "f".into(),
                kind: "postcondition".into(),
                status: ObligationStatus::Discharged,
                artifact_sha256: sha256_tag("artifact"),
            }],
            "transcript",
            "polymorph proof recheck --cert c.json",
            ArtifactKind::RerunSpec,
            br#"{"entry":"f"}"#,
        )
        .expect("build v2 cert")
    };

    let c1 = make(comps_unsorted);
    let c2 = make(comps_sorted);
    assert_eq!(c1.format, CERT_V2_FORMAT);
    assert_eq!(
        c1.digest, c2.digest,
        "component order must not alter digest"
    );
    assert!(c1.digest_ok());
    assert_eq!(c1.decoded_blob().unwrap(), br#"{"entry":"f"}"#);

    let canonical = c1.canonical_body().unwrap();
    assert!(!canonical.contains("timestamp"), "no timestamps in body");
    let first_key = canonical.split('"').nth(1).unwrap();
    assert_eq!(first_key, "ais_version", "keys must be sorted: {canonical}");

    // 1-byte tamper detection on body and blob.
    let mut tampered_body = c1.clone();
    tampered_body.body.seed = 43;
    assert!(!tampered_body.digest_ok());

    let mut tampered_blob = c1.clone();
    tampered_blob.blob = b64_encode(br#"{"entry":"g"}"#);
    assert!(tampered_blob.decoded_blob().is_err());

    // Round-trip through CertificateDoc.
    let doc_json = serde_json::to_string(&CertificateDoc::V2(c1.clone())).unwrap();
    let decoded: CertificateDoc = serde_json::from_str(&doc_json).unwrap();
    assert_eq!(decoded, CertificateDoc::V2(c1));

    // Explicit format dispatch gives exact per-variant field errors.
    let missing_fmt = serde_json::from_str::<CertificateDoc>(r#"{"digest":"sha256:00"}"#)
        .unwrap_err()
        .to_string();
    assert!(missing_fmt.contains("format"), "{missing_fmt}");

    let unknown_fmt = serde_json::from_str::<CertificateDoc>(r#"{"format":"ais-cert-v99"}"#)
        .unwrap_err()
        .to_string();
    assert!(unknown_fmt.contains("ais-cert-v99"), "{unknown_fmt}");

    let bad_v1 = serde_json::from_str::<CertificateDoc>(r#"{"format":"ais-cert-v1"}"#)
        .unwrap_err()
        .to_string();
    assert!(bad_v1.contains("body"), "{bad_v1}");

    let bad_v2 = serde_json::from_str::<CertificateDoc>(
        r#"{"format":"ais-cert-v2","body":{"format":"ais-cert-v2"},"digest":"x"}"#,
    )
    .unwrap_err()
    .to_string();
    assert!(bad_v2.contains("ais_version"), "{bad_v2}");
}

#[test]
fn backend_unit_source_digest_prevents_boundary_collisions() {
    let u1 = BackendUnit::from_files(vec![(PathBuf::from("a"), b"b\nc".to_vec())], None);
    let u2 = BackendUnit::from_files(
        vec![
            (PathBuf::from("a"), b"b".to_vec()),
            (PathBuf::from("c"), Vec::new()),
        ],
        None,
    );
    assert_ne!(u1.source_digest, u2.source_digest);

    let u3 = BackendUnit::from_files(vec![(PathBuf::from("ab"), b"c".to_vec())], None);
    let u4 = BackendUnit::from_files(vec![(PathBuf::from("a"), b"bc".to_vec())], None);
    assert_ne!(u3.source_digest, u4.source_digest);

    let fwd = BackendUnit::from_files(
        vec![
            (PathBuf::from("a.rs"), b"1".to_vec()),
            (PathBuf::from("b.rs"), b"2".to_vec()),
        ],
        None,
    );
    let rev = BackendUnit::from_files(
        vec![
            (PathBuf::from("b.rs"), b"2".to_vec()),
            (PathBuf::from("a.rs"), b"1".to_vec()),
        ],
        None,
    );
    assert_eq!(fwd.source_digest, rev.source_digest);
}

#[test]
fn registry_and_request_validation_contracts() {
    assert_eq!(
        BackendRegistry::resolve("ais-core", "smtlib2").unwrap().id,
        "smtlib2"
    );
    assert_eq!(
        BackendRegistry::resolve("ais", "smtlib2-z3").unwrap().id,
        "smtlib2"
    );
    assert!(BackendRegistry::resolve("rust", "smtlib2").is_err());
    assert!(BackendRegistry::resolve("rust", "nonexistent").is_err());

    let mut req = id_request();
    assert!(req.validate().is_ok());

    req.property.kind = PropertyKind::Safety;
    req.property.expr = None;
    assert!(req.validate().is_err());

    req.property.kind = PropertyKind::Refinement;
    assert!(req.validate().is_err());

    req.property.kind = PropertyKind::Postcondition;
    req.source.files[0].path = "   ".into();
    assert!(req.validate().is_err());

    // Ensure SmtLib2Backend re-check refuses v2 certs cleanly.
    let checker = fake_solver::checker(&["--answer", "unsat"], Duration::from_secs(5));
    let backend = SmtLib2Backend::new(checker);
    let dummy_v2 = CertificateV2::build(
        TrustTier::FormalDeductive,
        DeductiveMechanism::NativeDeductive,
        "rust".into(),
        Property::default(),
        "f".into(),
        1,
        1,
        sha256_tag("src"),
        Vec::new(),
        Vec::new(),
        sample_toolchain("0.2025.6", &sha256_tag("verus"), Vec::new()),
        CertificateGuards {
            vacuity_checked: true,
            consistency_checked: true,
            unwinding_assertions_discharged: None,
        },
        Vec::new(),
        "",
        "cmd",
        ArtifactKind::RerunSpec,
        b"{}",
    )
    .unwrap();
    let res = <SmtLib2Backend as polymorph_ais::backend::ProofBackend>::recheck(
        &backend,
        &CertificateDoc::V2(dummy_v2),
        &[],
        RecheckMode::DigestOnly,
    );
    assert!(!res.ok);
}

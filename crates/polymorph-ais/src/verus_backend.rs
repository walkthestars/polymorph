//! Native Rust deductive proof backend powered by Verus.
//!
//! Security & soundness invariants:
//! - Every source file is scanned fail-closed by [`crate::verus_scan`] before
//!   Verus is ever executed.
//! - Relative paths are strictly validated against traversal, drive prefixes,
//!   absolute paths, and NUL bytes.
//! - All five active release components (`verus`, `rust_verify`, `libvstd`,
//!   `vstd_vir`, bundled `z3`) plus the normalized `rustc` `toolchain_id` are
//!   pinned inside every `ais-cert-v2` certificate.
//! - A vacuity probe (`proof fn __polymorph_vacuity_probe_<entry>`) is injected
//!   into a scratch copy during both `precheck` and `recheck`; it must run and
//!   fail on `assert(false)`.
//! - Pass requires exit code `0`, `success == true`, `errors == 0`, and
//!   `verified >= 1`. Zero verified items are refused as unsupported.
//! - Failed checks report parsed diagnostic spans and never fabricate witnessed
//!   counterexamples (`counterexamples` is always empty).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use syn::visit::{self, Visit};

use crate::backend::{
    AdmitError, BackendCapabilities, BackendUnit, CheckResult, Precheck, PreparedUnit, ProofBackend,
};
use crate::cert::{
    self, ArtifactKind, CertV2Obligation, CertificateDoc, CertificateGuards, CertificateV2,
    ComponentPin, DeductiveMechanism, RecheckCheck, RecheckMode, RecheckOptions, RecheckOutcome,
    ToolchainPin, TrustTier, CERT_V2_FORMAT,
};
use crate::classify::Assessment;
use crate::propose::{LoopBrief, Proposal};
use crate::solver;
use crate::types::{
    Annotation, FailureClass, Obligation, ObligationStatus, Property, PropertyKind, Verdict,
};
use crate::verus_scan;

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const VACUITY_PROBE_MARKER: &str = "polymorph_vacuity_probe";

/// Environment variable overriding `verus` binary discovery.
pub const VERUS_BIN_ENV: &str = "POLYMORPH_VERUS_BIN";

/// Exact replay specification embedded in `ais-cert-v2` blobs for Verus proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerusRerunSpec {
    /// Crate root file passed to Verus (relative POSIX path).
    pub entry_file: String,
    /// Verified entry function symbol.
    pub entry_fn: String,
    /// Whether `--crate-type=lib` was passed (no `fn main` in entry file).
    pub crate_type_lib: bool,
    /// Exact argv template pinned for replay (`{input}` names the crate root).
    pub argv_template: Vec<String>,
    /// Per-invocation timeout in seconds.
    pub timeout_s: u64,
    /// Determinism seed recorded with the request.
    pub seed: u64,
}

/// Parsed summary of Verus's `--output-json` stdout payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerusJsonOutput {
    pub encountered_error: bool,
    pub encountered_vir_error: bool,
    pub success: bool,
    pub verified: Option<u64>,
    pub errors: Option<u64>,
    pub verus_version: Option<String>,
    pub verus_toolchain: Option<String>,
    pub verus_commit: Option<String>,
    pub func_details: BTreeMap<String, Vec<String>>,
}

/// One diagnostic parsed from Verus/rustc newline-delimited JSON stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerusDiagnostic {
    pub level: String,
    pub message: String,
    pub file_name: Option<String>,
    pub line_start: Option<u32>,
    pub column_start: Option<u32>,
    pub rendered: Option<String>,
    pub snippet_lines: Vec<String>,
}

/// Result of running the Verus vacuity probe on a scratch copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VacuityOutcome {
    /// The probe executed and Verus rejected `assert(false)` as expected.
    Consistent { elapsed_ms: u64 },
    /// Verus verified `assert(false)` with 0 errors: precondition is vacuous.
    Inconsistent { message: String, elapsed_ms: u64 },
    /// The probe timed out before reaching a verdict.
    Timeout { message: String, elapsed_ms: u64 },
    /// The probe could not be injected or Verus errored before checking it.
    Error { message: String, elapsed_ms: u64 },
}

/// Resolved native Rust backend backed by a pinned 5-component Verus install.
pub struct VerusBackend {
    binary: PathBuf,
    pin: ToolchainPin,
    vacuity_verified: Mutex<BTreeSet<(String, String)>>,
}

impl std::fmt::Debug for VerusBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerusBackend")
            .field("binary", &self.binary)
            .field("pin", &self.pin)
            .finish()
    }
}

impl VerusBackend {
    /// Resolve `verus` from `POLYMORPH_VERUS_BIN` or `PATH` (following launcher shims)
    /// and hash all five active release components.
    pub fn resolve() -> Result<Self, String> {
        let candidate = if let Some(override_bin) = std::env::var_os(VERUS_BIN_ENV) {
            if override_bin.is_empty() {
                return Err(format!("{VERUS_BIN_ENV} is set but empty"));
            }
            let p = PathBuf::from(override_bin);
            if !p.is_file() {
                return Err(format!(
                    "{VERUS_BIN_ENV} points to missing file {:?}",
                    p.display()
                ));
            }
            p
        } else {
            solver::which("verus")
                .ok_or_else(|| "verus executable was not found on PATH".to_string())?
        };
        Self::resolve_binary(&candidate)
    }

    /// Resolve a specific `verus` executable path and pin all five release components.
    pub fn resolve_binary(candidate: &Path) -> Result<Self, String> {
        let binary = solver::follow_shim(candidate);
        if !binary.is_file() {
            return Err(format!(
                "verus executable {:?} is not a file",
                binary.display()
            ));
        }
        let release_dir = binary.parent().ok_or_else(|| {
            format!(
                "cannot determine Verus release directory for {:?}",
                binary.display()
            )
        })?;

        let exe_suffix = std::env::consts::EXE_SUFFIX;
        let verus_hint = binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("verus{exe_suffix}"));

        let verus_sha = sha256_file(&binary)?;
        let spec = [
            ("rust_verify", format!("rust_verify{exe_suffix}")),
            ("libvstd", "libvstd.rlib".to_string()),
            ("vstd_vir", "vstd.vir".to_string()),
            ("z3", format!("z3{exe_suffix}")),
        ];

        let mut components = Vec::with_capacity(5);
        components.push(ComponentPin {
            role: "verus".into(),
            path_hint: verus_hint,
            sha256: verus_sha.clone(),
        });
        for (role, filename) in spec {
            let path = release_dir.join(&filename);
            if !path.is_file() {
                return Err(format!(
                    "missing required Verus component {role} ({filename}) in {}",
                    release_dir.display()
                ));
            }
            let sha256 = sha256_file(&path)?;
            components.push(ComponentPin {
                role: role.into(),
                path_hint: filename,
                sha256,
            });
        }

        let probe_dir = tempfile::Builder::new()
            .prefix("ais-verus-ver-")
            .tempdir()
            .map_err(|e| format!("cannot create tempdir for verus --version: {e}"))?;
        let ver_out = solver::run_sandboxed(
            &binary,
            &["--version".to_string()],
            probe_dir.path(),
            VERSION_PROBE_TIMEOUT,
        )?;
        if ver_out.timed_out {
            return Err("verus --version timed out".into());
        }
        if ver_out.exit_code != Some(0) {
            return Err(format!(
                "verus --version exited with {:?}: {}",
                ver_out.exit_code,
                ver_out.stderr_tail.trim()
            ));
        }
        let ver_text = String::from_utf8_lossy(&ver_out.stdout);
        let (version, toolchain_id) = parse_verus_version(&ver_text);

        let pin = ToolchainPin {
            name: "verus".into(),
            version,
            primary_binary_digest: verus_sha,
            components,
            toolchain_id,
            command: vec![
                "verus".into(),
                "{input}".into(),
                "--no-external-by-default".into(),
                "--no-cheating".into(),
                "--output-json".into(),
                "--error-format=json".into(),
                "--color".into(),
                "never".into(),
            ],
        }
        .normalized();

        Ok(Self {
            binary,
            pin,
            vacuity_verified: Mutex::new(BTreeSet::new()),
        })
    }

    /// Run a full or digest-only recheck with explicit [`RecheckOptions`].
    pub fn recheck_with_options(
        &self,
        cert: &CertificateDoc,
        sources: &[(String, Vec<u8>)],
        mode: RecheckMode,
        opts: RecheckOptions,
    ) -> RecheckOutcome {
        let CertificateDoc::V2(c) = cert else {
            return RecheckOutcome {
                ok: false,
                verdict: "failed".into(),
                checks: vec![RecheckCheck {
                    name: "format".into(),
                    ok: false,
                    detail: format!(
                        "verus backend only re-checks {CERT_V2_FORMAT} certificates, got {:?}",
                        cert.format()
                    ),
                }],
            };
        };

        let mut checks = Vec::new();
        let mut ok = true;
        let mut push = |name: &str, good: bool, detail: String| {
            if !good {
                ok = false;
            }
            checks.push(RecheckCheck {
                name: name.to_string(),
                ok: good,
                detail,
            });
        };

        let format_ok = c.format == CERT_V2_FORMAT && c.body.format == CERT_V2_FORMAT;
        push(
            "format",
            format_ok,
            format!("certificate advertises {:?}", c.format),
        );

        let digest_ok = c.digest_ok();
        push(
            "self_digest",
            digest_ok,
            if digest_ok {
                format!("body digest matches {}", c.digest)
            } else {
                "body digest does not match canonical sorted-key JSON body".into()
            },
        );

        let tier_ok = c.body.trust_tier == TrustTier::FormalDeductive
            && c.body.mechanism == DeductiveMechanism::NativeDeductive
            && c.body.language == "rust";
        push(
            "trust_tier",
            tier_ok,
            format!(
                "trust_tier={:?} mechanism={:?} language={:?}",
                c.body.trust_tier, c.body.mechanism, c.body.language
            ),
        );

        let guards_ok = c.body.guards.vacuity_checked
            && c.body.guards.consistency_checked
            && c.body.guards.unwinding_assertions_discharged.is_none();
        push(
            "guards",
            guards_ok,
            format!(
                "vacuity_checked={} consistency_checked={} unwinding_assertions_discharged={:?}",
                c.body.guards.vacuity_checked,
                c.body.guards.consistency_checked,
                c.body.guards.unwinding_assertions_discharged
            ),
        );

        let kind_ok = c.artifact_kind == ArtifactKind::RerunSpec;
        push(
            "artifact_kind",
            kind_ok,
            format!("artifact_kind={:?}", c.artifact_kind),
        );

        let spec: Option<VerusRerunSpec> = match c.decoded_blob() {
            Ok(bytes) => match serde_json::from_slice(&bytes) {
                Ok(parsed) => {
                    push(
                        "blob",
                        true,
                        format!("blob digest matches {}", c.blob_digest),
                    );
                    Some(parsed)
                }
                Err(e) => {
                    push("blob", false, format!("invalid rerun spec JSON: {e}"));
                    None
                }
            },
            Err(e) => {
                push("blob", false, e);
                None
            }
        };

        let pin_res =
            cert::verify_toolchain_pin(&c.body.toolchain, &self.pin, c.body.mechanism, opts);
        match pin_res {
            Ok(detail) => push("toolchain", true, detail),
            Err(err) => push("toolchain", false, err),
        }

        let cmd_ok = c.body.toolchain.command == self.pin.command;
        push(
            "toolchain_command",
            cmd_ok,
            if cmd_ok {
                "toolchain command template matches pinned verus invocation".into()
            } else {
                format!(
                    "toolchain command mismatch: certificate pins {:?}, expected {:?}",
                    c.body.toolchain.command, self.pin.command
                )
            },
        );

        let rerun_pin_res = match spec.as_ref() {
            Some(rerun) => {
                validate_rerun_spec_pin(rerun, &c.body.entry, c.body.solver_timeout_s, c.body.seed)
                    .and_then(|(norm_entry, argv)| {
                        let in_manifest = c.body.source_files.iter().any(|pin| {
                            normalize_rel_path(&pin.path).ok().as_deref()
                                == Some(norm_entry.as_str())
                        });
                        if !in_manifest {
                            Err(format!(
                                "rerun spec entry_file {norm_entry:?} is not present in certificate source_files"
                            ))
                        } else {
                            Ok((norm_entry, argv))
                        }
                    })
            }
            None => Err("cannot validate missing rerun spec".into()),
        };
        if let Err(ref err) = rerun_pin_res {
            push("rerun_spec", false, err.clone());
        }

        let obligations_ok = !c.body.obligations.is_empty()
            && c.body
                .obligations
                .iter()
                .all(|o| o.status == ObligationStatus::Discharged)
            && c.body
                .obligations
                .iter()
                .all(|o| o.artifact_sha256 == c.blob_digest);
        push(
            "obligations",
            obligations_ok,
            if c.body.obligations.is_empty() {
                "empty obligation set is not a proof".into()
            } else if c
                .body
                .obligations
                .iter()
                .any(|o| o.status != ObligationStatus::Discharged)
            {
                "one or more obligations are not discharged".into()
            } else if c
                .body
                .obligations
                .iter()
                .any(|o| o.artifact_sha256 != c.blob_digest)
            {
                "one or more obligations do not bind artifact_sha256 to blob_digest".into()
            } else {
                format!(
                    "all {} obligations are discharged and bound to blob_digest",
                    c.body.obligations.len()
                )
            },
        );

        let mut manifest_seen = BTreeSet::new();
        let mut manifest_seen_lower = BTreeSet::new();
        let mut manifest_err = None;
        for pin in &c.body.source_files {
            let rel = match normalize_rel_path(&pin.path) {
                Ok(r) => r,
                Err(e) => {
                    manifest_err = Some(format!("invalid pinned source path {:?}: {e}", pin.path));
                    break;
                }
            };
            if !manifest_seen.insert(rel.clone()) {
                manifest_err = Some(format!("duplicate pinned source path {rel:?}"));
                break;
            }
            if !manifest_seen_lower.insert(rel.to_ascii_lowercase()) {
                manifest_err = Some(format!("case-colliding pinned source path {rel:?}"));
                break;
            }
        }
        push(
            "manifest_binding",
            manifest_err.is_none(),
            manifest_err.unwrap_or_else(|| {
                format!(
                    "{} pinned source path(s) are normalized and distinct",
                    c.body.source_files.len()
                )
            }),
        );

        if mode == RecheckMode::DigestOnly && sources.is_empty() {
            if let Ok((norm_entry, _)) = &rerun_pin_res {
                let rerun = spec.as_ref().expect("set when rerun_pin_res is Ok");
                push(
                    "rerun_spec",
                    true,
                    format!(
                        "entry_file={norm_entry} entry_fn={} crate_type_lib={} timeout_s={}",
                        rerun.entry_fn, rerun.crate_type_lib, rerun.timeout_s
                    ),
                );
            }
            push(
                "mode",
                true,
                "digest-only: source binding, verus scan, vacuity probe, and replay skipped".into(),
            );
            return RecheckOutcome {
                ok,
                verdict: if ok { "proved".into() } else { "failed".into() },
                checks,
            };
        }

        // Bind and validate supplied source files.
        let normalized_sources = match normalize_and_validate_sources(sources) {
            Ok(s) => s,
            Err(e) => {
                push("source_files", false, e);
                return RecheckOutcome {
                    ok: false,
                    verdict: "failed".into(),
                    checks,
                };
            }
        };

        let mut pin_problems = Vec::new();
        if normalized_sources.is_empty() {
            pin_problems.push("no source files supplied".to_string());
        } else if normalized_sources.len() != c.body.source_files.len() {
            pin_problems.push(format!(
                "supplied {} source file(s), certificate pins {}",
                normalized_sources.len(),
                c.body.source_files.len()
            ));
        } else {
            let by_path: BTreeMap<&str, &[u8]> = normalized_sources
                .iter()
                .map(|(p, b)| (p.as_str(), b.as_slice()))
                .collect();
            for pin in &c.body.source_files {
                let norm_pin = normalize_rel_path(&pin.path).unwrap_or_else(|_| pin.path.clone());
                match by_path.get(norm_pin.as_str()) {
                    None => pin_problems.push(format!("missing pinned file {:?}", pin.path)),
                    Some(bytes) => {
                        let got = cert::sha256_bytes(bytes);
                        let got_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                        if got != pin.digest || got_len != pin.bytes {
                            pin_problems.push(format!(
                                "{}: digest/bytes mismatch (actual {got} / {got_len}, pinned {} / {})",
                                pin.path, pin.digest, pin.bytes
                            ));
                        }
                    }
                }
            }
        }
        push(
            "source_files",
            pin_problems.is_empty(),
            if pin_problems.is_empty() {
                format!("{} source pin(s) verified", c.body.source_files.len())
            } else {
                pin_problems.join("; ")
            },
        );

        let got_digest = cert::source_digest_multi(&normalized_sources);
        let digest_match = got_digest == c.body.source_digest;
        push(
            "source_digest",
            digest_match,
            format!(
                "computed {got_digest}, certificate pins {}",
                c.body.source_digest
            ),
        );

        if mode == RecheckMode::DigestOnly {
            if let Ok((norm_entry, _)) = &rerun_pin_res {
                let rerun = spec.as_ref().expect("set when rerun_pin_res is Ok");
                push(
                    "rerun_spec",
                    true,
                    format!(
                        "entry_file={norm_entry} entry_fn={} crate_type_lib={} timeout_s={}",
                        rerun.entry_fn, rerun.crate_type_lib, rerun.timeout_s
                    ),
                );
            }
            push(
                "mode",
                true,
                "digest-only: verus scan, vacuity probe, and replay skipped".into(),
            );
            return RecheckOutcome {
                ok,
                verdict: if ok { "proved".into() } else { "failed".into() },
                checks,
            };
        }

        // Full mode: re-run cheat/axiom scanner, then only invoke Verus if source binding,
        // rerun spec validation, and pre-admission scanning all succeed.
        let source_ok = pin_problems.is_empty() && digest_match;
        let path_pairs: Vec<(PathBuf, Vec<u8>)> = normalized_sources
            .iter()
            .map(|(p, b)| (PathBuf::from(p), b.clone()))
            .collect();
        let scan_violations = verus_scan::scan_files(&path_pairs);
        let scan_ok = scan_violations.is_empty();
        push(
            "verus_scan",
            scan_ok,
            if scan_ok {
                format!("scanned {} file(s): clean", path_pairs.len())
            } else {
                verus_scan::format_violations(&scan_violations)
            },
        );

        let validated_rerun = if let (Some(rerun), Ok(_)) = (spec, rerun_pin_res) {
            match validate_rerun_spec(
                &rerun,
                &c.body.entry,
                c.body.solver_timeout_s,
                c.body.seed,
                &normalized_sources,
            ) {
                Ok((norm_entry, canonical_argv)) => {
                    push(
                        "rerun_spec",
                        true,
                        format!(
                            "entry_file={norm_entry} entry_fn={} crate_type_lib={} timeout_s={}",
                            rerun.entry_fn, rerun.crate_type_lib, rerun.timeout_s
                        ),
                    );
                    Some((rerun, norm_entry, canonical_argv))
                }
                Err(err) => {
                    push("rerun_spec", false, err);
                    None
                }
            }
        } else {
            None
        };
        let rerun_ok = validated_rerun.is_some();

        if !source_ok || !scan_ok || !rerun_ok {
            let reason = "skipped because source binding, rerun spec, or verus_scan failed";
            push("vacuity_probe", false, reason.into());
            push("replay", false, reason.into());
            return RecheckOutcome {
                ok: false,
                verdict: "failed".into(),
                checks,
            };
        }

        let (_rerun, norm_entry, canonical_argv) = validated_rerun.expect("checked rerun_ok");
        let timeout = Duration::from_secs(c.body.solver_timeout_s.max(1));
        let vac = run_vacuity_probe(
            &self.binary,
            &normalized_sources,
            &norm_entry,
            &c.body.entry,
            _rerun.crate_type_lib,
            timeout,
        );
        match vac {
            VacuityOutcome::Consistent { elapsed_ms } => push(
                "vacuity_probe",
                true,
                format!("probe failed assert(false) as expected ({elapsed_ms}ms)"),
            ),
            VacuityOutcome::Inconsistent { message, .. } => push("vacuity_probe", false, message),
            VacuityOutcome::Timeout { message, .. } => push("vacuity_probe", false, message),
            VacuityOutcome::Error { message, .. } => push("vacuity_probe", false, message),
        }

        let replay_res = run_verus_on_files(
            &self.binary,
            &normalized_sources,
            &norm_entry,
            &canonical_argv,
            timeout,
        );
        match replay_res {
            Err(e) => push("replay", false, e),
            Ok(out) if out.timed_out => push("replay", false, "verus replay timed out".into()),
            Ok(out) if out.exit_code == Some(0) => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                match parse_verus_json(&stdout) {
                    Ok(parsed)
                        if parsed.success
                            && !parsed.encountered_error
                            && !parsed.encountered_vir_error
                            && parsed.errors == Some(0)
                            && parsed.verified.unwrap_or(0) >= 1
                            && entry_fn_verified(&parsed, &c.body.entry) =>
                    {
                        push(
                            "replay",
                            true,
                            format!(
                                "verus replayed cleanly: verified={} errors=0 ({}ms)",
                                parsed.verified.unwrap_or(0),
                                out.elapsed_ms
                            ),
                        );
                    }
                    Ok(parsed)
                        if parsed.success
                            && !parsed.encountered_error
                            && !parsed.encountered_vir_error
                            && parsed.errors == Some(0)
                            && parsed.verified.unwrap_or(0) >= 1 =>
                    {
                        push(
                            "replay",
                            false,
                            format!(
                                "verus replay reported verified={} errors=0, but entry {:?} was not cleanly verified in func-details",
                                parsed.verified.unwrap_or(0),
                                c.body.entry
                            ),
                        );
                    }
                    Ok(parsed) => push(
                        "replay",
                        false,
                        format!(
                            "verus replay did not verify cleanly: success={} verified={:?} errors={:?}",
                            parsed.success, parsed.verified, parsed.errors
                        ),
                    ),
                    Err(e) => push(
                        "replay",
                        false,
                        format!("failed to parse verus JSON output on replay: {e}"),
                    ),
                }
            }
            Ok(out) => {
                let diags = parse_rustc_diagnostics(&out.stderr_tail);
                let detail = format_diagnostics(&diags, None);
                push(
                    "replay",
                    false,
                    format!(
                        "verus replay exited with {:?}: {}",
                        out.exit_code,
                        if detail.is_empty() {
                            out.stderr_tail.trim().to_string()
                        } else {
                            detail
                        }
                    ),
                );
            }
        }

        RecheckOutcome {
            ok,
            verdict: if ok { "proved".into() } else { "failed".into() },
            checks,
        }
    }

    fn record_vacuity_ok(&self, source_digest: &str, entry: &str) {
        let mut g = self
            .vacuity_verified
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.insert((source_digest.to_string(), entry.to_string()));
    }

    fn was_vacuity_ok(&self, source_digest: &str, entry: &str) -> bool {
        let g = self
            .vacuity_verified
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        g.contains(&(source_digest.to_string(), entry.to_string()))
    }
}

impl ProofBackend for VerusBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            name: "verus",
            languages: vec!["rust"],
            trust_tier: TrustTier::FormalDeductive,
            mechanism: DeductiveMechanism::NativeDeductive,
            limits: vec![
                "no unsafe blocks, functions, traits, impls, or extern blocks",
                "no admit/assume calls or verifier bypass attributes",
                "no axiom fn declarations",
                "no macro_rules!, include!, include_str!, include_bytes!, or #[path = ...]",
                "unverified/zero-item crates are refused",
            ],
        }
    }

    fn toolchain_pin(&self) -> ToolchainPin {
        self.pin.clone()
    }

    fn admit(&self, unit: &BackendUnit, property: &Property) -> Result<PreparedUnit, AdmitError> {
        if unit.files.is_empty() {
            return Err(AdmitError::Unsupported {
                message: "verus unit contains no source files".into(),
            });
        }

        let mut normalized_files = Vec::with_capacity(unit.files.len());
        let mut utf8_files = Vec::with_capacity(unit.files.len());
        let mut seen = BTreeSet::new();
        let mut seen_lower = BTreeSet::new();
        for (path, bytes) in &unit.files {
            let raw = path.to_string_lossy();
            let norm =
                normalize_rel_path(&raw).map_err(|message| AdmitError::Unsupported { message })?;
            if !seen.insert(norm.clone()) {
                return Err(AdmitError::Unsupported {
                    message: format!("duplicate source path {norm:?}"),
                });
            }
            if !seen_lower.insert(norm.to_ascii_lowercase()) {
                return Err(AdmitError::Unsupported {
                    message: format!("case-colliding source path {norm:?}"),
                });
            }
            let text = String::from_utf8(bytes.clone()).map_err(|e| AdmitError::Unsupported {
                message: format!("source file {norm:?} is not valid UTF-8: {e}"),
            })?;
            normalized_files.push((PathBuf::from(&norm), bytes.clone()));
            utf8_files.push((norm, text));
        }

        let violations = verus_scan::scan_files(&normalized_files);
        if !violations.is_empty() {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "verus pre-admission scan rejected source: {}",
                    verus_scan::format_violations(&violations)
                ),
            });
        }

        for (norm, text) in &utf8_files {
            if has_non_brace_verus(text) {
                return Err(AdmitError::Unsupported {
                    message: format!(
                        "{norm}: non-brace verus!(...) / verus![...] macro invocation is not supported; use verus! {{ ... }}"
                    ),
                });
            }
        }

        if property.kind == PropertyKind::Refinement {
            return Err(AdmitError::Ceiling {
                message: "refinement properties are outside the current native Verus adapter; \
                          escalate to a human"
                    .into(),
            });
        }

        let entry_file = choose_entry_file(&utf8_files);
        let root_text = utf8_files
            .iter()
            .find(|(p, _)| p == &entry_file)
            .map(|(_, t)| t.clone())
            .unwrap_or_default();

        let entry = match &unit.entry {
            Some(name) => {
                let mut total_defs = 0usize;
                for (_, text) in &utf8_files {
                    total_defs += count_fn_definitions(text, name);
                }
                if total_defs == 0 {
                    return Err(AdmitError::Unsupported {
                        message: format!("entry function {name:?} was not found in the unit"),
                    });
                }
                if total_defs > 1 {
                    return Err(AdmitError::Unsupported {
                        message: format!(
                            "ambiguous entry function: multiple definitions of {name:?} found"
                        ),
                    });
                }
                name.clone()
            }
            None => {
                let inferred = default_entry_fn(&root_text)
                    .or_else(|| {
                        utf8_files
                            .iter()
                            .find_map(|(_, text)| default_entry_fn(text))
                    })
                    .ok_or_else(|| AdmitError::Unsupported {
                        message: "the unit defines no verifiable function".into(),
                    })?;
                let total_defs: usize = utf8_files
                    .iter()
                    .map(|(_, text)| count_fn_definitions(text, &inferred))
                    .sum();
                if total_defs > 1 {
                    return Err(AdmitError::Unsupported {
                        message: format!(
                            "ambiguous entry function: multiple definitions of {inferred:?} found"
                        ),
                    });
                }
                inferred
            }
        };

        let normalized_unit = BackendUnit::from_files(normalized_files, Some(entry.clone()));
        Ok(PreparedUnit {
            entry,
            language: "rust".into(),
            unit: normalized_unit,
            property: property.clone(),
            program: None,
            goal: None,
            source_text: root_text,
            legacy_source_digest: String::new(),
            legacy_source_pins: Vec::new(),
            annotations: Vec::new(),
        })
    }

    fn describe_targets(&self, _unit: &PreparedUnit) -> Vec<LoopBrief> {
        Vec::new()
    }

    fn precheck(&self, unit: &PreparedUnit, timeout: Duration, _seed: u64) -> Precheck {
        let files = match unit_to_sorted_pairs(&unit.unit) {
            Ok(f) => f,
            Err(e) => return Precheck::Error(e),
        };
        let utf8_files: Vec<(String, String)> = files
            .iter()
            .filter_map(|(p, b)| {
                std::str::from_utf8(b)
                    .ok()
                    .map(|t| (p.clone(), t.to_string()))
            })
            .collect();
        let entry_file = choose_entry_file(&utf8_files);
        let root_text = utf8_files
            .iter()
            .find(|(p, _)| p == &entry_file)
            .map(|(_, t)| t.as_str())
            .unwrap_or("");
        let crate_type_lib = !has_main_fn(root_text);

        match run_vacuity_probe(
            &self.binary,
            &files,
            &entry_file,
            &unit.entry,
            crate_type_lib,
            timeout,
        ) {
            VacuityOutcome::Consistent { .. } => {
                self.record_vacuity_ok(&unit.unit.source_digest, &unit.entry);
                Precheck::Consistent
            }
            VacuityOutcome::Inconsistent { message, .. } => Precheck::Inconsistent(message),
            VacuityOutcome::Timeout { message, .. } => Precheck::Unknown(message),
            VacuityOutcome::Error { message, .. } => Precheck::Error(message),
        }
    }

    fn default_proposal(&self, _unit: &PreparedUnit) -> Option<Proposal> {
        Some(Proposal {
            annotations: Vec::new(),
            tokens: 0,
            tokens_estimated: false,
            label: "native".into(),
        })
    }

    fn apply_annotations(
        &self,
        unit: &PreparedUnit,
        annotations: &[Annotation],
    ) -> Result<PreparedUnit, String> {
        if !annotations.is_empty() {
            return Err(
                "verus backend verifies annotations written directly in the Rust source; \
                 out-of-band annotations are not injected"
                    .into(),
            );
        }
        Ok(unit.clone())
    }

    fn check(&self, unit: &PreparedUnit, timeout: Duration, _seed: u64) -> CheckResult {
        let files = match unit_to_sorted_pairs(&unit.unit) {
            Ok(f) => f,
            Err(e) => {
                return error_check_result(
                    Verdict::Unsupported,
                    FailureClass::UnsupportedFeature,
                    e,
                    0,
                )
            }
        };
        let utf8_files: Vec<(String, String)> = files
            .iter()
            .filter_map(|(p, b)| {
                std::str::from_utf8(b)
                    .ok()
                    .map(|t| (p.clone(), t.to_string()))
            })
            .collect();
        let entry_file = choose_entry_file(&utf8_files);
        let root_text = utf8_files
            .iter()
            .find(|(p, _)| p == &entry_file)
            .map(|(_, t)| t.as_str())
            .unwrap_or("");
        let crate_type_lib = !has_main_fn(root_text);
        let argv_template = build_argv_template(crate_type_lib);

        let dir = match write_scratch_unit(&files) {
            Ok(d) => d,
            Err(e) => {
                return error_check_result(
                    Verdict::Unsupported,
                    FailureClass::UnsupportedFeature,
                    e,
                    0,
                )
            }
        };
        let args = materialize_args(&argv_template, Path::new(&entry_file));

        let out = match solver::run_sandboxed(&self.binary, &args, dir.path(), timeout) {
            Ok(o) => o,
            Err(e) => {
                return error_check_result(
                    Verdict::Unsupported,
                    FailureClass::UnsupportedFeature,
                    format!("failed to invoke verus: {e}"),
                    0,
                )
            }
        };

        if out.timed_out {
            return error_check_result(
                Verdict::Timeout,
                FailureClass::SolverIncompleteness,
                format!("verus timed out after {}ms", out.elapsed_ms),
                out.elapsed_ms,
            );
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let transcript = format!(
            "exit={:?}\nstdout={}\nstderr={}\n",
            out.exit_code, stdout, out.stderr_tail
        );

        match out.exit_code {
            Some(101) => error_check_result(
                Verdict::Unsupported,
                FailureClass::UnsupportedFeature,
                format!("verus panicked (exit 101): {}", out.stderr_tail.trim()),
                out.elapsed_ms,
            ),
            Some(0) => {
                let parsed = match parse_verus_json(&stdout) {
                    Ok(p) => p,
                    Err(e) => {
                        return error_check_result(
                            Verdict::Unsupported,
                            FailureClass::UnsupportedFeature,
                            format!("failed to parse verus --output-json: {e}"),
                            out.elapsed_ms,
                        )
                    }
                };
                evaluate_verus_run(&parsed, &unit.entry, out.elapsed_ms, transcript)
            }
            Some(1) => {
                let diags = parse_rustc_diagnostics(&out.stderr_tail);
                let error_diags: Vec<&VerusDiagnostic> = diags
                    .iter()
                    .filter(|d| d.level == "error" && !d.message.starts_with("aborting due to"))
                    .collect();
                let mut obligations = Vec::new();
                let mut outcomes = BTreeMap::new();
                let mut failed = Vec::new();
                for (idx, d) in error_diags.iter().enumerate() {
                    let loc = sanitize_diagnostic_location(d, dir.path());
                    let id = if loc.is_empty() {
                        format!("{}.error{idx}", unit.entry)
                    } else {
                        loc.clone()
                    };
                    obligations.push(Obligation {
                        id: id.clone(),
                        function: unit.entry.clone(),
                        kind: "verus_error".into(),
                        smt: String::new(),
                        probes: Vec::new(),
                    });
                    outcomes.insert(id.clone(), ObligationStatus::Refuted);
                    failed.push(id);
                }
                if obligations.is_empty() {
                    let id = format!("{}.error0", unit.entry);
                    obligations.push(Obligation {
                        id: id.clone(),
                        function: unit.entry.clone(),
                        kind: "verus_error".into(),
                        smt: String::new(),
                        probes: Vec::new(),
                    });
                    outcomes.insert(id.clone(), ObligationStatus::Refuted);
                    failed.push(id);
                }
                let formatted = format_diagnostics(&diags, Some(dir.path()));
                let message = if formatted.is_empty() {
                    format!(
                        "verus rejected the unit (exit 1): {}",
                        out.stderr_tail.trim()
                    )
                } else {
                    format!("verus verification failed: {formatted}")
                };
                CheckResult {
                    obligations,
                    outcomes,
                    counterexamples: Vec::new(),
                    contradictory: Vec::new(),
                    undecided_consistency: Vec::new(),
                    errored_consistency: Vec::new(),
                    solver_ms: out.elapsed_ms,
                    transcript,
                    assessment: Assessment {
                        class: FailureClass::InsufficientInvariant,
                        verdict: Verdict::Disproved,
                        failed,
                        message,
                    },
                    vc: None,
                }
            }
            other => error_check_result(
                Verdict::Unsupported,
                FailureClass::UnsupportedFeature,
                format!(
                    "verus exited with unexpected status {other:?}: {}",
                    out.stderr_tail.trim()
                ),
                out.elapsed_ms,
            ),
        }
    }

    fn recheck(
        &self,
        cert: &CertificateDoc,
        sources: &[(String, Vec<u8>)],
        mode: RecheckMode,
    ) -> RecheckOutcome {
        self.recheck_with_options(cert, sources, mode, RecheckOptions::default())
    }

    fn build_certificate(
        &self,
        unit: &PreparedUnit,
        result: &CheckResult,
        seed: u64,
        timeout_s: u64,
        recheck_command: &str,
    ) -> Result<CertificateDoc, String> {
        if result.assessment.verdict != Verdict::Proved {
            return Err("cannot emit certificate for non-proved result".into());
        }
        if result.obligations.is_empty() {
            return Err("cannot emit certificate for empty obligation set".into());
        }
        if !self.was_vacuity_ok(&unit.unit.source_digest, &unit.entry) {
            return Err(
                "cannot emit certificate: vacuity probe has not passed for this unit and entry"
                    .into(),
            );
        }

        let files = unit_to_sorted_pairs(&unit.unit)?;
        let utf8_files: Vec<(String, String)> = files
            .iter()
            .filter_map(|(p, b)| {
                std::str::from_utf8(b)
                    .ok()
                    .map(|t| (p.clone(), t.to_string()))
            })
            .collect();
        let entry_file = choose_entry_file(&utf8_files);
        let root_text = utf8_files
            .iter()
            .find(|(p, _)| p == &entry_file)
            .map(|(_, t)| t.as_str())
            .unwrap_or("");
        let crate_type_lib = !has_main_fn(root_text);
        let argv_template = build_argv_template(crate_type_lib);

        let rerun_spec = VerusRerunSpec {
            entry_file,
            entry_fn: unit.entry.clone(),
            crate_type_lib,
            argv_template,
            timeout_s: timeout_s.max(1),
            seed,
        };
        let payload_bytes = serde_json::to_vec(&rerun_spec).map_err(|e| e.to_string())?;
        let artifact_sha = cert::sha256_bytes(&payload_bytes);

        let obligations: Vec<CertV2Obligation> = result
            .obligations
            .iter()
            .map(|o| CertV2Obligation {
                id: o.id.clone(),
                target: o.function.clone(),
                kind: o.kind.clone(),
                status: result
                    .outcomes
                    .get(&o.id)
                    .copied()
                    .unwrap_or(ObligationStatus::Error),
                artifact_sha256: artifact_sha.clone(),
            })
            .collect();

        let guards = CertificateGuards {
            vacuity_checked: true,
            consistency_checked: true,
            unwinding_assertions_discharged: None,
        };

        let cert = CertificateV2::build(
            TrustTier::FormalDeductive,
            DeductiveMechanism::NativeDeductive,
            "rust".into(),
            unit.property.clone(),
            unit.entry.clone(),
            seed,
            timeout_s.max(1),
            unit.unit.source_digest.clone(),
            unit.unit.source_pins.clone(),
            unit.annotations.clone(),
            self.pin.clone(),
            guards,
            obligations,
            &result.transcript,
            recheck_command,
            ArtifactKind::RerunSpec,
            &payload_bytes,
        )?;
        Ok(CertificateDoc::V2(cert))
    }
}

fn entry_fn_verified(parsed: &VerusJsonOutput, entry_fn: &str) -> bool {
    let suffix = format!("::{entry_fn}");
    let matches: Vec<(&String, &Vec<String>)> = parsed
        .func_details
        .iter()
        .filter(|(key, _)| {
            !key.starts_with("vstd::")
                && !key.starts_with("verus_builtin::")
                && !key.contains(VACUITY_PROBE_MARKER)
                && (key.as_str() == entry_fn || key.ends_with(&suffix))
        })
        .collect();
    matches.len() == 1 && matches[0].1.is_empty()
}

/// Evaluate a parsed Verus exit-0 JSON summary against soundness gates.
pub fn evaluate_verus_run(
    parsed: &VerusJsonOutput,
    entry_fn: &str,
    elapsed_ms: u64,
    transcript: String,
) -> CheckResult {
    let verified = parsed.verified.unwrap_or(0);
    let errors = parsed.errors.unwrap_or(0);
    if parsed.success
        && !parsed.encountered_error
        && !parsed.encountered_vir_error
        && errors == 0
        && verified >= 1
    {
        if !entry_fn_verified(parsed, entry_fn) {
            return error_check_result(
                Verdict::Unsupported,
                FailureClass::UnsupportedFeature,
                format!(
                    "verus reported {verified} verified item(s) with 0 errors, but entry function {entry_fn:?} was not cleanly verified in func-details"
                ),
                elapsed_ms,
            );
        }
        let user_fns: Vec<String> = parsed
            .func_details
            .keys()
            .filter(|k| {
                !k.starts_with("vstd::")
                    && !k.starts_with("verus_builtin::")
                    && !k.contains(VACUITY_PROBE_MARKER)
            })
            .cloned()
            .collect();
        let mut obligations = Vec::with_capacity(user_fns.len());
        let mut outcomes = BTreeMap::new();
        for name in user_fns {
            let id = format!("{name}.verified");
            obligations.push(Obligation {
                id: id.clone(),
                function: name,
                kind: "verus_item".into(),
                smt: String::new(),
                probes: Vec::new(),
            });
            outcomes.insert(id, ObligationStatus::Discharged);
        }
        CheckResult {
            obligations,
            outcomes,
            counterexamples: Vec::new(),
            contradictory: Vec::new(),
            undecided_consistency: Vec::new(),
            errored_consistency: Vec::new(),
            solver_ms: elapsed_ms,
            transcript,
            assessment: Assessment {
                class: FailureClass::InsufficientInvariant,
                verdict: Verdict::Proved,
                failed: Vec::new(),
                message: format!("verus verified {verified} item(s) with 0 errors"),
            },
            vc: None,
        }
    } else if verified == 0 && errors == 0 {
        error_check_result(
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
            "verus reported 0 verified items and 0 errors; refusing empty proof".into(),
            elapsed_ms,
        )
    } else {
        error_check_result(
            Verdict::Unsupported,
            FailureClass::UnsupportedFeature,
            format!(
                "verus exited 0 without clean verification: success={} verified={verified} errors={errors} encountered_error={} encountered_vir_error={}",
                parsed.success, parsed.encountered_error, parsed.encountered_vir_error
            ),
            elapsed_ms,
        )
    }
}

fn error_check_result(
    verdict: Verdict,
    class: FailureClass,
    message: String,
    solver_ms: u64,
) -> CheckResult {
    CheckResult {
        obligations: Vec::new(),
        outcomes: BTreeMap::new(),
        counterexamples: Vec::new(),
        contradictory: Vec::new(),
        undecided_consistency: Vec::new(),
        errored_consistency: Vec::new(),
        solver_ms,
        transcript: format!("error={message}\n"),
        assessment: Assessment {
            class,
            verdict,
            failed: Vec::new(),
            message,
        },
        vc: None,
    }
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(format!("sha256:{hex}"))
}

/// Parse Verus `Version:` and normalized `Toolchain:` lines from `verus --version`.
pub fn parse_verus_version(output: &str) -> (String, Option<String>) {
    let mut version = "unknown".to_string();
    let mut toolchain_id = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Version:") {
            let v = rest.trim();
            if !v.is_empty() {
                version = v.to_string();
            }
        } else if let Some(rest) = trimmed.strip_prefix("Toolchain:") {
            let raw = rest.trim();
            let clean = raw.split(" (overridden by ").next().unwrap_or(raw).trim();
            if !clean.is_empty() {
                toolchain_id = Some(clean.to_string());
            }
        }
    }
    (version, toolchain_id)
}

/// Parse Verus `--output-json` stdout into a structured summary.
pub fn parse_verus_json(stdout: &str) -> Result<VerusJsonOutput, String> {
    let value: serde_json::Value =
        serde_json::from_str(stdout.trim()).map_err(|e| format!("invalid JSON: {e}"))?;
    let vr = value
        .get("verification-results")
        .ok_or_else(|| "missing `verification-results` key".to_string())?;
    let encountered_error = vr
        .get("encountered-error")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let encountered_vir_error = vr
        .get("encountered-vir-error")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let success = vr
        .get("success")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let verified = vr.get("verified").and_then(serde_json::Value::as_u64);
    let errors = vr.get("errors").and_then(serde_json::Value::as_u64);

    let verus_obj = value.get("verus");
    let verus_version = verus_obj
        .and_then(|v| v.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let verus_toolchain = verus_obj
        .and_then(|v| v.get("toolchain"))
        .and_then(serde_json::Value::as_str)
        .map(|s| {
            s.split(" (overridden by ")
                .next()
                .unwrap_or(s)
                .trim()
                .to_string()
        });
    let verus_commit = verus_obj
        .and_then(|v| v.get("commit"))
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);

    let mut func_details = BTreeMap::new();
    if let Some(fd) = value
        .get("func-details")
        .and_then(serde_json::Value::as_object)
    {
        for (name, detail) in fd {
            let notes = detail
                .get("failed_proof_notes")
                .and_then(serde_json::Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            func_details.insert(name.clone(), notes);
        }
    }

    Ok(VerusJsonOutput {
        encountered_error,
        encountered_vir_error,
        success,
        verified,
        errors,
        verus_version,
        verus_toolchain,
        verus_commit,
        func_details,
    })
}

/// Parse newline-delimited rustc diagnostic JSON objects from stderr.
pub fn parse_rustc_diagnostics(stderr: &str) -> Vec<VerusDiagnostic> {
    let mut out = Vec::new();
    for line in stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        if val.get("$message_type").and_then(serde_json::Value::as_str) != Some("diagnostic") {
            continue;
        }
        let level = val
            .get("level")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("error")
            .to_string();
        let message = val
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let rendered = val
            .get("rendered")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let spans = val.get("spans").and_then(serde_json::Value::as_array);
        let primary = spans.and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(serde_json::Value::as_bool) == Some(true))
                .or_else(|| arr.first())
        });
        let file_name = primary
            .and_then(|s| s.get("file_name"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let line_start = primary
            .and_then(|s| s.get("line_start"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let column_start = primary
            .and_then(|s| s.get("column_start"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let snippet_lines = primary
            .and_then(|s| s.get("text"))
            .and_then(serde_json::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("text").and_then(serde_json::Value::as_str))
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        out.push(VerusDiagnostic {
            level,
            message,
            file_name,
            line_start,
            column_start,
            rendered,
            snippet_lines,
        });
    }
    out
}

fn sanitize_diagnostic_location(diag: &VerusDiagnostic, scratch_root: &Path) -> String {
    let Some(file) = &diag.file_name else {
        return String::new();
    };
    let rel = Path::new(file)
        .strip_prefix(scratch_root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| {
            // Fall back to stripping any matching normalized prefix string.
            let norm_file = file.replace('\\', "/");
            let norm_root = scratch_root.to_string_lossy().replace('\\', "/");
            let prefix = format!("{}/", norm_root.trim_end_matches('/'));
            norm_file
                .strip_prefix(&prefix)
                .unwrap_or(&norm_file)
                .to_string()
        });
    match (diag.line_start, diag.column_start) {
        (Some(l), Some(c)) => format!("{rel}:{l}:{c}"),
        (Some(l), None) => format!("{rel}:{l}"),
        _ => rel,
    }
}

fn format_diagnostics(diags: &[VerusDiagnostic], scratch_root: Option<&Path>) -> String {
    let mut parts = Vec::new();
    for d in diags {
        if d.level != "error" || d.message.starts_with("aborting due to") {
            continue;
        }
        let loc = match scratch_root {
            Some(root) => sanitize_diagnostic_location(d, root),
            None => d.file_name.clone().unwrap_or_default(),
        };
        if loc.is_empty() {
            parts.push(d.message.clone());
        } else {
            parts.push(format!("{loc}: {}", d.message));
        }
    }
    parts.join("; ")
}

fn probe_assertion_failed(diags: &[VerusDiagnostic]) -> bool {
    diags.iter().any(|d| {
        if d.level != "error" {
            return false;
        }
        let mentions_assert = d.message.to_ascii_lowercase().contains("assertion failed");
        let mentions_marker = d
            .snippet_lines
            .iter()
            .any(|l| l.contains(VACUITY_PROBE_MARKER))
            || d.rendered
                .as_deref()
                .is_some_and(|r| r.contains(VACUITY_PROBE_MARKER));
        mentions_assert && mentions_marker
    })
}

/// Validate a relative path for scratch directory extraction across all
/// operating systems (rejects empty paths, NUL bytes, absolute paths, drive
/// prefixes, alternate data streams, `..` traversal, trailing dots or spaces,
/// and reserved Windows device names).
pub fn normalize_rel_path(raw: &str) -> Result<String, String> {
    crate::backend::validate_portable_rel_path(raw)
}

fn normalize_and_validate_sources(
    sources: &[(String, Vec<u8>)],
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::with_capacity(sources.len());
    let mut seen = BTreeSet::new();
    let mut seen_lower = BTreeSet::new();
    for (p, b) in sources {
        let norm = normalize_rel_path(p)?;
        if !seen.insert(norm.clone()) {
            return Err(format!("duplicate source path {norm:?}"));
        }
        if !seen_lower.insert(norm.to_ascii_lowercase()) {
            return Err(format!("case-colliding source path {norm:?}"));
        }
        out.push((norm, b.clone()));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn unit_to_sorted_pairs(unit: &BackendUnit) -> Result<Vec<(String, Vec<u8>)>, String> {
    let raw: Vec<(String, Vec<u8>)> = unit
        .files
        .iter()
        .map(|(p, b)| (p.to_string_lossy().into_owned(), b.clone()))
        .collect();
    normalize_and_validate_sources(&raw)
}

fn write_scratch_unit(files: &[(String, Vec<u8>)]) -> Result<tempfile::TempDir, String> {
    let dir = tempfile::Builder::new()
        .prefix("ais-verus-")
        .tempdir()
        .map_err(|e| format!("cannot create scratch directory: {e}"))?;
    for (rel, bytes) in files {
        let dest = dir.path().join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create scratch subdir for {rel:?}: {e}"))?;
        }
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| format!("cannot exclusively create scratch file {rel:?}: {e}"))?;
        std::io::Write::write_all(&mut file, bytes)
            .map_err(|e| format!("cannot write scratch file {rel:?}: {e}"))?;
    }
    Ok(dir)
}

fn choose_entry_file(files: &[(String, String)]) -> String {
    if files.len() == 1 {
        return files[0].0.clone();
    }
    for preferred in ["src/lib.rs", "src/main.rs", "lib.rs", "main.rs"] {
        if files.iter().any(|(p, _)| p == preferred) {
            return preferred.to_string();
        }
    }
    let mut sorted: Vec<&str> = files.iter().map(|(p, _)| p.as_str()).collect();
    sorted.sort();
    sorted[0].to_string()
}

fn validate_rerun_spec_pin(
    rerun: &VerusRerunSpec,
    expected_entry_fn: &str,
    expected_timeout_s: u64,
    expected_seed: u64,
) -> Result<(String, Vec<String>), String> {
    let norm_entry = normalize_rel_path(&rerun.entry_file)
        .map_err(|e| format!("invalid rerun spec entry_file: {e}"))?;
    if norm_entry != rerun.entry_file {
        return Err(format!(
            "rerun spec entry_file {:?} is not normalized (expected {norm_entry:?})",
            rerun.entry_file
        ));
    }
    if rerun.seed != expected_seed {
        return Err(format!(
            "rerun spec seed {} does not match certificate seed {expected_seed}",
            rerun.seed
        ));
    }
    if rerun.entry_fn != expected_entry_fn {
        return Err(format!(
            "rerun spec entry_fn {:?} does not match certificate entry {expected_entry_fn:?}",
            rerun.entry_fn
        ));
    }
    let canonical_argv = build_argv_template(rerun.crate_type_lib);
    if rerun.argv_template != canonical_argv {
        return Err(format!(
            "rerun spec argv_template {:?} does not match canonical template {canonical_argv:?}",
            rerun.argv_template
        ));
    }
    if rerun.timeout_s < 1 || rerun.timeout_s != expected_timeout_s {
        return Err(format!(
            "rerun spec timeout_s {} does not match certificate solver_timeout_s {expected_timeout_s}",
            rerun.timeout_s
        ));
    }
    Ok((norm_entry, canonical_argv))
}

fn validate_rerun_spec(
    rerun: &VerusRerunSpec,
    expected_entry_fn: &str,
    expected_timeout_s: u64,
    expected_seed: u64,
    normalized_sources: &[(String, Vec<u8>)],
) -> Result<(String, Vec<String>), String> {
    let (norm_entry, canonical_argv) =
        validate_rerun_spec_pin(rerun, expected_entry_fn, expected_timeout_s, expected_seed)?;
    if !normalized_sources.iter().any(|(p, _)| p == &norm_entry) {
        return Err(format!(
            "rerun spec entry_file {norm_entry:?} is not present in supplied sources"
        ));
    }
    let mut utf8_sources = Vec::with_capacity(normalized_sources.len());
    for (p, bytes) in normalized_sources {
        let text = std::str::from_utf8(bytes)
            .map_err(|e| format!("source file {p:?} is not valid UTF-8: {e}"))?;
        if has_non_brace_verus(text) {
            return Err(format!(
                "{p}: non-brace verus!(...) / verus![...] macro invocation is not supported; use verus! {{ ... }}"
            ));
        }
        utf8_sources.push((p.clone(), text.to_string()));
    }
    let expected_entry_file = choose_entry_file(&utf8_sources);
    if rerun.entry_file != expected_entry_file {
        return Err(format!(
            "rerun spec entry_file {:?} does not match deterministic crate root {expected_entry_file:?}",
            rerun.entry_file
        ));
    }
    let total_defs: usize = utf8_sources
        .iter()
        .map(|(_, text)| count_fn_definitions(text, expected_entry_fn))
        .sum();
    if total_defs > 1 {
        return Err(format!(
            "ambiguous entry function: multiple definitions of {expected_entry_fn:?} found"
        ));
    }
    if total_defs == 0 {
        return Err(format!(
            "entry function {expected_entry_fn:?} was not found in supplied sources"
        ));
    }
    let root_text = utf8_sources
        .iter()
        .find(|(p, _)| p == &expected_entry_file)
        .map(|(_, t)| t.as_str())
        .unwrap_or("");
    let expected_crate_type_lib = !has_main_fn(root_text);
    if rerun.crate_type_lib != expected_crate_type_lib {
        return Err(format!(
            "rerun spec crate_type_lib {} does not match expected {expected_crate_type_lib} for {expected_entry_file:?}",
            rerun.crate_type_lib
        ));
    }
    Ok((norm_entry, canonical_argv))
}

fn build_argv_template(crate_type_lib: bool) -> Vec<String> {
    let mut args = vec!["verus".to_string(), "{input}".to_string()];
    if crate_type_lib {
        args.push("--crate-type=lib".to_string());
    }
    args.extend([
        "--no-external-by-default".to_string(),
        "--no-cheating".to_string(),
        "--output-json".to_string(),
        "--error-format=json".to_string(),
        "--color".to_string(),
        "never".to_string(),
    ]);
    args
}

fn materialize_args(argv_template: &[String], input_path: &Path) -> Vec<String> {
    let input_str = input_path.to_string_lossy().into_owned();
    argv_template
        .iter()
        .skip(1)
        .map(|tok| tok.replace("{input}", &input_str))
        .collect()
}

fn run_verus_on_files(
    binary: &Path,
    files: &[(String, Vec<u8>)],
    entry_file: &str,
    argv_template: &[String],
    timeout: Duration,
) -> Result<solver::SandboxedOutput, String> {
    let norm_entry = normalize_rel_path(entry_file)?;
    let dir = write_scratch_unit(files)?;
    let args = materialize_args(argv_template, Path::new(&norm_entry));
    solver::run_sandboxed(binary, &args, dir.path(), timeout)
}

fn has_main_fn(source: &str) -> bool {
    find_fn_exists(source, "main")
}

fn ident_name(id: &proc_macro2::Ident) -> String {
    let s = id.to_string();
    s.strip_prefix("r#").unwrap_or(&s).to_string()
}

fn is_verus_macro_path(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|s| ident_name(&s.ident) == "verus")
}

fn has_non_brace_verus(source: &str) -> bool {
    let Ok(parsed) = syn::parse_file(source) else {
        return false;
    };
    let mut finder = FnFinder::new(None);
    finder.visit_file(&parsed);
    finder.non_brace_verus
}

struct FnFinder {
    target: Option<String>,
    found: bool,
    non_brace_verus: bool,
    outer_fns: Vec<String>,
    verus_blocks: Vec<TokenStream>,
    other_macro_blocks: Vec<TokenStream>,
}

impl FnFinder {
    fn new(target: Option<String>) -> Self {
        Self {
            target,
            found: false,
            non_brace_verus: false,
            outer_fns: Vec::new(),
            verus_blocks: Vec::new(),
            other_macro_blocks: Vec::new(),
        }
    }
}

impl<'ast> Visit<'ast> for FnFinder {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let name = ident_name(&node.sig.ident);
        if self.target.as_deref() == Some(name.as_str()) {
            self.found = true;
        }
        self.outer_fns.push(name);
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let name = ident_name(&node.sig.ident);
        if self.target.as_deref() == Some(name.as_str()) {
            self.found = true;
        }
        self.outer_fns.push(name);
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        let name = ident_name(&node.sig.ident);
        if self.target.as_deref() == Some(name.as_str()) {
            self.found = true;
        }
        self.outer_fns.push(name);
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if is_verus_macro_path(&mac.path) {
            if matches!(mac.delimiter, syn::MacroDelimiter::Brace(_)) {
                self.verus_blocks.push(mac.tokens.clone());
            } else {
                self.non_brace_verus = true;
            }
        } else {
            self.other_macro_blocks.push(mac.tokens.clone());
        }
        visit::visit_macro(self, mac);
    }
}

fn find_fn_exists(source: &str, name: &str) -> bool {
    count_fn_definitions(source, name) > 0
}

fn count_fn_definitions(source: &str, name: &str) -> usize {
    let Ok(parsed) = syn::parse_file(source) else {
        return 0;
    };
    let mut finder = FnFinder::new(Some(name.to_string()));
    finder.visit_file(&parsed);
    let mut count = finder
        .outer_fns
        .iter()
        .filter(|n| n.as_str() == name)
        .count();
    for block in &finder.verus_blocks {
        let mut names = Vec::new();
        collect_verus_fn_names(block.clone(), &mut names);
        count += names.iter().filter(|n| n.as_str() == name).count();
    }
    for block in &finder.other_macro_blocks {
        let mut names = Vec::new();
        collect_verus_fn_names(block.clone(), &mut names);
        count += names.iter().filter(|n| n.as_str() == name).count();
    }
    count
}

fn default_entry_fn(source: &str) -> Option<String> {
    let parsed = syn::parse_file(source).ok()?;
    let mut finder = FnFinder::new(None);
    finder.visit_file(&parsed);

    let mut names = Vec::new();
    for block in &finder.verus_blocks {
        collect_verus_fn_names(block.clone(), &mut names);
    }
    names.extend(finder.outer_fns);

    if let Some(non_main) = names.iter().rev().find(|n| n.as_str() != "main") {
        return Some(non_main.clone());
    }
    names.pop()
}

fn collect_verus_fn_names(tokens: TokenStream, out: &mut Vec<String>) {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut i = 0usize;
    while i < trees.len() {
        if matches!(&trees[i], TokenTree::Ident(id) if ident_name(id) == "fn") {
            if let Some(TokenTree::Ident(name)) = trees.get(i + 1) {
                out.push(ident_name(name));
            }
        } else if let TokenTree::Group(g) = &trees[i] {
            if g.delimiter() == Delimiter::Brace {
                collect_verus_fn_names(g.stream(), out);
            }
        }
        i += 1;
    }
}

fn has_direct_top_level_fn(tokens: TokenStream, target: &str) -> bool {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut i = 0usize;
    while i < trees.len() {
        if matches!(&trees[i], TokenTree::Ident(id) if ident_name(id) == "fn")
            && matches!(trees.get(i + 1), Some(TokenTree::Ident(name)) if ident_name(name) == target)
        {
            return true;
        }
        i += 1;
    }
    false
}

fn nested_brace_contains_fn(tokens: TokenStream, target: &str) -> bool {
    let mut names = Vec::new();
    collect_verus_fn_names(tokens, &mut names);
    names.iter().any(|n| n == target)
}

/// Extracted signature parts needed to synthesize a vacuity probe for `entry_fn`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EntrySignature {
    generics: String,
    params: String,
    requires: Option<String>,
}

const VERUS_CLAUSE_KEYWORDS: &[&str] = &[
    "requires",
    "ensures",
    "returns",
    "recommends",
    "decreases",
    "opens_invariants",
    "no_unwind",
    "via",
    "when",
    "default_ensures",
    "where",
];

fn is_spec_fn_header(trees: &[TokenTree], fn_idx: usize) -> bool {
    let mut j = fn_idx;
    while j > 0 {
        j -= 1;
        match &trees[j] {
            TokenTree::Ident(id) if id == "spec" => return true,
            TokenTree::Punct(p) if matches!(p.as_char(), ';' | ',') => return false,
            TokenTree::Group(g)
                if matches!(g.delimiter(), Delimiter::Brace | Delimiter::Bracket) =>
            {
                return false;
            }
            _ => {}
        }
    }
    false
}

fn is_clause_expr_continuation(trees: &[TokenTree], kw_idx: usize) -> bool {
    match trees.get(kw_idx + 1) {
        Some(TokenTree::Punct(p)) => match p.as_char() {
            '=' | '!' | '<' | '>' | '&' | '|' | '.' | ',' | ';' | '+' | '-' | '*' | '/' | '%'
            | '^' | '?' => true,
            ':' => {
                p.spacing() == proc_macro2::Spacing::Joint
                    && matches!(
                        trees.get(kw_idx + 2),
                        Some(TokenTree::Punct(p2)) if p2.as_char() == ':'
                    )
            }
            _ => false,
        },
        Some(TokenTree::Group(g)) => {
            matches!(g.delimiter(), Delimiter::Parenthesis | Delimiter::Bracket)
        }
        Some(TokenTree::Ident(next)) => matches!(
            next.to_string().as_str(),
            "as" | "is" | "matches" | "implies" | "in"
        ),
        _ => false,
    }
}

fn is_requires_terminator(trees: &[TokenTree], idx: usize, is_spec_fn: bool) -> bool {
    let Some(TokenTree::Ident(kw)) = trees.get(idx) else {
        return false;
    };
    let name = kw.to_string();
    if name == "recommends" && !is_spec_fn {
        return false;
    }
    if !VERUS_CLAUSE_KEYWORDS.contains(&name.as_str()) {
        return false;
    }
    !is_clause_expr_continuation(trees, idx)
}

fn is_header_body_brace(trees: &[TokenTree], brace_idx: usize) -> bool {
    match trees.get(brace_idx + 1) {
        None => true,
        // Another item attribute `#[...]` may immediately follow a function body.
        Some(TokenTree::Punct(p)) => p.as_char() == '#',
        Some(TokenTree::Group(_)) | Some(TokenTree::Literal(_)) => false,
        Some(TokenTree::Ident(id)) => {
            let s = id.to_string();
            !VERUS_CLAUSE_KEYWORDS.contains(&s.as_str())
                && !matches!(
                    s.as_str(),
                    "else" | "as" | "is" | "matches" | "in" | "implies"
                )
        }
    }
}

fn extract_entry_signatures_from_verus_tokens(
    tokens: TokenStream,
    entry_fn: &str,
) -> Result<Vec<EntrySignature>, String> {
    let mut out = Vec::new();
    collect_entry_signatures_from_tokens(tokens, entry_fn, &mut out)?;
    Ok(out)
}

fn collect_entry_signatures_from_tokens(
    tokens: TokenStream,
    entry_fn: &str,
    out: &mut Vec<EntrySignature>,
) -> Result<(), String> {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut i = 0usize;
    while i < trees.len() {
        if let TokenTree::Group(g) = &trees[i] {
            if g.delimiter() == Delimiter::Brace && nested_brace_contains_fn(g.stream(), entry_fn) {
                return Err(format!(
                    "entry function {entry_fn:?} inside nested mod/impl/trait within `verus!` is not supported; place `verus!` inside the module"
                ));
            }
            i += 1;
            continue;
        }
        if matches!(&trees[i], TokenTree::Ident(id) if ident_name(id) == "fn")
            && matches!(trees.get(i + 1), Some(TokenTree::Ident(name)) if ident_name(name) == entry_fn)
        {
            let is_spec_fn = is_spec_fn_header(&trees, i);
            let mut cursor = i + 2;
            let mut generics = String::new();
            if matches!(trees.get(cursor), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
                let start = cursor;
                let mut depth = 0i32;
                while cursor < trees.len() {
                    if let TokenTree::Punct(p) = &trees[cursor] {
                        if p.as_char() == '<' {
                            depth += 1;
                        } else if p.as_char() == '>' {
                            depth -= 1;
                            if depth == 0 {
                                cursor += 1;
                                break;
                            }
                        }
                    }
                    cursor += 1;
                }
                generics = render_token_slice(&trees[start..cursor]);
            }

            let params = match trees.get(cursor) {
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                    cursor += 1;
                    strip_param_mut(g.stream())
                }
                _ => {
                    i += 1;
                    continue;
                }
            };

            // Advance past optional return type and clauses until the terminal
            // function body brace (not a brace expression inside a clause) or `;`.
            let mut requires: Option<String> = None;
            while cursor < trees.len() {
                match &trees[cursor] {
                    TokenTree::Group(g)
                        if g.delimiter() == Delimiter::Brace
                            && is_header_body_brace(&trees, cursor) =>
                    {
                        break;
                    }
                    TokenTree::Punct(p) if p.as_char() == ';' => break,
                    TokenTree::Ident(id) if id == "requires" => {
                        cursor += 1;
                        let req_start = cursor;
                        while cursor < trees.len() {
                            match &trees[cursor] {
                                TokenTree::Group(g)
                                    if g.delimiter() == Delimiter::Brace
                                        && is_header_body_brace(&trees, cursor) =>
                                {
                                    break;
                                }
                                TokenTree::Punct(p) if p.as_char() == ';' => break,
                                TokenTree::Ident(_)
                                    if is_requires_terminator(&trees, cursor, is_spec_fn) =>
                                {
                                    break;
                                }
                                _ => cursor += 1,
                            }
                        }
                        let rendered = render_token_slice(&trees[req_start..cursor]);
                        if rendered.trim().is_empty() {
                            return Err(format!(
                                "entry function {entry_fn:?} has an empty or unparseable `requires` clause"
                            ));
                        }
                        match &mut requires {
                            None => requires = Some(rendered),
                            Some(existing) => {
                                if !existing.trim_end().ends_with(',') {
                                    existing.push_str(" , ");
                                } else {
                                    existing.push(' ');
                                }
                                existing.push_str(&rendered);
                            }
                        }
                    }
                    _ => cursor += 1,
                }
            }

            out.push(EntrySignature {
                generics,
                params,
                requires,
            });
            i = cursor;
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn strip_param_mut(tokens: TokenStream) -> String {
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    let mut cleaned = Vec::with_capacity(trees.len());
    let mut i = 0usize;
    while i < trees.len() {
        let is_leading_mut = matches!(&trees[i], TokenTree::Ident(id) if id == "mut")
            && (i == 0
                || matches!(trees.get(i - 1), Some(TokenTree::Punct(p)) if p.as_char() == ','));
        if is_leading_mut {
            i += 1;
            continue;
        }
        cleaned.push(trees[i].clone());
        i += 1;
    }
    render_token_slice(&cleaned)
}

fn render_token_slice(trees: &[TokenTree]) -> String {
    let mut ts = TokenStream::new();
    for tt in trees {
        ts.extend(std::iter::once(tt.clone()));
    }
    ts.to_string()
}

/// Inject `proof fn __polymorph_vacuity_probe_<entry>` right before the closing
/// brace of the `verus! { ... }` block that defines `entry_fn`.
pub fn inject_vacuity_probe(source: &str, entry_fn: &str) -> Result<String, String> {
    let parsed = syn::parse_file(source)
        .map_err(|e| format!("cannot parse source for vacuity probe injection: {e}"))?;
    let mut finder = FnFinder::new(Some(entry_fn.to_string()));
    finder.visit_file(&parsed);
    if finder.non_brace_verus {
        return Err(
            "non-brace verus!(...) / verus![...] macro invocation is not supported; use verus! { ... }"
                .into(),
        );
    }

    let mut matches: Vec<(usize, EntrySignature)> = Vec::new();
    for (idx, block) in finder.verus_blocks.iter().enumerate() {
        for sig in extract_entry_signatures_from_verus_tokens(block.clone(), entry_fn)? {
            matches.push((idx, sig));
        }
    }

    if matches.is_empty() {
        return Err(format!(
            "entry function {entry_fn:?} not found inside any `verus! {{ ... }}` block"
        ));
    }
    if matches.len() > 1 {
        return Err(format!(
            "ambiguous entry function: multiple definitions of {entry_fn:?} found"
        ));
    }
    let (block_idx, sig) = matches.pop().unwrap();

    let close_brace = find_nth_verus_close_brace(source, block_idx)
        .ok_or_else(|| format!("could not locate closing brace of `verus!` block {block_idx}"))?;

    let req_clause = match sig.requires {
        Some(req) => format!("\n    requires\n        {req}\n"),
        None => "\n".to_string(),
    };
    let probe_fn_name = format!("__{VACUITY_PROBE_MARKER}_{entry_fn}");
    let probe = format!(
        "\n#[allow(unused_variables, dead_code)]\nproof fn {probe_fn_name}{generics}({params}){req_clause}{{\n    assert(false); /* {VACUITY_PROBE_MARKER} */\n}}\n",
        generics = sig.generics,
        params = sig.params,
    );

    let mut out = String::with_capacity(source.len() + probe.len());
    out.push_str(&source[..close_brace]);
    out.push_str(&probe);
    out.push_str(&source[close_brace..]);

    // Post-injection invariant: re-parse with `syn` and confirm both `entry_fn`
    // and the injected probe are direct top-level siblings inside the exact same
    // `verus!` block.
    let reparsed = syn::parse_file(&out)
        .map_err(|e| format!("vacuity probe injection produced unparseable Rust syntax: {e}"))?;
    let mut post_finder = FnFinder::new(Some(entry_fn.to_string()));
    post_finder.visit_file(&reparsed);
    if post_finder.non_brace_verus {
        return Err("vacuity probe injection encountered non-brace verus! macro invocation".into());
    }
    let entry_blocks: Vec<usize> = post_finder
        .verus_blocks
        .iter()
        .enumerate()
        .filter_map(|(idx, block)| has_direct_top_level_fn(block.clone(), entry_fn).then_some(idx))
        .collect();
    let probe_blocks: Vec<usize> = post_finder
        .verus_blocks
        .iter()
        .enumerate()
        .filter_map(|(idx, block)| {
            has_direct_top_level_fn(block.clone(), &probe_fn_name).then_some(idx)
        })
        .collect();
    if entry_blocks.len() != 1 || probe_blocks.len() != 1 || entry_blocks[0] != probe_blocks[0] {
        return Err(format!(
            "vacuity probe injection did not land in the same verus! block as entry {entry_fn:?} (entry_blocks={entry_blocks:?}, probe_blocks={probe_blocks:?})"
        ));
    }

    Ok(out)
}

/// Lexer-aware scanner returning the byte offset of the closing `}` of the
/// `target_idx`-th `verus! { ... }` macro block at any nesting depth.
fn find_nth_verus_close_brace(source: &str, target_idx: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut seen = 0usize;

    while i < bytes.len() {
        if let Some(next) = skip_comment_or_literal(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let (ident_start, ident_end) = if bytes[i] == b'r'
                    && bytes.get(i + 1) == Some(&b'#')
                    && bytes
                        .get(i + 2)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    let start = i + 2;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    i = end;
                    (start, end)
                } else {
                    let start = i;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                    (start, i)
                };
                let ident = &source[ident_start..ident_end];
                if ident == "verus" {
                    let mut j = skip_ws_and_comments(bytes, i);
                    if bytes.get(j) == Some(&b'!') {
                        j = skip_ws_and_comments(bytes, j + 1);
                        if bytes.get(j) == Some(&b'{') {
                            let close = find_matching_brace(bytes, j)?;
                            if seen == target_idx {
                                return Some(close);
                            }
                            seen += 1;
                            i = close + 1;
                            continue;
                        }
                    }
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn find_matching_brace(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut i = open_idx + 1;
    let mut depth = 1usize;
    while i < bytes.len() {
        if let Some(next) = skip_comment_or_literal(bytes, i) {
            i = next;
            continue;
        }
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_block_comment(bytes, i);
        } else {
            break;
        }
    }
    i
}

fn skip_comment_or_literal(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
        let mut j = i + 2;
        while j < bytes.len() && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(skip_block_comment(bytes, i));
    }
    // Raw byte string `br"..."` / `br#"..."#` and raw C string `cr"..."` / `cr#"..."#`.
    if matches!(bytes[i], b'b' | b'c') && bytes.get(i + 1) == Some(&b'r') {
        if let Some(end) = skip_raw_string(bytes, i + 2) {
            return Some(end);
        }
    }
    // Raw string `r"..."` or `r#"..."#`.
    if bytes[i] == b'r' {
        if let Some(end) = skip_raw_string(bytes, i + 1) {
            return Some(end);
        }
    }
    // Byte string `b"..."` and C string `c"..."`.
    if matches!(bytes[i], b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
        return Some(skip_quoted_string(bytes, i + 1));
    }
    // Byte literal `b'...'`.
    if bytes[i] == b'b' && bytes.get(i + 1) == Some(&b'\'') {
        if let Some(end) = skip_char_literal(bytes, i + 1) {
            return Some(end);
        }
    }
    if bytes[i] == b'"' {
        return Some(skip_quoted_string(bytes, i));
    }
    // Character literal (distinguish `'a'` / `'\n'` from lifetimes `'a`).
    if bytes[i] == b'\'' {
        return skip_char_literal(bytes, i);
    }
    None
}

fn skip_raw_string(bytes: &[u8], mut j: usize) -> Option<usize> {
    let mut hashes = 0usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'"' {
            let mut k = j + 1;
            let mut matched = 0usize;
            while matched < hashes && bytes.get(k) == Some(&b'#') {
                matched += 1;
                k += 1;
            }
            if matched == hashes {
                return Some(k);
            }
        }
        j += 1;
    }
    Some(bytes.len())
}

fn skip_quoted_string(bytes: &[u8], quote_idx: usize) -> usize {
    let mut j = quote_idx + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' {
            j += 2;
            continue;
        }
        if bytes[j] == b'"' {
            return j + 1;
        }
        j += 1;
    }
    bytes.len()
}

fn skip_char_literal(bytes: &[u8], quote_idx: usize) -> Option<usize> {
    if bytes.get(quote_idx) != Some(&b'\'') {
        return None;
    }
    if bytes.get(quote_idx + 1) == Some(&b'\\') {
        let mut j = quote_idx + 2;
        if j < bytes.len() {
            j += 1;
        }
        while j < bytes.len() && bytes[j] != b'\'' {
            j += 1;
        }
        return Some((j + 1).min(bytes.len()));
    }
    let rest = std::str::from_utf8(&bytes[quote_idx + 1..]).ok()?;
    let ch = rest.chars().next()?;
    let close = quote_idx + 1 + ch.len_utf8();
    if bytes.get(close) == Some(&b'\'') {
        return Some(close + 1);
    }
    None
}

fn skip_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start + 2;
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn run_vacuity_probe(
    binary: &Path,
    files: &[(String, Vec<u8>)],
    entry_file: &str,
    entry_fn: &str,
    crate_type_lib: bool,
    timeout: Duration,
) -> VacuityOutcome {
    let mut patched_files = files.to_vec();
    let mut injected = false;
    // Prefer the crate root first, then scan submodules if entry lives there.
    let mut order: Vec<usize> = (0..patched_files.len()).collect();
    order.sort_by_key(|&idx| {
        if patched_files[idx].0 == entry_file {
            0
        } else {
            1
        }
    });

    let mut last_err = String::new();
    let mut found_count = 0usize;
    for idx in order {
        let Ok(text) = std::str::from_utf8(&patched_files[idx].1) else {
            continue;
        };
        let defs = count_fn_definitions(text, entry_fn);
        if defs == 0 {
            continue;
        }
        found_count += defs;
        if found_count > 1 {
            return VacuityOutcome::Error {
                message: format!(
                    "ambiguous entry function: multiple definitions of {entry_fn:?} found"
                ),
                elapsed_ms: 0,
            };
        }
        match inject_vacuity_probe(text, entry_fn) {
            Ok(patched) => {
                patched_files[idx].1 = patched.into_bytes();
                injected = true;
            }
            Err(e) => last_err = e,
        }
    }
    if !injected {
        return VacuityOutcome::Error {
            message: if last_err.is_empty() {
                format!("could not inject vacuity probe for {entry_fn:?}")
            } else {
                last_err
            },
            elapsed_ms: 0,
        };
    }

    let argv_template = build_argv_template(crate_type_lib);
    let out = match run_verus_on_files(binary, &patched_files, entry_file, &argv_template, timeout)
    {
        Ok(o) => o,
        Err(e) => {
            return VacuityOutcome::Error {
                message: format!("failed to run vacuity probe: {e}"),
                elapsed_ms: 0,
            }
        }
    };
    if out.timed_out {
        return VacuityOutcome::Timeout {
            message: format!("vacuity probe timed out after {}ms", out.elapsed_ms),
            elapsed_ms: out.elapsed_ms,
        };
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let diags = parse_rustc_diagnostics(&out.stderr_tail);
    let parsed = parse_verus_json(&stdout).ok();

    if out.exit_code == Some(0) {
        if let Some(p) = &parsed {
            if p.success && p.errors == Some(0) && !p.encountered_error && !p.encountered_vir_error
            {
                return VacuityOutcome::Inconsistent {
                    message: format!(
                        "function {entry_fn}: vacuity probe `assert(false)` verified with 0 errors; \
                         precondition is unsatisfiable so every property holds vacuously"
                    ),
                    elapsed_ms: out.elapsed_ms,
                };
            }
        }
        return VacuityOutcome::Error {
            message: "vacuity probe exited 0 without clear verification output".into(),
            elapsed_ms: out.elapsed_ms,
        };
    }

    if out.exit_code == Some(1) {
        let vir_error = parsed.as_ref().is_some_and(|p| p.encountered_vir_error);
        if !vir_error && probe_assertion_failed(&diags) {
            return VacuityOutcome::Consistent {
                elapsed_ms: out.elapsed_ms,
            };
        }
    }

    let detail = format_diagnostics(&diags, None);
    VacuityOutcome::Error {
        message: format!(
            "vacuity probe did not fail on assert(false) (exit {:?}): {}",
            out.exit_code,
            if detail.is_empty() {
                out.stderr_tail.trim().to_string()
            } else {
                detail
            }
        ),
        elapsed_ms: out.elapsed_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verus_version_and_strips_override_suffix() {
        let raw = "\
Verus
  Version: 0.2026.12.06.d8ac11a
  Profile: release
  Platform: windows_x86_64
  Toolchain: 1.100.1-x86_64-pc-windows-msvc (overridden by environment variable RUSTUP_TOOLCHAIN)
";
        let (ver, tc) = parse_verus_version(raw);
        assert_eq!(ver, "0.2026.12.06.d8ac11a");
        assert_eq!(tc.as_deref(), Some("1.100.1-x86_64-pc-windows-msvc"));
    }

    #[test]
    fn rejects_traversal_absolute_drive_and_nul_paths() {
        for bad in [
            "",
            "   ",
            "../evil.rs",
            "src/../../evil.rs",
            "/etc/passwd",
            "\\windows\\system32",
            "C:\\src\\lib.rs",
            "d:lib.rs",
            "src/a\0b.rs",
        ] {
            assert!(
                normalize_rel_path(bad).is_err(),
                "expected rejection for path {bad:?}"
            );
        }
        assert_eq!(
            normalize_rel_path("src\\helper.rs").unwrap(),
            "src/helper.rs"
        );
        assert_eq!(normalize_rel_path("./lib.rs").unwrap(), "lib.rs");
    }

    #[test]
    fn parses_verus_json_valid_and_zero_verified() {
        let valid = r#"{
  "func-details": {
    "vstd::function::axiom_fn_mut_call_requires": { "obligation_proof_notes": [], "failed_proof_notes": [] },
    "valid::add_one": { "obligation_proof_notes": [], "failed_proof_notes": [] }
  },
  "verification-results": {
    "encountered-error": false,
    "encountered-vir-error": false,
    "success": true,
    "verified": 2,
    "errors": 0,
    "is-verifying-entire-crate": true
  },
  "verus": {
    "version": "0.2026.12.06.d8ac11a",
    "toolchain": "1.100.1-x86_64-pc-windows-msvc (overridden by environment variable RUSTUP_TOOLCHAIN)",
    "commit": "d8ac11accc6e2977d3f2b528d81cca437b47f18f"
  }
}"#;
        let parsed = parse_verus_json(valid).unwrap();
        assert!(parsed.success);
        assert_eq!(parsed.verified, Some(2));
        assert_eq!(parsed.errors, Some(0));
        assert_eq!(
            parsed.verus_toolchain.as_deref(),
            Some("1.100.1-x86_64-pc-windows-msvc")
        );

        let missing_counts = r#"{
  "verification-results": {
    "encountered-error": true,
    "encountered-vir-error": true,
    "success": false
  }
}"#;
        let p2 = parse_verus_json(missing_counts).unwrap();
        assert!(!p2.success);
        assert!(p2.encountered_vir_error);
        assert_eq!(p2.verified, None);
    }

    #[test]
    fn injects_vacuity_probe_preserving_lines_and_stripping_mut() {
        let src = r#"use vstd::prelude::*;
verus! {
    pub fn clamp(mut x: i32) -> (r: i32)
        requires
            x > 0,
            x < 10,
        ensures r == x,
    {
        x
    }
}
"#;
        let patched = inject_vacuity_probe(src, "clamp").expect("inject probe");
        assert!(patched.contains("proof fn __polymorph_vacuity_probe_clamp(x : i32)"));
        assert!(patched.contains("requires"));
        assert!(patched.contains("x > 0 , x < 10 ,"));
        assert!(patched.contains("assert(false); /* polymorph_vacuity_probe */"));
        // Original line prefix untouched.
        assert!(patched.starts_with(src.split('}').next().unwrap()));
    }

    #[test]
    fn probe_diagnostic_matcher_requires_both_assert_and_marker() {
        let ok_diag = r#"{"$message_type":"diagnostic","message":"assertion failed","level":"error","spans":[{"file_name":"lib.rs","line_start":12,"column_start":5,"is_primary":true,"text":[{"text":"    assert(false); /* polymorph_vacuity_probe */"}]}],"rendered":"error: assertion failed\n12 | assert(false); /* polymorph_vacuity_probe */"}"#;
        let diags = parse_rustc_diagnostics(ok_diag);
        assert!(probe_assertion_failed(&diags));

        let unrelated = r#"{"$message_type":"diagnostic","message":"postcondition not satisfied","level":"error","spans":[{"file_name":"lib.rs","line_start":5,"column_start":5,"is_primary":true,"text":[{"text":"    x"}]}],"rendered":"error: postcondition not satisfied"}"#;
        assert!(!probe_assertion_failed(&parse_rustc_diagnostics(unrelated)));
    }

    #[test]
    fn extracts_requires_containing_brace_expressions() {
        let cases = [
            (
                "verus! { pub fn f(x: i32) requires { false }, ensures false {} }",
                Some("{ false } ,"),
            ),
            (
                "verus! { pub fn f(x: i32) requires x >= 0, { x < 0 }, ensures false {} }",
                Some("x >= 0 , { x < 0 } ,"),
            ),
            (
                "verus! { pub fn f(x: i32) -> (r: i32) requires x >= 0, { let y = x; y < 0 } ensures r == x { x } }",
                Some("x >= 0 , { let y = x ; y < 0 }"),
            ),
            (
                "verus! { pub fn f(x: i32) requires { false } {} }",
                Some("{ false }"),
            ),
            (
                "verus! { pub fn f(x: i32) requires x >= 0, ensures x >= 0 { x } }",
                Some("x >= 0 ,"),
            ),
            ("verus! { pub fn f(x: i32) ensures true {} }", None),
        ];

        for (src, expected_req) in cases {
            let parsed = syn::parse_file(src).expect("parse");
            let mut finder = FnFinder::new(Some("f".into()));
            finder.visit_file(&parsed);
            let sigs =
                extract_entry_signatures_from_verus_tokens(finder.verus_blocks[0].clone(), "f")
                    .expect("extract sig");
            assert_eq!(sigs.len(), 1, "source: {src}");
            assert_eq!(sigs[0].requires.as_deref(), expected_req, "source: {src}");
        }
    }

    #[test]
    fn preserves_requires_with_clause_keyword_identifiers_and_rejects_empty_requires() {
        let cases = [
            (
                "verus! { pub fn f(unwinding: bool) requires unwinding == true, false, ensures false {} }",
                Some("unwinding == true , false ,"),
            ),
            (
                "verus! { pub fn f(recommends: bool) requires recommends == true, false, ensures false {} }",
                Some("recommends == true , false ,"),
            ),
            (
                "verus! { pub fn f(ensures: bool) requires ensures == true, false, ensures false {} }",
                Some("ensures == true , false ,"),
            ),
            (
                "verus! { pub fn f(decreases: bool) requires decreases == true, false, ensures false {} }",
                Some("decreases == true , false ,"),
            ),
            (
                "verus! { pub fn f(no_unwind_when: bool) requires no_unwind_when == true, false, ensures false {} }",
                Some("no_unwind_when == true , false ,"),
            ),
            (
                "verus! { pub fn f(no_unwind_when: Option<u32>) requires true, no_unwind_when is Some, false, ensures false {} }",
                Some("true , no_unwind_when is Some , false ,"),
            ),
            (
                "verus! { pub fn f(no_unwind_when: Option<u32>) requires true, no_unwind_when matches Some(_), false, ensures false {} }",
                Some("true , no_unwind_when matches Some (_) , false ,"),
            ),
            (
                "verus! { pub fn f(no_unwind: Option<u32>) requires true, no_unwind is Some, false, ensures false {} }",
                Some("true , no_unwind is Some , false ,"),
            ),
            (
                "verus! { pub fn f(ensures: bool) requires ensures, false, ensures false {} }",
                Some("ensures , false ,"),
            ),
        ];

        for (src, expected_req) in cases {
            let parsed = syn::parse_file(src).expect("parse");
            let mut finder = FnFinder::new(Some("f".into()));
            finder.visit_file(&parsed);
            let sigs =
                extract_entry_signatures_from_verus_tokens(finder.verus_blocks[0].clone(), "f")
                    .expect("extract sig");
            assert_eq!(sigs.len(), 1, "source: {src}");
            assert_eq!(sigs[0].requires.as_deref(), expected_req, "source: {src}");
        }

        // Empty `requires` clause must fail closed.
        let empty_req = "verus! { pub fn f(x: bool) requires ensures false {} }";
        let parsed = syn::parse_file(empty_req).expect("parse");
        let mut finder = FnFinder::new(Some("f".into()));
        finder.visit_file(&parsed);
        assert!(
            extract_entry_signatures_from_verus_tokens(finder.verus_blocks[0].clone(), "f")
                .is_err(),
            "empty requires clause must fail closed"
        );

        // Single nested `mod` `verus!` injects accurately into the nested block.
        let nested_single = r#"use vstd::prelude::*;
pub mod inner {
    use vstd::prelude::*;
    verus! {
        pub fn target(x: i32)
            requires x > 0,
            ensures true,
        {}
    }
}
"#;
        let patched = inject_vacuity_probe(nested_single, "target").expect("nested inject");
        assert!(patched.contains("proof fn __polymorph_vacuity_probe_target(x : i32)"));
        assert!(patched.contains("x > 0 ,"));

        // Duplicate `entry_fn` across nested `mod` and top-level `verus!` is rejected.
        let dup = r#"use vstd::prelude::*;
pub mod decoy {
    use vstd::prelude::*;
    verus! { pub fn target() ensures true {} }
}
verus! { pub fn target() requires false, ensures false {} }
"#;
        let err = inject_vacuity_probe(dup, "target").expect_err("must reject duplicate entry_fn");
        assert!(err.contains("ambiguous"), "unexpected error: {err}");
    }

    #[test]
    fn evaluate_verus_run_refuses_when_entry_fn_missing_from_func_details() {
        let mut func_details = BTreeMap::new();
        func_details.insert("crate::decoy".to_string(), Vec::new());
        let parsed = VerusJsonOutput {
            encountered_error: false,
            encountered_vir_error: false,
            success: true,
            verified: Some(1),
            errors: Some(0),
            verus_version: None,
            verus_toolchain: None,
            verus_commit: None,
            func_details,
        };
        let res = evaluate_verus_run(&parsed, "target", 12, String::new());
        assert_eq!(res.assessment.verdict, Verdict::Unsupported);
        assert_eq!(res.assessment.class, FailureClass::UnsupportedFeature);
        assert!(res.assessment.message.contains("target"));

        // Non-empty failed_proof_notes on entry_fn must also be refused.
        let mut failed_notes = BTreeMap::new();
        failed_notes.insert("crate::target".to_string(), vec!["failed".to_string()]);
        let parsed_notes = VerusJsonOutput {
            func_details: failed_notes,
            ..parsed.clone()
        };
        let res_notes = evaluate_verus_run(&parsed_notes, "target", 12, String::new());
        assert_eq!(res_notes.assessment.verdict, Verdict::Unsupported);

        // Two matching user functions in func_details must be refused as ambiguous.
        let mut dup_details = BTreeMap::new();
        dup_details.insert("crate::decoy::target".to_string(), Vec::new());
        dup_details.insert("crate::S::target".to_string(), Vec::new());
        let parsed_dup = VerusJsonOutput {
            verified: Some(2),
            func_details: dup_details,
            ..parsed
        };
        assert!(!entry_fn_verified(&parsed_dup, "target"));
        let res_dup = evaluate_verus_run(&parsed_dup, "target", 12, String::new());
        assert_eq!(res_dup.assessment.verdict, Verdict::Unsupported);
        assert_eq!(res_dup.assessment.class, FailureClass::UnsupportedFeature);

        // Count outer impl/trait methods and non-verus macro bodies in count_fn_definitions.
        let impl_dup = r#"
pub mod decoy { verus! { pub fn target() {} } }
struct S;
impl S { pub fn target() {} }
"#;
        assert_eq!(count_fn_definitions(impl_dup, "target"), 2);

        let trait_dup = r#"
pub mod decoy { verus! { pub fn target() {} } }
trait T { fn target() {} }
"#;
        assert_eq!(count_fn_definitions(trait_dup, "target"), 2);

        let macro_dup = r#"
pub mod decoy { verus! { pub fn target() {} } }
v! { pub fn target() {} }
"#;
        assert_eq!(count_fn_definitions(macro_dup, "target"), 2);
    }

    #[test]
    fn rejects_nested_entry_inside_verus_and_preserves_block_sync() {
        let nested_mod = r#"use vstd::prelude::*;
verus! {
    pub open spec fn cond() -> bool { true }
    pub mod inner {
        pub open spec fn cond() -> bool { false }
        pub fn target() requires cond(), ensures false {}
    }
}
"#;
        let err = inject_vacuity_probe(nested_mod, "target")
            .expect_err("must reject entry inside nested mod within verus!");
        assert!(err.contains("nested"), "unexpected error: {err}");

        let nested_impl = r#"use vstd::prelude::*;
verus! {
    struct S;
    impl S {
        pub fn target() ensures false {}
    }
}
"#;
        assert!(inject_vacuity_probe(nested_impl, "target").is_err());

        let nested_trait = r#"use vstd::prelude::*;
verus! {
    trait T {
        fn target() ensures false {}
    }
}
"#;
        assert!(inject_vacuity_probe(nested_trait, "target").is_err());

        // Qualified `vstd::prelude::verus!` and raw byte/C string decoys must never desync probe injection.
        let qualified = r#"use vstd::prelude::*;
pub mod decoy {
    vstd::prelude::verus! { pub open spec fn cond() -> bool { true } }
}
verus! {
    pub open spec fn cond() -> bool { false }
    pub fn target() requires cond(), ensures false {}
}
"#;
        let patched_q = inject_vacuity_probe(qualified, "target").expect("qualified inject");
        let decoy_pos = patched_q.find("vstd::prelude::verus!").unwrap();
        let target_pos = patched_q.find("pub fn target()").unwrap();
        let probe_pos = patched_q.find("__polymorph_vacuity_probe_target").unwrap();
        assert!(decoy_pos < target_pos && target_pos < probe_pos);

        let raw_lit_decoy = r##"use vstd::prelude::*;
pub mod decoy {
    verus! {
        pub const A: &[u8] = br#" " verus! { } " "#;
        pub const B: &core::ffi::CStr = cr#" " verus! { } " "#;
        pub const C: &[u8] = b"verus! { }";
        pub const D: &core::ffi::CStr = c"verus! { }";
        pub const E: u8 = b'\'';
        pub open spec fn cond() -> bool { true }
    }
}
verus! {
    pub open spec fn cond() -> bool { false }
    pub fn target() requires cond(), ensures false {}
}
"##;
        let patched_lit = inject_vacuity_probe(raw_lit_decoy, "target").expect("raw lit inject");
        let target_pos = patched_lit.find("pub fn target()").unwrap();
        let probe_pos = patched_lit
            .find("__polymorph_vacuity_probe_target")
            .unwrap();
        assert!(target_pos < probe_pos);

        // Non-brace `verus!(...)` and `verus![...]` must fail closed.
        for bad in [
            "verus!( pub fn target() {} );",
            "verus![ pub fn target() {} ];",
        ] {
            assert!(
                inject_vacuity_probe(bad, "target").is_err(),
                "expected non-brace rejection for {bad}"
            );
            assert!(has_non_brace_verus(bad));
        }

        // Case-folding filename collision must be rejected.
        let dup_case = vec![
            ("helper.rs".to_string(), b"pub fn a() {}\n".to_vec()),
            ("Helper.rs".to_string(), b"pub fn b() {}\n".to_vec()),
        ];
        assert!(normalize_and_validate_sources(&dup_case)
            .unwrap_err()
            .contains("case-colliding"));
    }

    #[test]
    fn digest_only_recheck_rejects_entry_file_missing_from_source_manifest() {
        let cmd = build_argv_template(true);
        let bin_digest = cert::sha256_bytes(b"verus");
        let pin = ToolchainPin {
            name: "verus".into(),
            version: "0.2026.12".into(),
            primary_binary_digest: bin_digest.clone(),
            components: vec![ComponentPin {
                role: "verus".into(),
                path_hint: "verus".into(),
                sha256: bin_digest,
            }],
            toolchain_id: Some("verus-0.2026.12".into()),
            command: cmd.clone(),
        };
        let backend = VerusBackend {
            binary: PathBuf::from("verus"),
            pin: pin.clone(),
            vacuity_verified: Mutex::new(BTreeSet::new()),
        };
        let src = b"use vstd::prelude::*;\nverus! { pub fn target() ensures true {} }\n";
        let rerun = VerusRerunSpec {
            entry_file: "other.rs".into(),
            entry_fn: "target".into(),
            crate_type_lib: true,
            argv_template: cmd,
            timeout_s: 30,
            seed: 0,
        };
        let blob = serde_json::to_vec(&rerun).expect("serialize rerun spec");
        let blob_digest = cert::sha256_bytes(&blob);
        let property = Property {
            kind: PropertyKind::Postcondition,
            expr: None,
            assumptions: Vec::new(),
            at: None,
        };
        let cert_v2 = CertificateV2::build(
            TrustTier::FormalDeductive,
            DeductiveMechanism::NativeDeductive,
            "rust".into(),
            property,
            "target".into(),
            0,
            30,
            cert::source_digest_multi(&[("lib.rs".into(), src.to_vec())]),
            vec![cert::SourcePin {
                path: "lib.rs".into(),
                digest: cert::sha256_bytes(src),
                bytes: src.len() as u64,
            }],
            Vec::new(),
            pin,
            CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: None,
            },
            vec![CertV2Obligation {
                id: "target".into(),
                target: "target".into(),
                kind: "postcondition".into(),
                status: ObligationStatus::Discharged,
                artifact_sha256: blob_digest,
            }],
            "",
            "verus",
            ArtifactKind::RerunSpec,
            &blob,
        )
        .expect("build cert");
        let res = backend.recheck_with_options(
            &CertificateDoc::V2(cert_v2),
            &[],
            RecheckMode::DigestOnly,
            RecheckOptions::default(),
        );
        assert!(
            !res.ok,
            "mismatched entry_file must fail DigestOnly recheck: {:?}",
            res.checks
        );
        assert!(res.checks.iter().any(|c| c.name == "rerun_spec" && !c.ok));
    }

    #[test]
    fn portable_path_hygiene_rejects_ntfs_aliases_and_device_names() {
        for bad in [
            "helper.rs.",
            "helper.rs ",
            "helper.rs::$DATA",
            "sub./helper.rs",
            "limits.h.",
            "stdint.h::$DATA",
            "NUL",
            "NUL.rs",
            "AUX.rs",
            "CON.rs",
            "COM0.rs",
            "COM1.rs",
            "COM1 .rs",
            "LPT0.rs",
            "LPT9.rs",
            "CONIN$.rs",
            "CONOUT$.rs",
            "com\u{00b9}.rs",
            "COM\u{00b2}.rs",
            "lpt\u{00b3}.rs",
            "foo:bar.rs",
        ] {
            assert!(
                normalize_rel_path(bad).is_err(),
                "expected portable path rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn digest_only_recheck_rejects_non_portable_manifest_paths() {
        let cmd = build_argv_template(true);
        let bin_digest = cert::sha256_bytes(b"verus");
        let pin = ToolchainPin {
            name: "verus".into(),
            version: "0.2026.12".into(),
            primary_binary_digest: bin_digest.clone(),
            components: vec![ComponentPin {
                role: "verus".into(),
                path_hint: "verus".into(),
                sha256: bin_digest,
            }],
            toolchain_id: Some("verus-0.2026.12".into()),
            command: cmd.clone(),
        };
        let backend = VerusBackend {
            binary: PathBuf::from("verus"),
            pin: pin.clone(),
            vacuity_verified: Mutex::new(BTreeSet::new()),
        };
        let src = b"pub fn target() {}\n";
        let rerun = VerusRerunSpec {
            entry_file: "lib.rs".into(),
            entry_fn: "target".into(),
            crate_type_lib: true,
            argv_template: cmd,
            timeout_s: 30,
            seed: 0,
        };
        let blob = serde_json::to_vec(&rerun).expect("serialize rerun spec");
        let blob_digest = cert::sha256_bytes(&blob);
        let property = Property {
            kind: PropertyKind::Postcondition,
            expr: None,
            assumptions: Vec::new(),
            at: None,
        };
        let cert_v2 = CertificateV2::build(
            TrustTier::FormalDeductive,
            DeductiveMechanism::NativeDeductive,
            "rust".into(),
            property,
            "target".into(),
            0,
            30,
            cert::source_digest_multi(&[
                ("lib.rs".into(), src.to_vec()),
                ("helper.rs.".into(), src.to_vec()),
            ]),
            vec![
                cert::SourcePin {
                    path: "lib.rs".into(),
                    digest: cert::sha256_bytes(src),
                    bytes: src.len() as u64,
                },
                cert::SourcePin {
                    path: "helper.rs.".into(),
                    digest: cert::sha256_bytes(src),
                    bytes: src.len() as u64,
                },
            ],
            Vec::new(),
            pin,
            CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: None,
            },
            vec![CertV2Obligation {
                id: "target".into(),
                target: "target".into(),
                kind: "postcondition".into(),
                status: ObligationStatus::Discharged,
                artifact_sha256: blob_digest,
            }],
            "",
            "verus",
            ArtifactKind::RerunSpec,
            &blob,
        )
        .expect("build cert");
        let res = backend.recheck_with_options(
            &CertificateDoc::V2(cert_v2),
            &[],
            RecheckMode::DigestOnly,
            RecheckOptions::default(),
        );
        assert!(
            !res.ok,
            "non-portable manifest path must fail DigestOnly recheck: {:?}",
            res.checks
        );
        assert!(res
            .checks
            .iter()
            .any(|c| c.name == "manifest_binding" && !c.ok));
    }
}

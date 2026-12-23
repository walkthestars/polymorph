//! Native C [`ProofBackend`] backed by CBMC with bounded model checking.
//!
//! Trust tier: [`TrustTier::BoundedBmc`] (`bounded_bmc`) with
//! [`DeductiveMechanism::BoundedUnwind`]. Every invocation passes
//! `--unwinding-assertions` unconditionally; any failed or unverified unwinding
//! assertion refuses `Proved`, and zero non-unwinding assertions refuse `Proved`.
//! A vacuity probe (`__CPROVER_assert(0, "polymorph_vacuity_probe")`) runs in
//! both `precheck` and `recheck` to reject unsatisfiable preconditions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::{
    AdmitError, ArtifactKind, BackendCapabilities, BackendUnit, CertV2Obligation, CertificateDoc,
    CertificateGuards, CertificateV2, CheckResult, ComponentPin, DeductiveMechanism, Precheck,
    PreparedUnit, ProofBackend, ToolchainPin, TrustTier,
};
use crate::cert::{self, RecheckCheck, RecheckMode, RecheckOptions, RecheckOutcome, SourcePin};
use crate::classify::Assessment;
use crate::propose::{LoopBrief, Proposal};
use crate::solver;
use crate::types::{
    Annotation, Counterexample, FailureClass, Obligation, ObligationStatus, Property, PropertyKind,
    Verdict,
};

/// Environment variable overriding CBMC binary discovery.
pub const CBMC_BIN_ENV: &str = "POLYMORPH_CBMC_BIN";

/// Default loop unwind bound when not overridden via [`CbmcBackend::with_unwind`].
pub const DEFAULT_UNWIND_BOUND: usize = 10;

/// Assertion reason emitted by the reachability/vacuity probe.
pub const VACUITY_PROBE_NAME: &str = "polymorph_vacuity_probe";

/// Rerun specification schema tag embedded in `ais-cert-v2` blobs.
pub const CBMC_RERUN_FORMAT: &str = "cbmc-rerun-v1";

/// Mandatory CBMC flags enforced on every check and replay (never removable).
pub const MANDATORY_CBMC_FLAGS: &[&str] = &[
    "--json-ui",
    "--unwinding-assertions",
    "--bounds-check",
    "--pointer-check",
    "--signed-overflow-check",
    "--div-by-zero-check",
];

/// Pinned rerun specification stored as `ArtifactKind::RerunSpec` inside `ais-cert-v2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbmcRerunSpec {
    /// Schema tag (`cbmc-rerun-v1`).
    pub format: String,
    /// Entry function passed to `--function`.
    pub entry: String,
    /// Pinned loop unwind bound passed to `--unwind`.
    pub unwind_bound: usize,
    /// Exact mandatory flags enforced for replay.
    pub flags: Vec<String>,
    /// Ordered relative paths of `.c` translation units passed to CBMC.
    pub files: Vec<String>,
}

/// Parsed property result row from CBMC `--json-ui` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbmcPropertyResult {
    /// Property identifier (for example `loop_fn.unwind.0`).
    pub property: String,
    /// Human-readable property description.
    pub description: String,
    /// CBMC status string (`SUCCESS`, `FAILURE`, `UNKNOWN`, ...).
    pub status: String,
    /// Optional `sourceLocation.propertyClass` (absent on unwinding assertions).
    pub property_class: Option<String>,
    /// Source file reported in `sourceLocation.file`, if present.
    pub file: Option<String>,
    /// Function reported in `sourceLocation.function`, if present.
    pub function: Option<String>,
    /// Source line reported in `sourceLocation.line`, if present.
    pub line: Option<String>,
    /// Raw CBMC counterexample trace steps when present.
    pub trace: Vec<Value>,
}

/// Parsed top-level CBMC `--json-ui` output array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CbmcJsonReport {
    /// Program banner (for example `CBMC 6.11.0 (cbmc-6.11.0)`).
    pub program: Option<String>,
    /// Top-level `cProverStatus` (`success` or `failure`), omitted on exit 6.
    pub cprover_status: Option<String>,
    /// All property check results from `result[]`.
    pub results: Vec<CbmcPropertyResult>,
    /// Diagnostic messages emitted with `messageType == "ERROR"`.
    pub error_messages: Vec<String>,
}

/// Native C backend using CBMC bounded model checking.
#[derive(Debug, Clone)]
pub struct CbmcBackend {
    binary: PathBuf,
    version: String,
    binary_digest: String,
    unwind: usize,
}

impl CbmcBackend {
    /// Resolve CBMC from `POLYMORPH_CBMC_BIN` or `PATH` (following launcher shims).
    pub fn resolve() -> Result<Self, String> {
        let candidate = if let Some(val) = std::env::var_os(CBMC_BIN_ENV) {
            if val.is_empty() {
                return Err(format!("{CBMC_BIN_ENV} is set but empty"));
            }
            let p = PathBuf::from(val);
            if !p.is_file() {
                return Err(format!(
                    "{CBMC_BIN_ENV} points to missing executable {:?}",
                    p.display()
                ));
            }
            p
        } else {
            solver::which("cbmc").ok_or_else(|| {
                "cbmc executable was not found on PATH; install CBMC or set POLYMORPH_CBMC_BIN"
                    .to_string()
            })?
        };
        Self::resolve_path(candidate)
    }

    /// Resolve and pin a specific CBMC binary path (following launcher shims).
    pub fn resolve_path(path: impl AsRef<Path>) -> Result<Self, String> {
        let binary = solver::follow_shim(path.as_ref());
        let bytes = std::fs::read(&binary)
            .map_err(|e| format!("cannot read cbmc binary {:?}: {e}", binary.display()))?;
        let binary_digest = cert::sha256_bytes(&bytes);
        let version = probe_cbmc_version(&binary);
        Ok(Self {
            binary,
            version,
            binary_digest,
            unwind: DEFAULT_UNWIND_BOUND,
        })
    }

    /// Return a copy configured with the given loop unwind bound (minimum 1).
    pub fn with_unwind(mut self, unwind: usize) -> Self {
        self.unwind = unwind.max(1);
        self
    }

    /// Configured loop unwind bound.
    pub fn unwind(&self) -> usize {
        self.unwind
    }

    /// Resolved executable path.
    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// Self-reported CBMC version string.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// SHA-256 digest of the pinned CBMC binary.
    pub fn binary_digest(&self) -> &str {
        &self.binary_digest
    }

    /// Build the pinned CLI argument vector for CBMC.
    pub fn build_args(&self, entry: &str, unwind: usize, c_files: &[String]) -> Vec<String> {
        let mut args = Vec::with_capacity(MANDATORY_CBMC_FLAGS.len() + 6 + c_files.len());
        args.push("--json-ui".to_string());
        args.push("--unwind".to_string());
        args.push(unwind.max(1).to_string());
        for flag in &MANDATORY_CBMC_FLAGS[1..] {
            args.push((*flag).to_string());
        }
        // Add the scratch unit root so project-relative headers resolve from any subdir.
        args.push("-I".to_string());
        args.push(".".to_string());
        args.push("--function".to_string());
        args.push(entry.to_string());
        args.extend(c_files.iter().cloned());
        args
    }

    /// Build the CLI argument vector for CBMC `--cover assertion` reachability checks.
    ///
    /// Runs after C preprocessing so macro-hidden `__CPROVER_assume(0)` and
    /// late/branch-local assumptions are honored when verifying assertion reachability.
    pub fn build_cover_args(&self, entry: &str, unwind: usize, c_files: &[String]) -> Vec<String> {
        let mut args = vec![
            "--json-ui".to_string(),
            "--unwind".to_string(),
            unwind.max(1).to_string(),
            "--cover".to_string(),
            "assertion".to_string(),
        ];
        for flag in &MANDATORY_CBMC_FLAGS[2..] {
            args.push((*flag).to_string());
        }
        args.push("-I".to_string());
        args.push(".".to_string());
        args.push("--function".to_string());
        args.push(entry.to_string());
        args.extend(c_files.iter().cloned());
        args
    }

    fn run_assertion_reachability_probe(
        &self,
        files: &[(PathBuf, Vec<u8>)],
        entry: &str,
        unwind: usize,
        timeout: Duration,
    ) -> VacuityOutcome {
        let (dir, c_files) = match materialize_unit(files, None) {
            Ok(m) => m,
            Err(e) => return VacuityOutcome::Error(e),
        };
        let args = self.build_cover_args(entry, unwind, &c_files);
        let out = match self.run_cbmc(&args, dir.path(), timeout) {
            Ok(o) => o,
            Err(e) => {
                return VacuityOutcome::Error(format!(
                    "cannot run cbmc assertion reachability probe: {e}"
                ))
            }
        };
        if out.timed_out {
            return VacuityOutcome::Timeout(
                "cbmc assertion reachability probe timed out; process tree terminated".to_string(),
            );
        }
        let report = match parse_cbmc_coverage_json(&out.stdout) {
            Ok(r) => r,
            Err(e) => {
                let tail = out.stderr_tail.trim();
                let detail = if tail.is_empty() {
                    e
                } else {
                    format!("{e}; stderr tail: {tail}")
                };
                return VacuityOutcome::Error(format!(
                    "cbmc assertion reachability probe failed to produce valid JSON (exit {:?}): {detail}",
                    out.exit_code
                ));
            }
        };
        if out.exit_code == Some(6) || out.exit_code != Some(0) || report.total_goals.is_none() {
            let errs = if !report.error_messages.is_empty() {
                report.error_messages.join("; ")
            } else {
                let tail = out.stderr_tail.trim();
                if tail.is_empty() {
                    "unknown error".to_string()
                } else {
                    tail.to_string()
                }
            };
            return VacuityOutcome::Error(format!(
                "cbmc assertion reachability probe error (exit {:?}): {errs}",
                out.exit_code
            ));
        }

        evaluate_coverage_report(&report, entry)
    }

    fn verify_symbol_table(
        &self,
        scratch_dir: &Path,
        c_files: &[String],
        unit_files: &[(PathBuf, Vec<u8>)],
        timeout: Duration,
    ) -> Result<(), SymbolTableError> {
        let mut args = vec![
            "--show-symbol-table".to_string(),
            "--json-ui".to_string(),
            "-I".to_string(),
            ".".to_string(),
        ];
        args.extend(c_files.iter().cloned());
        let out = self.run_cbmc(&args, scratch_dir, timeout).map_err(|e| {
            SymbolTableError::Rejected(format!("cannot run cbmc symbol-table check: {e}"))
        })?;
        if out.timed_out {
            return Err(SymbolTableError::Timeout(
                "cbmc symbol-table check timed out; process tree terminated".to_string(),
            ));
        }
        check_symbol_table_json(
            &out.stdout,
            out.exit_code,
            &out.stderr_tail,
            scratch_dir,
            unit_files,
        )
    }

    fn run_cbmc(
        &self,
        args: &[String],
        cwd: &Path,
        timeout: Duration,
    ) -> Result<solver::SandboxedOutput, String> {
        let owned_env = windows_msvc_env();
        let extra_env: Vec<(&str, &str)> = owned_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        solver::run_sandboxed_with_env(&self.binary, args, cwd, timeout, &extra_env)
    }

    fn run_vacuity_probe(
        &self,
        files: &[(PathBuf, Vec<u8>)],
        entry: &str,
        unwind: usize,
        timeout: Duration,
    ) -> VacuityOutcome {
        let (target_rel, probed_text) = match inject_vacuity_probe_in_files(files, entry) {
            Ok(pair) => pair,
            Err(e) => return VacuityOutcome::Error(e),
        };
        let (dir, c_files) =
            match materialize_unit(files, Some((&target_rel, probed_text.as_bytes()))) {
                Ok(m) => m,
                Err(e) => return VacuityOutcome::Error(e),
            };
        let args = self.build_args(entry, unwind, &c_files);
        let out = match self.run_cbmc(&args, dir.path(), timeout) {
            Ok(o) => o,
            Err(e) => return VacuityOutcome::Error(format!("cannot run cbmc vacuity probe: {e}")),
        };
        if out.timed_out {
            return VacuityOutcome::Timeout(
                "cbmc vacuity probe timed out; process tree terminated".to_string(),
            );
        }
        let report = match parse_cbmc_json(&out.stdout) {
            Ok(r) => r,
            Err(e) => {
                let tail = out.stderr_tail.trim();
                let detail = if tail.is_empty() {
                    e
                } else {
                    format!("{e}; stderr tail: {tail}")
                };
                return VacuityOutcome::Error(format!(
                    "cbmc vacuity probe failed to produce valid JSON (exit {:?}): {detail}",
                    out.exit_code
                ));
            }
        };
        if out.exit_code == Some(6) || report.cprover_status.is_none() {
            let errs = join_cbmc_errors(&report, &out.stderr_tail);
            return VacuityOutcome::Error(format!(
                "cbmc vacuity probe error (exit {:?}): {errs}",
                out.exit_code
            ));
        }

        let probe_row = report
            .results
            .iter()
            .find(|r| r.description.contains(VACUITY_PROBE_NAME));
        match probe_row {
            Some(row) if row.status == "FAILURE" && out.exit_code == Some(10) => {
                VacuityOutcome::Reachable
            }
            Some(row) if row.status == "SUCCESS" => VacuityOutcome::Vacuous(format!(
                "function {entry}: vacuity probe assertion was unreachable (preconditions are \
                 unsatisfiable, so every property holds vacuously)"
            )),
            None if out.exit_code == Some(0)
                && report.cprover_status.as_deref() == Some("success") =>
            {
                VacuityOutcome::Vacuous(format!(
                    "function {entry}: vacuity probe assertion never failed (entry appears \
                     unreachable under its preconditions)"
                ))
            }
            Some(row) => VacuityOutcome::Error(format!(
                "cbmc vacuity probe returned unexpected status {:?} (exit {:?})",
                row.status, out.exit_code
            )),
            None => VacuityOutcome::Error(format!(
                "cbmc vacuity probe did not report {VACUITY_PROBE_NAME} (exit {:?})",
                out.exit_code
            )),
        }
    }

    /// Run a full or digest-only recheck with explicit [`RecheckOptions`].
    pub fn recheck_with_options(
        &self,
        cert: &CertificateDoc,
        sources: &[(String, Vec<u8>)],
        mode: RecheckMode,
        opts: RecheckOptions,
    ) -> RecheckOutcome {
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

        let c = match cert {
            CertificateDoc::V2(c) => c,
            CertificateDoc::V1(_) => {
                push(
                    "format",
                    false,
                    "cbmc backend only re-checks ais-cert-v2 certificates".into(),
                );
                return RecheckOutcome {
                    ok: false,
                    verdict: "failed".into(),
                    checks,
                };
            }
        };

        let format_ok = c.format == cert::CERT_V2_FORMAT && c.body.format == cert::CERT_V2_FORMAT;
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
                "body digest does not match canonical body".into()
            },
        );

        let meta_ok = c.body.toolchain.name == "cbmc"
            && c.body.language == "c"
            && c.body.trust_tier == TrustTier::BoundedBmc
            && c.body.mechanism == DeductiveMechanism::BoundedUnwind
            && c.artifact_kind == ArtifactKind::RerunSpec;
        push(
            "backend_metadata",
            meta_ok,
            format!(
                "toolchain={:?} language={:?} trust_tier={:?} mechanism={:?} artifact_kind={:?}",
                c.body.toolchain.name,
                c.body.language,
                c.body.trust_tier,
                c.body.mechanism,
                c.artifact_kind
            ),
        );

        let pin_result = cert::verify_toolchain_pin(
            &c.body.toolchain,
            &self.toolchain_pin(),
            c.body.mechanism,
            opts,
        );
        match pin_result {
            Ok(detail) => push("toolchain_pin", true, detail),
            Err(detail) => push("toolchain_pin", false, detail),
        }

        let guards_ok = c.body.guards.vacuity_checked
            && c.body.guards.consistency_checked
            && c.body.guards.unwinding_assertions_discharged == Some(true);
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

        let non_unwind_count = c
            .body
            .obligations
            .iter()
            .filter(|o| o.kind != "unwind")
            .count();
        let all_discharged = !c.body.obligations.is_empty()
            && non_unwind_count >= 1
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
            all_discharged,
            if all_discharged {
                format!(
                    "{} obligation(s) discharged and bound to blob_digest ({non_unwind_count} non-unwinding)",
                    c.body.obligations.len()
                )
            } else {
                format!(
                    "obligations invalid: total={} non_unwinding={non_unwind_count}",
                    c.body.obligations.len()
                )
            },
        );

        let rerun_spec = match c.decoded_blob().and_then(|bytes| {
            serde_json::from_slice::<CbmcRerunSpec>(&bytes)
                .map_err(|e| format!("blob is not a valid CbmcRerunSpec: {e}"))
        }) {
            Ok(spec) => {
                let spec_ok = validate_rerun_spec(&spec, &c.body.entry);
                match spec_ok {
                    Ok(()) => {
                        push(
                            "rerun_spec",
                            true,
                            format!(
                                "entry={} unwind_bound={} files={}",
                                spec.entry,
                                spec.unwind_bound,
                                spec.files.len()
                            ),
                        );
                        Some(spec)
                    }
                    Err(e) => {
                        push("rerun_spec", false, e);
                        None
                    }
                }
            }
            Err(e) => {
                push("rerun_spec", false, e);
                None
            }
        };

        if let Some(ref spec) = rerun_spec {
            let expected_command = build_toolchain_command(spec.unwind_bound);
            let cmd_ok = c.body.toolchain.command == expected_command;
            push(
                "toolchain_command",
                cmd_ok,
                if cmd_ok {
                    format!(
                        "toolchain command matches mandatory cbmc template for unwind={}",
                        spec.unwind_bound
                    )
                } else {
                    format!(
                        "toolchain command mismatch: certificate pins {:?}, expected {:?}",
                        c.body.toolchain.command, expected_command
                    )
                },
            );
        } else {
            push(
                "toolchain_command",
                false,
                "cannot validate toolchain command without a valid rerun spec".into(),
            );
        }

        let mut expected_c_files = Vec::new();
        let mut manifest_seen = BTreeSet::new();
        let mut manifest_seen_lower = BTreeSet::new();
        let mut manifest_err = None;
        for pin in &c.body.source_files {
            let rel = match normalize_and_validate_rel_path(Path::new(&pin.path)) {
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
            if let Err(detail) = check_reserved_header_name(&rel) {
                manifest_err = Some(detail);
                break;
            }
            if is_c_translation_unit(&rel) {
                expected_c_files.push(rel);
            }
        }
        expected_c_files.sort();
        if let Some(ref spec) = rerun_spec {
            let manifest_ok = manifest_err.is_none() && expected_c_files == spec.files;
            push(
                "manifest_binding",
                manifest_ok,
                if let Some(err) = manifest_err {
                    err
                } else if manifest_ok {
                    format!(
                        "rerun spec files match {} pinned C translation unit(s)",
                        expected_c_files.len()
                    )
                } else {
                    format!(
                        "rerun spec files {:?} do not match pinned C translation units {:?}",
                        spec.files, expected_c_files
                    )
                },
            );
        } else if let Some(err) = manifest_err {
            push("manifest_binding", false, err);
        }

        let source_check = verify_v2_sources(c, sources, mode);
        let source_ok = source_check.ok;
        push("source_binding", source_check.ok, source_check.detail);

        match mode {
            RecheckMode::DigestOnly => {
                push(
                    "mode",
                    true,
                    "digest-only: CBMC replay and vacuity probe were skipped".into(),
                );
            }
            RecheckMode::Full => {
                if !source_ok {
                    push(
                        "vacuity_probe",
                        false,
                        "skipped because source binding failed".into(),
                    );
                    push(
                        "replay",
                        false,
                        "skipped because source binding failed".into(),
                    );
                } else if let Some(spec) = rerun_spec {
                    let mut include_err = None;
                    let mut file_pairs: Vec<(PathBuf, Vec<u8>)> = Vec::with_capacity(sources.len());
                    let mut full_paths_lower = BTreeSet::new();
                    let mut full_angle_includes: Vec<(String, Vec<String>)> = Vec::new();
                    for (path, bytes) in sources {
                        let norm = match normalize_and_validate_rel_path(Path::new(path)) {
                            Ok(r) => r,
                            Err(e) => {
                                include_err = Some(e.to_string());
                                break;
                            }
                        };
                        if let Err(detail) = check_host_system_header_shadow(&norm) {
                            include_err = Some(detail);
                            break;
                        }
                        let text = match String::from_utf8(bytes.clone()) {
                            Ok(t) => t,
                            Err(e) => {
                                include_err = Some(format!("invalid UTF-8 in {norm:?}: {e}"));
                                break;
                            }
                        };
                        match scan_includes_with_angle_targets(&norm, &text) {
                            Ok(targets) => {
                                if !targets.is_empty() {
                                    full_angle_includes.push((norm.clone(), targets));
                                }
                            }
                            Err(e) => {
                                include_err = Some(e.to_string());
                                break;
                            }
                        }
                        full_paths_lower.insert(norm.to_ascii_lowercase());
                        file_pairs.push((PathBuf::from(norm), bytes.clone()));
                    }
                    if include_err.is_none() {
                        if let Err(e) =
                            reject_angle_local_collisions(&full_paths_lower, &full_angle_includes)
                        {
                            include_err = Some(e.to_string());
                        }
                    }
                    if let Some(err) = include_err {
                        push("admission", false, err);
                    } else {
                        let timeout = Duration::from_secs(c.body.solver_timeout_s.max(1));
                        match self.run_vacuity_probe(
                            &file_pairs,
                            &spec.entry,
                            spec.unwind_bound,
                            timeout,
                        ) {
                            VacuityOutcome::Reachable => {
                                match self.run_assertion_reachability_probe(
                                    &file_pairs,
                                    &spec.entry,
                                    spec.unwind_bound,
                                    timeout,
                                ) {
                                    VacuityOutcome::Reachable => {
                                        push(
                                            "vacuity_probe",
                                            true,
                                            format!(
                                                "{VACUITY_PROBE_NAME} failed as expected and all assertion goals are reachable"
                                            ),
                                        );
                                    }
                                    VacuityOutcome::Vacuous(msg)
                                    | VacuityOutcome::Timeout(msg)
                                    | VacuityOutcome::Error(msg) => {
                                        push("vacuity_probe", false, msg);
                                    }
                                }
                            }
                            VacuityOutcome::Vacuous(msg)
                            | VacuityOutcome::Timeout(msg)
                            | VacuityOutcome::Error(msg) => {
                                push("vacuity_probe", false, msg);
                            }
                        }

                        match materialize_unit(&file_pairs, None) {
                            Err(e) => push("replay", false, e),
                            Ok((dir, c_files)) => {
                                if c_files != spec.files {
                                    push(
                                        "replay",
                                        false,
                                        format!(
                                            "translation unit list mismatch: actual {c_files:?}, pinned {:?}",
                                            spec.files
                                        ),
                                    );
                                } else if let Err(err) = self.verify_symbol_table(
                                    dir.path(),
                                    &c_files,
                                    &file_pairs,
                                    timeout,
                                ) {
                                    let msg = match err {
                                        SymbolTableError::Timeout(m)
                                        | SymbolTableError::Rejected(m) => m,
                                    };
                                    push("symbol_table", false, msg);
                                } else {
                                    push(
                                        "symbol_table",
                                        true,
                                        "post-preprocessing symbol table clean".into(),
                                    );
                                    let args =
                                        self.build_args(&spec.entry, spec.unwind_bound, &c_files);
                                    match self.run_cbmc(&args, dir.path(), timeout) {
                                        Err(e) => push("replay", false, e),
                                        Ok(out) => {
                                            let res = evaluate_cbmc_output(
                                                &out,
                                                &spec.entry,
                                                spec.unwind_bound,
                                            );
                                            let replay_ok =
                                                res.assessment.verdict == Verdict::Proved;
                                            push(
                                                "replay",
                                                replay_ok,
                                                if replay_ok {
                                                    format!(
                                                        "cbmc replay proved {} obligation(s) at unwind {}",
                                                        res.obligations.len(),
                                                        spec.unwind_bound
                                                    )
                                                } else {
                                                    res.assessment.message
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    push(
                        "replay",
                        false,
                        "skipped because rerun_spec validation failed".into(),
                    );
                }
            }
        }

        RecheckOutcome {
            ok,
            verdict: if ok { "proved".into() } else { "failed".into() },
            checks,
        }
    }
}

/// Default timeout for post-proof assertion reachability checks when no
/// explicit per-invocation timeout is passed to `check_post_proved`.
const DEFAULT_REACHABILITY_TIMEOUT: Duration = Duration::from_secs(60);

/// Parsed coverage goal row from CBMC `--cover assertion --json-ui`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CbmcCoverageGoal {
    goal: String,
    description: String,
    status: String,
}

/// Parsed coverage summary from CBMC `--cover assertion --json-ui`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CbmcCoverageReport {
    goals: Vec<CbmcCoverageGoal>,
    goals_covered: Option<usize>,
    total_goals: Option<usize>,
    error_messages: Vec<String>,
}

enum SymbolTableError {
    Timeout(String),
    Rejected(String),
}

enum VacuityOutcome {
    Reachable,
    Vacuous(String),
    Timeout(String),
    Error(String),
}

fn build_toolchain_command(unwind: usize) -> Vec<String> {
    vec![
        "cbmc".into(),
        "--json-ui".into(),
        "--unwind".into(),
        unwind.max(1).to_string(),
        "--unwinding-assertions".into(),
        "--bounds-check".into(),
        "--pointer-check".into(),
        "--signed-overflow-check".into(),
        "--div-by-zero-check".into(),
        "--function".into(),
        "{entry}".into(),
        "{files}".into(),
    ]
}

impl ProofBackend for CbmcBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            name: "cbmc",
            languages: vec!["c"],
            trust_tier: TrustTier::BoundedBmc,
            mechanism: DeductiveMechanism::BoundedUnwind,
            limits: vec![
                "bounded model checking up to pinned --unwind depth",
                "requires all unwinding assertions to pass before reporting proved",
                "rejects zero non-unwinding assertions",
                "rejects vacuous preconditions via reachability probe",
                "rejects #include directives with parent traversal or absolute host paths",
            ],
        }
    }

    fn toolchain_pin(&self) -> ToolchainPin {
        let path_hint = self
            .binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "cbmc".to_string());
        ToolchainPin {
            name: "cbmc".into(),
            version: self.version.clone(),
            primary_binary_digest: self.binary_digest.clone(),
            components: vec![ComponentPin {
                role: "cbmc".into(),
                path_hint,
                sha256: self.binary_digest.clone(),
            }],
            toolchain_id: None,
            command: build_toolchain_command(self.unwind),
        }
    }

    fn admit(&self, unit: &BackendUnit, property: &Property) -> Result<PreparedUnit, AdmitError> {
        if unit.files.is_empty() {
            return Err(AdmitError::Malformed {
                message: "C unit must contain at least one source file".into(),
            });
        }
        match property.kind {
            PropertyKind::Safety | PropertyKind::Postcondition | PropertyKind::Infer => {}
            PropertyKind::Refinement => {
                return Err(AdmitError::Ceiling {
                    message: "refinement properties require a two-state relational spec not \
                              supported by cbmc"
                        .into(),
                });
            }
            PropertyKind::Termination => {
                return Err(AdmitError::Unsupported {
                    message: "unbounded termination proofs are outside bounded cbmc; use \
                              --unwind assertions for bounded loops"
                        .into(),
                });
            }
        }

        let mut normalized_files = Vec::with_capacity(unit.files.len());
        let mut c_files = Vec::new();
        let mut texts = Vec::with_capacity(unit.files.len());
        let mut seen = BTreeSet::new();
        let mut seen_lower = BTreeSet::new();
        let mut angle_includes: Vec<(String, Vec<String>)> = Vec::new();
        for (path, bytes) in &unit.files {
            let rel = normalize_and_validate_rel_path(path)?;
            if !seen.insert(rel.clone()) {
                return Err(AdmitError::Malformed {
                    message: format!("duplicate source path {rel:?}"),
                });
            }
            if !seen_lower.insert(rel.to_ascii_lowercase()) {
                return Err(AdmitError::Malformed {
                    message: format!("case-colliding source path {rel:?}"),
                });
            }
            if let Err(message) = check_reserved_header_name(&rel) {
                return Err(AdmitError::Unsupported { message });
            }
            if let Err(message) = check_host_system_header_shadow(&rel) {
                return Err(AdmitError::Unsupported { message });
            }
            let text = String::from_utf8(bytes.clone()).map_err(|e| AdmitError::Unsupported {
                message: format!("cannot decode C file {rel:?} as UTF-8: {e}"),
            })?;
            let targets = scan_includes_with_angle_targets(&rel, &text)?;
            if !targets.is_empty() {
                angle_includes.push((rel.clone(), targets));
            }
            if is_c_translation_unit(&rel) {
                c_files.push((rel.clone(), text.clone()));
            }
            normalized_files.push((PathBuf::from(&rel), bytes.clone()));
            texts.push(text);
        }
        reject_angle_local_collisions(&seen_lower, &angle_includes)?;
        if c_files.is_empty() {
            return Err(AdmitError::Unsupported {
                message: "C unit must contain at least one .c translation unit".into(),
            });
        }

        let entry = match &unit.entry {
            Some(name) => {
                let trimmed = name.trim();
                if !is_c_ident(trimmed) {
                    return Err(AdmitError::Malformed {
                        message: format!("entry function {name:?} is not a valid C identifier"),
                    });
                }
                if !c_files
                    .iter()
                    .any(|(_, src)| find_function_body_span(src, trimmed).is_some())
                {
                    return Err(AdmitError::Unsupported {
                        message: format!(
                            "entry function {trimmed:?} is not defined in any .c file"
                        ),
                    });
                }
                trimmed.to_string()
            }
            None => infer_entry_function(&c_files).ok_or_else(|| AdmitError::Unsupported {
                message: "could not infer an entry function from the C unit; specify source.entry"
                    .into(),
            })?,
        };

        let normalized_unit = BackendUnit::from_files(normalized_files, Some(entry.clone()));
        Ok(PreparedUnit {
            entry,
            language: "c".into(),
            legacy_source_digest: normalized_unit.source_digest.clone(),
            legacy_source_pins: normalized_unit.source_pins.clone(),
            unit: normalized_unit,
            property: property.clone(),
            program: None,
            goal: None,
            source_text: texts.join("\n"),
            annotations: Vec::new(),
        })
    }

    fn describe_targets(&self, _unit: &PreparedUnit) -> Vec<LoopBrief> {
        Vec::new()
    }

    fn precheck(&self, unit: &PreparedUnit, timeout: Duration, _seed: u64) -> Precheck {
        match materialize_unit(&unit.unit.files, None) {
            Err(e) => return Precheck::Error(e),
            Ok((dir, c_files)) => {
                if let Err(err) =
                    self.verify_symbol_table(dir.path(), &c_files, &unit.unit.files, timeout)
                {
                    return match err {
                        SymbolTableError::Timeout(msg) => Precheck::Unknown(msg),
                        SymbolTableError::Rejected(msg) => Precheck::Error(msg),
                    };
                }
            }
        }
        match self.run_vacuity_probe(&unit.unit.files, &unit.entry, self.unwind, timeout) {
            VacuityOutcome::Reachable => Precheck::Consistent,
            VacuityOutcome::Vacuous(msg) => Precheck::Inconsistent(msg),
            VacuityOutcome::Timeout(msg) => Precheck::Unknown(msg),
            VacuityOutcome::Error(msg) => Precheck::Error(msg),
        }
    }

    fn default_proposal(&self, _unit: &PreparedUnit) -> Option<Proposal> {
        Some(Proposal {
            annotations: Vec::new(),
            tokens: 0,
            tokens_estimated: false,
            label: "none".into(),
        })
    }

    fn apply_annotations(
        &self,
        unit: &PreparedUnit,
        annotations: &[Annotation],
    ) -> Result<PreparedUnit, String> {
        let mut next = unit.clone();
        next.annotations = annotations.to_vec();
        Ok(next)
    }

    fn check(&self, unit: &PreparedUnit, timeout: Duration, _seed: u64) -> CheckResult {
        let (dir, c_files) = match materialize_unit(&unit.unit.files, None) {
            Ok(m) => m,
            Err(e) => {
                return empty_check_result(
                    FailureClass::UnsupportedFeature,
                    Verdict::Unsupported,
                    e,
                );
            }
        };
        if let Err(err) = self.verify_symbol_table(dir.path(), &c_files, &unit.unit.files, timeout)
        {
            return match err {
                SymbolTableError::Timeout(msg) => {
                    empty_check_result(FailureClass::SolverIncompleteness, Verdict::Timeout, msg)
                }
                SymbolTableError::Rejected(msg) => {
                    empty_check_result(FailureClass::UnsupportedFeature, Verdict::Unsupported, msg)
                }
            };
        }
        let args = self.build_args(&unit.entry, self.unwind, &c_files);
        let out = match self.run_cbmc(&args, dir.path(), timeout) {
            Ok(o) => o,
            Err(e) => {
                return empty_check_result(
                    FailureClass::UnsupportedFeature,
                    Verdict::Unsupported,
                    format!("cannot start cbmc {}: {e}", self.binary.display()),
                );
            }
        };
        evaluate_cbmc_output(&out, &unit.entry, self.unwind)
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
            return Err("cannot build certificate for a non-proved result".into());
        }
        let non_unwind_count = result
            .obligations
            .iter()
            .filter(|o| o.kind != "unwind")
            .count();
        if non_unwind_count == 0 {
            return Err(
                "cannot build certificate: zero non-unwinding assertions were checked".into(),
            );
        }
        if result
            .obligations
            .iter()
            .any(|o| result.outcomes.get(&o.id) != Some(&ObligationStatus::Discharged))
        {
            return Err("cannot build certificate: not all obligations are discharged".into());
        }

        let timeout = Duration::from_secs(timeout_s.max(1));
        match self.run_vacuity_probe(&unit.unit.files, &unit.entry, self.unwind, timeout) {
            VacuityOutcome::Reachable => {}
            VacuityOutcome::Vacuous(msg)
            | VacuityOutcome::Timeout(msg)
            | VacuityOutcome::Error(msg) => {
                return Err(format!("vacuity probe did not pass: {msg}"));
            }
        }
        match self.run_assertion_reachability_probe(
            &unit.unit.files,
            &unit.entry,
            self.unwind,
            timeout,
        ) {
            VacuityOutcome::Reachable => {}
            VacuityOutcome::Vacuous(msg)
            | VacuityOutcome::Timeout(msg)
            | VacuityOutcome::Error(msg) => {
                return Err(format!("assertion reachability probe did not pass: {msg}"));
            }
        }

        let mut c_files: Vec<String> = unit
            .unit
            .files
            .iter()
            .filter_map(|(p, _)| {
                let rel = normalize_and_validate_rel_path(p).ok()?;
                is_c_translation_unit(&rel).then_some(rel)
            })
            .collect();
        c_files.sort();
        let rerun_spec = CbmcRerunSpec {
            format: CBMC_RERUN_FORMAT.to_string(),
            entry: unit.entry.clone(),
            unwind_bound: self.unwind,
            flags: MANDATORY_CBMC_FLAGS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            files: c_files,
        };
        let payload_bytes = serde_json::to_vec(&rerun_spec).map_err(|e| e.to_string())?;
        let blob_digest = cert::sha256_bytes(&payload_bytes);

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
                artifact_sha256: blob_digest.clone(),
            })
            .collect();

        let guards = CertificateGuards {
            vacuity_checked: true,
            consistency_checked: true,
            unwinding_assertions_discharged: Some(true),
        };

        let cert_v2 = CertificateV2::build(
            TrustTier::BoundedBmc,
            DeductiveMechanism::BoundedUnwind,
            "c".into(),
            unit.property.clone(),
            unit.entry.clone(),
            seed,
            timeout_s,
            unit.unit.source_digest.clone(),
            unit.unit.source_pins.clone(),
            unit.annotations.clone(),
            self.toolchain_pin(),
            guards,
            obligations,
            &result.transcript,
            recheck_command,
            ArtifactKind::RerunSpec,
            &payload_bytes,
        )?;
        Ok(CertificateDoc::V2(cert_v2))
    }

    fn check_post_proved(
        &self,
        unit: &PreparedUnit,
        _result: &CheckResult,
        assessment: Assessment,
    ) -> Assessment {
        if assessment.verdict != Verdict::Proved {
            return assessment;
        }
        match self.run_assertion_reachability_probe(
            &unit.unit.files,
            &unit.entry,
            self.unwind,
            DEFAULT_REACHABILITY_TIMEOUT,
        ) {
            VacuityOutcome::Reachable => assessment,
            VacuityOutcome::Vacuous(message) => Assessment {
                class: FailureClass::SpecBug,
                verdict: Verdict::SpecInconsistent,
                failed: vec![format!("{}.reachability", unit.entry)],
                message,
            },
            VacuityOutcome::Timeout(message) => Assessment {
                class: FailureClass::SolverIncompleteness,
                verdict: Verdict::Timeout,
                failed: Vec::new(),
                message,
            },
            VacuityOutcome::Error(message) => Assessment {
                class: FailureClass::UnsupportedFeature,
                verdict: Verdict::Unsupported,
                failed: Vec::new(),
                message,
            },
        }
    }
}

fn empty_check_result(class: FailureClass, verdict: Verdict, message: String) -> CheckResult {
    CheckResult {
        obligations: Vec::new(),
        outcomes: BTreeMap::new(),
        counterexamples: Vec::new(),
        contradictory: Vec::new(),
        undecided_consistency: Vec::new(),
        errored_consistency: Vec::new(),
        solver_ms: 0,
        transcript: String::new(),
        assessment: Assessment {
            class,
            verdict,
            failed: Vec::new(),
            message,
        },
        vc: None,
    }
}

fn validate_rerun_spec(spec: &CbmcRerunSpec, entry: &str) -> Result<(), String> {
    if spec.format != CBMC_RERUN_FORMAT {
        return Err(format!(
            "unsupported rerun spec format {:?}; expected {CBMC_RERUN_FORMAT:?}",
            spec.format
        ));
    }
    if spec.entry != entry {
        return Err(format!(
            "rerun spec entry {:?} does not match certificate entry {entry:?}",
            spec.entry
        ));
    }
    if spec.unwind_bound == 0 {
        return Err("rerun spec unwind_bound must be >= 1".into());
    }
    if spec.files.is_empty() {
        return Err("rerun spec contains no C translation units".into());
    }
    let actual_flags: Vec<&str> = spec.flags.iter().map(String::as_str).collect();
    if actual_flags != MANDATORY_CBMC_FLAGS {
        return Err(format!(
            "rerun spec flags {:?} do not match mandatory flags {MANDATORY_CBMC_FLAGS:?}",
            spec.flags
        ));
    }
    Ok(())
}

struct SourceVerifyRow {
    ok: bool,
    detail: String,
}

fn verify_v2_sources(
    cert: &CertificateV2,
    sources: &[(String, Vec<u8>)],
    mode: RecheckMode,
) -> SourceVerifyRow {
    if sources.is_empty() {
        let ok = mode == RecheckMode::DigestOnly;
        return SourceVerifyRow {
            ok,
            detail: if ok {
                "no sources supplied; skipped in digest-only mode".into()
            } else {
                "no sources supplied; full recheck requires all pinned source files".into()
            },
        };
    }

    let mut normalized: Vec<(String, Vec<u8>)> = Vec::with_capacity(sources.len());
    let mut seen = BTreeSet::new();
    let mut seen_lower = BTreeSet::new();
    for (p, b) in sources {
        let rel = match normalize_and_validate_rel_path(Path::new(p)) {
            Ok(r) => r,
            Err(e) => {
                return SourceVerifyRow {
                    ok: false,
                    detail: format!("invalid source path {p:?}: {e}"),
                };
            }
        };
        if !seen.insert(rel.clone()) {
            return SourceVerifyRow {
                ok: false,
                detail: format!("duplicate source path {rel:?}"),
            };
        }
        if !seen_lower.insert(rel.to_ascii_lowercase()) {
            return SourceVerifyRow {
                ok: false,
                detail: format!("case-colliding source path {rel:?}"),
            };
        }
        if let Err(detail) = check_reserved_header_name(&rel) {
            return SourceVerifyRow { ok: false, detail };
        }
        normalized.push((rel, b.clone()));
    }
    normalized.sort_by(|a, b| a.0.cmp(&b.0));

    let computed_digest = cert::source_digest_multi(&normalized);
    if computed_digest != cert.body.source_digest {
        return SourceVerifyRow {
            ok: false,
            detail: format!(
                "source_digest mismatch: actual {computed_digest}, pinned {}",
                cert.body.source_digest
            ),
        };
    }

    let mut pins: Vec<&SourcePin> = cert.body.source_files.iter().collect();
    pins.sort_by(|a, b| a.path.cmp(&b.path));
    if pins.len() != normalized.len() {
        return SourceVerifyRow {
            ok: false,
            detail: format!(
                "source file count mismatch: actual {}, pinned {}",
                normalized.len(),
                pins.len()
            ),
        };
    }
    for (pin, (path, bytes)) in pins.iter().zip(normalized.iter()) {
        let norm_pin = match normalize_and_validate_rel_path(Path::new(&pin.path)) {
            Ok(r) => r,
            Err(e) => {
                return SourceVerifyRow {
                    ok: false,
                    detail: format!("invalid pinned source path {:?}: {e}", pin.path),
                };
            }
        };
        if norm_pin != pin.path {
            return SourceVerifyRow {
                ok: false,
                detail: format!(
                    "pinned source path {:?} is not normalized (expected {norm_pin:?})",
                    pin.path
                ),
            };
        }
        if &norm_pin != path {
            return SourceVerifyRow {
                ok: false,
                detail: format!("source path mismatch: actual {path:?}, pinned {norm_pin:?}"),
            };
        }
        let d = cert::sha256_bytes(bytes);
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if d != pin.digest || len != pin.bytes {
            return SourceVerifyRow {
                ok: false,
                detail: format!(
                    "source pin mismatch for {path:?}: actual {d} ({len} bytes), pinned {} ({} bytes)",
                    pin.digest, pin.bytes
                ),
            };
        }
    }
    SourceVerifyRow {
        ok: true,
        detail: format!(
            "{} source file(s) matched length-prefixed digest {computed_digest}",
            normalized.len()
        ),
    }
}

/// Evaluate a raw sandboxed CBMC output against soundness gates.
pub fn evaluate_cbmc_output(
    out: &solver::SandboxedOutput,
    entry: &str,
    unwind: usize,
) -> CheckResult {
    if out.timed_out {
        return CheckResult {
            solver_ms: out.elapsed_ms,
            ..empty_check_result(
                FailureClass::SolverIncompleteness,
                Verdict::Timeout,
                format!(
                    "cbmc timed out after {} ms; process tree terminated",
                    out.elapsed_ms
                ),
            )
        };
    }

    let report = match parse_cbmc_json(&out.stdout) {
        Ok(r) => r,
        Err(e) => {
            let tail = out.stderr_tail.trim();
            let detail = if tail.is_empty() {
                e
            } else {
                format!("{e}; stderr tail: {tail}")
            };
            return CheckResult {
                solver_ms: out.elapsed_ms,
                ..empty_check_result(
                    FailureClass::UnsupportedFeature,
                    Verdict::Unsupported,
                    format!(
                        "cbmc produced unreadable JSON (exit {:?}): {detail}",
                        out.exit_code
                    ),
                )
            };
        }
    };

    if out.exit_code == Some(6) || report.cprover_status.is_none() {
        let errs = join_cbmc_errors(&report, &out.stderr_tail);
        return CheckResult {
            solver_ms: out.elapsed_ms,
            ..empty_check_result(
                FailureClass::UnsupportedFeature,
                Verdict::Unsupported,
                format!(
                    "cbmc failed before verification (exit {:?}): {errs}",
                    out.exit_code
                ),
            )
        };
    }

    evaluate_cbmc_report(&report, out.exit_code, out.elapsed_ms, entry, unwind)
}

/// Pure evaluation of a parsed [`CbmcJsonReport`] (easy to unit-test without CBMC).
pub fn evaluate_cbmc_report(
    report: &CbmcJsonReport,
    exit_code: Option<i32>,
    elapsed_ms: u64,
    entry: &str,
    unwind: usize,
) -> CheckResult {
    let mut obligations = Vec::with_capacity(report.results.len());
    let mut outcomes = BTreeMap::new();
    let mut counterexamples = Vec::new();
    let mut failed_unwind = Vec::new();
    let mut failed_props = Vec::new();
    let mut unknown_props = Vec::new();
    let mut non_unwind_count = 0usize;
    let mut transcript = String::new();

    for row in &report.results {
        let is_unwind = is_unwinding_assertion(row);
        if !is_unwind {
            non_unwind_count += 1;
        }
        let kind = if is_unwind {
            "unwind".to_string()
        } else {
            row.property_class
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "assert".to_string())
        };
        let status = match row.status.as_str() {
            "SUCCESS" => ObligationStatus::Discharged,
            "FAILURE" => ObligationStatus::Refuted,
            "UNKNOWN" => ObligationStatus::Unknown,
            _ => ObligationStatus::Error,
        };
        if is_unwind && status != ObligationStatus::Discharged {
            failed_unwind.push(format!("{} ({})", row.property, row.description));
        } else if !is_unwind && status == ObligationStatus::Refuted {
            failed_props.push(row.property.clone());
            counterexamples.push(extract_counterexample(row, entry));
        } else if !is_unwind && status != ObligationStatus::Discharged {
            unknown_props.push(row.property.clone());
        }

        let desc_json = serde_json::json!({
            "property": row.property,
            "description": row.description,
            "kind": kind,
            "status": row.status,
            "unwind_bound": unwind,
        })
        .to_string();
        transcript.push_str(&format!("{}\t{}\t{}\n", row.property, kind, row.status));
        obligations.push(Obligation {
            id: row.property.clone(),
            function: row.function.clone().unwrap_or_else(|| entry.to_string()),
            kind,
            smt: desc_json,
            probes: Vec::new(),
        });
        outcomes.insert(row.property.clone(), status);
    }

    // Gate 1: Unwinding assertions must all hold before any proof is accepted.
    if !failed_unwind.is_empty() {
        return CheckResult {
            obligations,
            outcomes,
            counterexamples,
            contradictory: Vec::new(),
            undecided_consistency: Vec::new(),
            errored_consistency: Vec::new(),
            solver_ms: elapsed_ms,
            transcript,
            assessment: Assessment {
                class: FailureClass::InsufficientInvariant,
                verdict: Verdict::BudgetExhausted,
                failed: failed_unwind.clone(),
                message: format!(
                    "unwinding assertion(s) failed at --unwind {unwind}: {}; increase --unwind \
                     to cover all loop iterations",
                    failed_unwind.join(", ")
                ),
            },
            vc: None,
        };
    }

    // Gate 2: Require at least one non-unwinding assertion.
    if non_unwind_count == 0 {
        return CheckResult {
            obligations,
            outcomes,
            counterexamples,
            contradictory: Vec::new(),
            undecided_consistency: Vec::new(),
            errored_consistency: Vec::new(),
            solver_ms: elapsed_ms,
            transcript,
            assessment: Assessment {
                class: FailureClass::UnsupportedFeature,
                verdict: Verdict::Unsupported,
                failed: Vec::new(),
                message: "cbmc checked zero non-unwinding assertions; refusing to report proved"
                    .into(),
            },
            vc: None,
        };
    }

    // Gate 3: Any non-unwinding failure is a real witnessed disproof.
    if !failed_props.is_empty() || exit_code == Some(10) {
        let msg = if failed_props.is_empty() {
            format!("cbmc reported verification failure (exit {exit_code:?})")
        } else {
            format!(
                "cbmc disproved {} property/properties: {}",
                failed_props.len(),
                failed_props.join(", ")
            )
        };
        return CheckResult {
            obligations,
            outcomes,
            counterexamples,
            contradictory: Vec::new(),
            undecided_consistency: Vec::new(),
            errored_consistency: Vec::new(),
            solver_ms: elapsed_ms,
            transcript,
            assessment: Assessment {
                class: FailureClass::SpecBug,
                verdict: Verdict::Disproved,
                failed: failed_props,
                message: msg,
            },
            vc: None,
        };
    }

    if !unknown_props.is_empty() {
        return CheckResult {
            obligations,
            outcomes,
            counterexamples,
            contradictory: Vec::new(),
            undecided_consistency: Vec::new(),
            errored_consistency: Vec::new(),
            solver_ms: elapsed_ms,
            transcript,
            assessment: Assessment {
                class: FailureClass::SolverIncompleteness,
                verdict: Verdict::Timeout,
                failed: unknown_props.clone(),
                message: format!(
                    "cbmc left {} property/properties undecided: {}",
                    unknown_props.len(),
                    unknown_props.join(", ")
                ),
            },
            vc: None,
        };
    }

    if exit_code == Some(0) && report.cprover_status.as_deref() == Some("success") {
        return CheckResult {
            obligations,
            outcomes,
            counterexamples: Vec::new(),
            contradictory: Vec::new(),
            undecided_consistency: Vec::new(),
            errored_consistency: Vec::new(),
            solver_ms: elapsed_ms,
            transcript,
            assessment: Assessment::proved(),
            vc: None,
        };
    }

    CheckResult {
        obligations,
        outcomes,
        counterexamples,
        contradictory: Vec::new(),
        undecided_consistency: Vec::new(),
        errored_consistency: Vec::new(),
        solver_ms: elapsed_ms,
        transcript,
        assessment: Assessment {
            class: FailureClass::UnsupportedFeature,
            verdict: Verdict::Unsupported,
            failed: Vec::new(),
            message: format!(
                "cbmc returned unexpected exit {exit_code:?} with cProverStatus {:?}",
                report.cprover_status
            ),
        },
        vc: None,
    }
}

/// Identify unwinding assertions from property id or description.
///
/// CBMC omits `sourceLocation.propertyClass` on `*.unwind.*` rows, so both the
/// property id and description must be checked.
pub fn is_unwinding_assertion(row: &CbmcPropertyResult) -> bool {
    row.property.contains(".unwind.")
        || row
            .description
            .to_ascii_lowercase()
            .contains("unwinding assertion")
}

/// Parse CBMC `--json-ui` stdout into structured results.
pub fn parse_cbmc_json(stdout: &[u8]) -> Result<CbmcJsonReport, String> {
    let value: Value =
        serde_json::from_slice(stdout).map_err(|e| format!("invalid JSON output: {e}"))?;
    let items = value
        .as_array()
        .ok_or_else(|| "cbmc --json-ui output is not a JSON array".to_string())?;
    let mut program = None;
    let mut cprover_status = None;
    let mut results = Vec::new();
    let mut error_messages = Vec::new();

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if let Some(p) = obj.get("program").and_then(Value::as_str) {
            program = Some(p.to_string());
        }
        if let Some(st) = obj.get("cProverStatus").and_then(Value::as_str) {
            cprover_status = Some(st.to_string());
        }
        if obj.get("messageType").and_then(Value::as_str) == Some("ERROR") {
            if let Some(text) = obj.get("messageText").and_then(Value::as_str) {
                error_messages.push(text.trim().to_string());
            }
        }
        if let Some(arr) = obj.get("result").and_then(Value::as_array) {
            for r in arr {
                let Some(ro) = r.as_object() else {
                    continue;
                };
                let property = ro
                    .get("property")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let description = ro
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let status = ro
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN")
                    .to_string();
                let loc = ro.get("sourceLocation").and_then(Value::as_object);
                let property_class = loc
                    .and_then(|l| l.get("propertyClass"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let file = loc
                    .and_then(|l| l.get("file"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let function = loc
                    .and_then(|l| l.get("function"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let line = loc
                    .and_then(|l| l.get("line"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let trace = ro
                    .get("trace")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                results.push(CbmcPropertyResult {
                    property,
                    description,
                    status,
                    property_class,
                    file,
                    function,
                    line,
                    trace,
                });
            }
        }
    }

    Ok(CbmcJsonReport {
        program,
        cprover_status,
        results,
        error_messages,
    })
}

/// Extract a witnessed counterexample from a failing CBMC property trace.
pub fn extract_counterexample(row: &CbmcPropertyResult, entry: &str) -> Counterexample {
    let mut values = BTreeMap::new();
    let mut fail_loc: Option<String> = match (&row.file, &row.line) {
        (Some(f), Some(l)) => Some(format!("{}:{l}", basename_display(f))),
        (Some(f), None) => Some(basename_display(f)),
        _ => None,
    };
    let mut fail_reason: Option<String> = if row.description.is_empty() {
        None
    } else {
        Some(row.description.clone())
    };

    for step in &row.trace {
        let Some(obj) = step.as_object() else {
            continue;
        };
        let step_type = obj.get("stepType").and_then(Value::as_str).unwrap_or("");
        match step_type {
            "assignment" => {
                let hidden = obj.get("hidden").and_then(Value::as_bool).unwrap_or(false);
                let Some(lhs) = obj.get("lhs").and_then(Value::as_str) else {
                    continue;
                };
                if hidden || lhs.starts_with("__CPROVER_") {
                    continue;
                }
                if let Some(val_str) = render_trace_value(obj.get("value")) {
                    values.insert(lhs.to_string(), val_str);
                }
            }
            "input" => {
                let Some(input_id) = obj.get("inputID").and_then(Value::as_str) else {
                    continue;
                };
                if input_id.starts_with("__CPROVER_") {
                    continue;
                }
                if let Some(first) = obj
                    .get("values")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                {
                    if let Some(val_str) = render_trace_value(Some(first)) {
                        values.entry(input_id.to_string()).or_insert(val_str);
                    }
                }
            }
            "failure" => {
                if let Some(r) = obj.get("reason").and_then(Value::as_str) {
                    if !r.is_empty() {
                        fail_reason = Some(r.to_string());
                    }
                }
                if let Some(loc) = obj.get("sourceLocation").and_then(Value::as_object) {
                    if let Some(f) = loc.get("file").and_then(Value::as_str) {
                        let base = basename_display(f);
                        fail_loc = match loc.get("line").and_then(Value::as_str) {
                            Some(l) => Some(format!("{base}:{l}")),
                            None => Some(base),
                        };
                    }
                }
            }
            _ => {}
        }
    }

    let method = match (fail_loc, fail_reason) {
        (Some(loc), Some(reason)) => format!("cbmc --json-ui trace at {loc} ({reason})"),
        (Some(loc), None) => format!("cbmc --json-ui trace at {loc}"),
        (None, Some(reason)) => format!("cbmc --json-ui trace ({reason})"),
        (None, None) => "cbmc --json-ui trace".to_string(),
    };

    Counterexample {
        obligation: row.property.clone(),
        class: FailureClass::SpecBug,
        values,
        function: row.function.clone().unwrap_or_else(|| entry.to_string()),
        method,
        witnessed: true,
    }
}

fn render_trace_value(val: Option<&Value>) -> Option<String> {
    let v = val?;
    if let Some(obj) = v.as_object() {
        if let Some(data) = obj.get("data").and_then(Value::as_str) {
            return Some(data.to_string());
        }
        return Some(v.to_string());
    }
    if let Some(s) = v.as_str() {
        return Some(s.to_string());
    }
    Some(v.to_string())
}

fn basename_display(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

fn join_cbmc_errors(report: &CbmcJsonReport, stderr_tail: &str) -> String {
    if !report.error_messages.is_empty() {
        return report.error_messages.join("; ");
    }
    let tail = stderr_tail.trim();
    if !tail.is_empty() {
        return tail.to_string();
    }
    "unknown error".to_string()
}

/// Normalize and validate a relative unit file path against traversal, host paths,
/// alternate data streams, trailing dots or spaces, and reserved device names.
pub fn normalize_and_validate_rel_path(path: &Path) -> Result<String, AdmitError> {
    let raw = path.to_string_lossy();
    if raw.contains('\0') {
        return Err(AdmitError::Malformed {
            message: "source path contains NUL byte".into(),
        });
    }
    if raw.trim().is_empty() {
        return Err(AdmitError::Malformed {
            message: "source path must be non-empty".into(),
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(AdmitError::Unsupported {
            message: format!("source path {raw:?} must be relative without drive prefix"),
        });
    }
    let norm = raw.replace('\\', "/");
    if norm.split('/').all(|s| s.is_empty() || s == ".") {
        return Err(AdmitError::Malformed {
            message: format!("source path {norm:?} resolves to empty path"),
        });
    }
    crate::backend::validate_portable_rel_path(&raw)
        .map_err(|message| AdmitError::Unsupported { message })
}

fn has_absolute_or_drive_prefix(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_c_translation_unit(path: &str) -> bool {
    path.rsplit('.')
        .next()
        .map(|ext| ext.eq_ignore_ascii_case("c"))
        .unwrap_or(false)
}

fn is_c_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn evaluate_coverage_report(report: &CbmcCoverageReport, entry: &str) -> VacuityOutcome {
    let total = report.total_goals.unwrap_or(report.goals.len());
    if total == 0 || report.goals.is_empty() {
        return VacuityOutcome::Vacuous(format!(
            "function {entry}: cbmc --cover assertion reported zero assertion/safety goals \
             (nothing reachable was verified)"
        ));
    }
    let unsatisfied: Vec<String> = report
        .goals
        .iter()
        .filter(|g| !g.status.eq_ignore_ascii_case("satisfied"))
        .map(|g| {
            if g.description.is_empty() {
                format!("{} ({})", g.goal, g.status)
            } else {
                format!("{} ({}: {})", g.goal, g.status, g.description)
            }
        })
        .collect();
    if !unsatisfied.is_empty() {
        return VacuityOutcome::Vacuous(format!(
            "function {entry}: {} of {total} assertion/safety goal(s) are unreachable under \
             assumptions/control flow: {}",
            unsatisfied.len(),
            unsatisfied.join(", ")
        ));
    }
    if let Some(covered) = report.goals_covered {
        if covered < total {
            return VacuityOutcome::Vacuous(format!(
                "function {entry}: only {covered} of {total} assertion/safety goals were covered"
            ));
        }
    }
    VacuityOutcome::Reachable
}

fn parse_cbmc_coverage_json(stdout: &[u8]) -> Result<CbmcCoverageReport, String> {
    let value: Value =
        serde_json::from_slice(stdout).map_err(|e| format!("invalid JSON output: {e}"))?;
    let items = value
        .as_array()
        .ok_or_else(|| "cbmc --cover --json-ui output is not a JSON array".to_string())?;
    let mut goals = Vec::new();
    let mut goals_covered = None;
    let mut total_goals = None;
    let mut error_messages = Vec::new();

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.get("messageType").and_then(Value::as_str) == Some("ERROR") {
            if let Some(text) = obj.get("messageText").and_then(Value::as_str) {
                error_messages.push(text.trim().to_string());
            }
        }
        if let Some(gc) = obj.get("goalsCovered").and_then(Value::as_u64) {
            goals_covered = usize::try_from(gc).ok();
        }
        if let Some(tg) = obj.get("totalGoals").and_then(Value::as_u64) {
            total_goals = usize::try_from(tg).ok();
        }
        if let Some(arr) = obj.get("goals").and_then(Value::as_array) {
            for g in arr {
                let Some(go) = g.as_object() else {
                    continue;
                };
                let goal = go
                    .get("goal")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let description = go
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let status = go
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                goals.push(CbmcCoverageGoal {
                    goal,
                    description,
                    status,
                });
            }
        }
    }

    Ok(CbmcCoverageReport {
        goals,
        goals_covered,
        total_goals,
        error_messages,
    })
}

/// Apply strict single-pass C phase-2 line splicing for exact backslash-newline
/// sequences only. Newly adjacent backslash-newline pairs created by splicing
/// are never re-spliced, matching standard C frontends. Backslash followed by
/// whitespace before a newline is rejected earlier in `normalize_c_source_for_scan`.
fn splice_continued_lines(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_c_number_start(bytes: &[u8], i: usize) -> bool {
    bytes[i].is_ascii_digit()
        || (bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
}

/// Consume a standard C preprocessing-number token without digit separators,
/// rejecting any single quote inside or immediately following the token so all
/// C frontends tokenize numeric literals identically.
fn scan_c_number(path: &str, bytes: &[u8], start: usize) -> Result<usize, AdmitError> {
    let mut i = if bytes[start] == b'.' {
        start + 2
    } else {
        start + 1
    };
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'e' | b'E' | b'p' | b'P') && matches!(bytes.get(i + 1), Some(b'+' | b'-')) {
            i += 2;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
            i += 1;
            continue;
        }
        if b == b'\'' {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "single quote inside or immediately following numeric token is not permitted in {path:?}"
                ),
            });
        }
        break;
    }
    Ok(i)
}

/// Non-failing numeric token consumer used by span helpers on admitted sources.
fn skip_c_number(bytes: &[u8], start: usize) -> usize {
    scan_c_number("", bytes, start).unwrap_or(bytes.len())
}

/// Consume a quoted string or character literal, failing closed on newlines or EOF.
fn scan_quoted_literal(
    path: &str,
    bytes: &[u8],
    start: usize,
    quote: u8,
) -> Result<usize, AdmitError> {
    let kind = if quote == b'"' { "string" } else { "character" };
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            return Err(AdmitError::Malformed {
                message: format!("unterminated {kind} literal in {path:?}"),
            });
        }
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() || matches!(bytes.get(i + 1), Some(b'\n' | b'\r')) {
                return Err(AdmitError::Malformed {
                    message: format!("unterminated escape sequence in {kind} literal in {path:?}"),
                });
            }
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(AdmitError::Malformed {
        message: format!("unterminated {kind} literal at EOF in {path:?}"),
    })
}

/// Skip a `/* ... */` block comment starting at `start` (pointing at `/`).
/// Returns `(end_index, has_newline)`, failing closed if unterminated.
fn skip_block_comment_checked(
    path: &str,
    bytes: &[u8],
    start: usize,
) -> Result<(usize, bool), AdmitError> {
    let mut i = start + 2;
    let mut has_newline = false;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\n' {
            has_newline = true;
        }
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return Ok((i + 2, has_newline));
        }
        i += 1;
    }
    Err(AdmitError::Malformed {
        message: format!("unterminated block comment in {path:?}"),
    })
}

/// Reject characters inside `#include` / `#include_next` / `#import` / `#embed`
/// header names that are undefined in standard C or can desync comment, quote,
/// or filesystem handling across C preprocessors and operating systems.
fn check_header_name_chars(file: &str, target: &str) -> Result<(), AdmitError> {
    if target.contains('\0') {
        return Err(AdmitError::Malformed {
            message: format!("header name {target:?} in {file:?} contains NUL byte"),
        });
    }
    if target.contains("/*") || target.contains("//") {
        return Err(AdmitError::Unsupported {
            message: format!(
                "header name {target:?} in {file:?} contains comment delimiter and is not permitted"
            ),
        });
    }
    for b in target.bytes() {
        if matches!(
            b,
            b'\'' | b'"' | b'\\' | b'*' | b'?' | b'<' | b'>' | b'|' | b'$' | b':'
        ) {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "header name {target:?} in {file:?} contains forbidden character {:?} and is not permitted",
                    b as char
                ),
            });
        }
        if b >= 0x80 {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "header name {target:?} in {file:?} contains non-ASCII byte 0x{b:02x} and is not permitted"
                ),
            });
        }
        if b < 0x20 || b == 0x7f {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "header name {target:?} in {file:?} contains control byte 0x{b:02x} and is not permitted"
                ),
            });
        }
    }
    for seg in target.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        crate::backend::validate_portable_component(seg).map_err(|msg| {
            AdmitError::Unsupported {
                message: format!("header name {target:?} in {file:?} is not permitted: {msg}"),
            }
        })?;
    }
    Ok(())
}

/// Skip horizontal whitespace and `/* ... */` block comments within a
/// preprocessor directive header, replacing each block comment with `' '`.
/// Returns `(next_index, hit_line_comment, saw_multiline_comment)`.
fn consume_directive_ws_and_comments(
    path: &str,
    bytes: &[u8],
    mut i: usize,
    out: &mut String,
) -> Result<(usize, bool, bool), AdmitError> {
    let mut saw_nl = false;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c') {
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let (end, has_nl) = skip_block_comment_checked(path, bytes, i)?;
            saw_nl |= has_nl;
            out.push(' ');
            i = end;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            return Ok((i, true, saw_nl));
        }
        break;
    }
    Ok((i, false, saw_nl))
}

/// Strip C `//` line comments and `/* ... */` block comments (replacing block
/// comments with a single space) while respecting header-name tokens after
/// include-family directives as well as string, character, and numeric literals.
/// Fails closed on hostile header-name characters, preprocessor directive
/// markers immediately following multiline block comments on non-empty lines,
/// digit separators / numeric-quote juxtapositions, unterminated literals or
/// block comments, `$`, and non-ASCII bytes outside comments and literals.
fn strip_c_comments(path: &str, text: &str) -> Result<String, AdmitError> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut at_line_start = true;
    let mut after_multiline_comment = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            out.push('\n');
            at_line_start = true;
            after_multiline_comment = false;
            i += 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\x0b' | b'\x0c') {
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let (end, has_nl) = skip_block_comment_checked(path, bytes, i)?;
            out.push(' ');
            if has_nl && !at_line_start {
                after_multiline_comment = true;
            }
            i = end;
            continue;
        }
        // Leave token-pasting operators untouched so `scan_includes` rejects them directly.
        if b == b'#' && bytes.get(i + 1) == Some(&b'#') {
            out.push_str("##");
            at_line_start = false;
            after_multiline_comment = false;
            i += 2;
            continue;
        }
        if b == b'%'
            && bytes.get(i + 1) == Some(&b':')
            && bytes.get(i + 2) == Some(&b'%')
            && bytes.get(i + 3) == Some(&b':')
        {
            out.push_str("%:%:");
            at_line_start = false;
            after_multiline_comment = false;
            i += 4;
            continue;
        }
        let directive_len = if b == b'#' {
            Some(1usize)
        } else if b == b'%' && bytes.get(i + 1) == Some(&b':') {
            Some(2usize)
        } else {
            None
        };
        if let Some(dlen) = directive_len {
            if !at_line_start && after_multiline_comment {
                return Err(AdmitError::Unsupported {
                    message: format!(
                        "preprocessor directive marker after multiline block comment on non-empty line is not permitted in {path:?}"
                    ),
                });
            }
            if at_line_start {
                out.push_str(&text[i..i + dlen]);
                i += dlen;
                at_line_start = false;
                after_multiline_comment = false;
                let (next_i, hit_line_comment, saw_nl) =
                    consume_directive_ws_and_comments(path, bytes, i, &mut out)?;
                i = next_i;
                if hit_line_comment {
                    continue;
                }
                let kw_start = i;
                if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                    i += 1;
                    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                    {
                        i += 1;
                    }
                }
                let kw = &text[kw_start..i];
                out.push_str(kw);
                if kw.is_empty() && saw_nl {
                    after_multiline_comment = true;
                }
                if matches!(kw, "include" | "include_next" | "import" | "embed") {
                    let (after_ws, hit_line_comment, _) =
                        consume_directive_ws_and_comments(path, bytes, i, &mut out)?;
                    i = after_ws;
                    if hit_line_comment {
                        continue;
                    }
                    if i < bytes.len() && (bytes[i] == b'<' || bytes[i] == b'"') {
                        let open = bytes[i];
                        let close = if open == b'<' { b'>' } else { b'"' };
                        let target_start = i + 1;
                        let mut j = target_start;
                        while j < bytes.len()
                            && bytes[j] != close
                            && bytes[j] != b'\n'
                            && bytes[j] != b'\r'
                        {
                            j += 1;
                        }
                        if j >= bytes.len() || bytes[j] != close {
                            return Err(AdmitError::Malformed {
                                message: format!("unterminated #{kw} header name in {path:?}"),
                            });
                        }
                        let target = &text[target_start..j];
                        check_header_name_chars(path, target)?;
                        out.push(open as char);
                        out.push_str(target);
                        out.push(close as char);
                        i = j + 1;
                    }
                }
                continue;
            }
            out.push_str(&text[i..i + dlen]);
            after_multiline_comment = false;
            i += dlen;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            at_line_start = false;
            after_multiline_comment = false;
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push_str(&text[start..i]);
            continue;
        }
        if is_c_number_start(bytes, i) {
            at_line_start = false;
            after_multiline_comment = false;
            let end = scan_c_number(path, bytes, i)?;
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if b == b'"' || b == b'\'' {
            at_line_start = false;
            after_multiline_comment = false;
            let end = scan_quoted_literal(path, bytes, i, b)?;
            out.push_str(&text[i..end]);
            i = end;
            continue;
        }
        if b == b'$' {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "character '$' outside comments and literals is not permitted in {path:?}"
                ),
            });
        }
        if b >= 0x80 {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "non-ASCII character outside comments and literals is not permitted in {path:?}"
                ),
            });
        }
        at_line_start = false;
        after_multiline_comment = false;
        out.push(b as char);
        i += 1;
    }
    Ok(out)
}

const ISO_TRIGRAPHS: &[&str] = &[
    "??=", "??/", "??'", "??(", "??)", "??!", "??<", "??>", "??-",
];

const BANNED_MACRO_TARGETS: &[&str] = &[
    "NDEBUG",
    "assert",
    "_wassert",
    "__assert_fail",
    "__assert_rtn",
    "__assert",
    "_assert",
    "__assert_func",
    "__assert2",
    "__assert_c99",
    "__assert_perror_fail",
    "static_assert",
    "_Static_assert",
    "__CPROVER__",
    "__CPROVER",
    "__CPROVER_VERSION__",
    "CPROVER",
    "__CBMC__",
    "__CBMC_VERSION__",
    "__WORDSIZE",
    "__PTRDIFF_TYPE__",
];

/// C language keywords that may not be redefined or undefined via preprocessor directives.
const C_KEYWORDS: &[&str] = &[
    "auto",
    "break",
    "case",
    "char",
    "const",
    "continue",
    "default",
    "do",
    "double",
    "else",
    "enum",
    "extern",
    "float",
    "for",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "register",
    "restrict",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "struct",
    "switch",
    "typedef",
    "union",
    "unsigned",
    "void",
    "volatile",
    "while",
    "bool",
    "true",
    "false",
    "nullptr",
    "alignas",
    "alignof",
    "constexpr",
    "static_assert",
    "thread_local",
    "typeof",
    "typeof_unqual",
    "_Alignas",
    "_Alignof",
    "_Atomic",
    "_BitInt",
    "_Bool",
    "_Complex",
    "_Decimal32",
    "_Decimal64",
    "_Decimal128",
    "_Generic",
    "_Imaginary",
    "_Noreturn",
    "_Static_assert",
    "_Thread_local",
];

fn is_reserved_c_macro_name(name: &str) -> bool {
    if name.starts_with("__") {
        return true;
    }
    let b = name.as_bytes();
    b.len() >= 2 && b[0] == b'_' && b[1].is_ascii_uppercase()
}

/// Standard C, POSIX, libc, and platform runtime headers that unit files may never shadow.
const RESERVED_C_HEADERS: &[&str] = &[
    // Standard C library headers (plus cassert).
    "assert.h",
    "cassert",
    "complex.h",
    "ctype.h",
    "errno.h",
    "fenv.h",
    "float.h",
    "inttypes.h",
    "iso646.h",
    "limits.h",
    "locale.h",
    "math.h",
    "setjmp.h",
    "signal.h",
    "stdalign.h",
    "stdarg.h",
    "stdatomic.h",
    "stdbit.h",
    "stdbool.h",
    "stdckdint.h",
    "stddef.h",
    "stdint.h",
    "stdio.h",
    "stdlib.h",
    "stdnoreturn.h",
    "string.h",
    "tgmath.h",
    "threads.h",
    "time.h",
    "uchar.h",
    "wchar.h",
    "wctype.h",
    // POSIX and common libc pre-included headers.
    "unistd.h",
    "fcntl.h",
    "pthread.h",
    "strings.h",
    "malloc.h",
    "alloca.h",
    "dlfcn.h",
    "dirent.h",
    "poll.h",
    "sched.h",
    "semaphore.h",
    "termios.h",
    "utime.h",
    "features.h",
    "features-time64.h",
    "stdc-predef.h",
    "cdefs.h",
    "wordsize.h",
    "stubs.h",
    "stubs-32.h",
    "stubs-64.h",
    "long-double.h",
    "timesize.h",
    "alltypes.h",
    "endian.h",
    "getopt.h",
    "err.h",
    "sysexits.h",
    "paths.h",
    "search.h",
    "fnmatch.h",
    "glob.h",
    "regex.h",
    "iconv.h",
    "langinfo.h",
    "nl_types.h",
    "syslog.h",
    "pwd.h",
    "grp.h",
    "netdb.h",
    "libgen.h",
    "ftw.h",
    "spawn.h",
    "ucontext.h",
    "cpio.h",
    "tar.h",
    "fmtmsg.h",
    "monetary.h",
    "stropts.h",
    "ulimit.h",
    "utmpx.h",
    "wordexp.h",
    // MSVC UCRT, VCRuntime, and Windows SDK internal basenames.
    "sal.h",
    "concurrencysal.h",
    "sourceannotations.h",
    "vadefs.h",
    "xkeycheck.h",
    "use_ansi.h",
    "setjmpex.h",
    "windows.h",
    "windef.h",
    "winnt.h",
    "winbase.h",
    "basetsd.h",
    "specstrings.h",
    "widemath.h",
    "eh.h",
    "process.h",
    "io.h",
    "direct.h",
    "dos.h",
    "conio.h",
    "share.h",
    "tchar.h",
    "mbctype.h",
    "mbstring.h",
    "new.h",
    "memory.h",
    "excpt.h",
    "stdexcpt.h",
    "crtdbg.h",
    "fpieee.h",
    "rtcapi.h",
    "isa_availability.h",
    "ehdata.h",
    "ehdata_forceinclude.h",
    "ehdata_values.h",
    "ehdata4.h",
    "ehdata4_export.h",
    "vccorlib.h",
];

/// Lowercased basename prefixes reserved for CRT, SDK, and compiler intrinsic headers.
const RESERVED_C_HEADER_PREFIXES: &[&str] = &[
    "corecrt",
    "vcruntime",
    "crtdefs",
    "crtversion",
    "winapi",
    "winpackage",
    "yvals",
    "intrin",
    "immintrin",
    "xmmintrin",
    "emmintrin",
    "pmmintrin",
    "tmmintrin",
    "smmintrin",
    "nmmintrin",
    "wmmintrin",
    "zmmintrin",
    "ammintrin",
    "mmintrin",
    "mm3dnow",
    "arm_neon",
    "arm64_neon",
    "arm64intr",
    "softintrin",
    "avx",
    "bmi",
    "x86intrin",
    "ia32intrin",
];

/// Top-level subdirectories reserved for system and SDK include hierarchies.
const RESERVED_C_SYSTEM_SUBDIRS: &[&str] = &[
    "sys",
    "bits",
    "gnu",
    "asm",
    "asm-generic",
    "linux",
    "mach",
    "machine",
    "codeanalysis",
    "arpa",
    "netinet",
    "net",
    "rpc",
    "security",
    "ucrt",
    "vcruntime",
    "crt",
    "winrt",
    "shared",
    "um",
];

const UNCONDITIONALLY_BANNED_SYMBOL_NAMES: &[&str] = &["assert", "static_assert", "_Static_assert"];

const CRT_ASSERT_HELPER_NAMES: &[&str] = &[
    "_wassert",
    "__assert_fail",
    "__assert_rtn",
    "__assert",
    "_assert",
    "__assert_func",
    "__assert2",
    "__assert_c99",
    "__assert_perror_fail",
];

fn check_reserved_header_name(rel: &str) -> Result<(), String> {
    if rel.contains('/') {
        if let Some(first) = rel.split('/').next() {
            let first_lower = first.to_ascii_lowercase();
            if RESERVED_C_SYSTEM_SUBDIRS.contains(&first_lower.as_str()) {
                return Err(format!(
                    "source file {rel:?} uses reserved system header directory {first_lower:?} and is refused"
                ));
            }
        }
    }
    let base = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if RESERVED_C_HEADERS.contains(&base.as_str()) {
        return Err(format!(
            "source file {rel:?} shadows reserved C standard/CRT header {base:?} and is refused"
        ));
    }
    if let Some(pfx) = RESERVED_C_HEADER_PREFIXES
        .iter()
        .find(|p| base.starts_with(**p))
    {
        return Err(format!(
            "source file {rel:?} matches reserved C runtime/intrinsic header prefix {pfx:?} and is refused"
        ));
    }
    Ok(())
}

fn reject_angle_local_collisions(
    unit_paths_lower: &BTreeSet<String>,
    per_file_angle_targets: &[(String, Vec<String>)],
) -> Result<(), AdmitError> {
    for (file, targets) in per_file_angle_targets {
        for target in targets {
            if unit_paths_lower.contains(target) {
                return Err(AdmitError::Unsupported {
                    message: format!(
                        "angle-bracket #include <{target}> in {file:?} must not target unit-local file {target:?}; use quoted #include \"{target}\" instead"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn strip_link_suffix(name: &str) -> &str {
    if let Some((prefix, suffix)) = name.rsplit_once("$link") {
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            return prefix;
        }
    }
    name
}

fn matches_any_symbol_name(
    base_name: &str,
    full_name: &str,
    scoped_tail: &str,
    names: &[&str],
) -> bool {
    [base_name, full_name, scoped_tail]
        .iter()
        .any(|s| names.contains(&strip_link_suffix(s)))
}

fn is_cprover_symbol_name(base_name: &str, full_name: &str, scoped_tail: &str) -> bool {
    [base_name, full_name, scoped_tail]
        .iter()
        .any(|s| strip_link_suffix(s).starts_with("__CPROVER_"))
}

fn is_cbmc_builtin_location(loc_file: &str) -> bool {
    loc_file.is_empty()
        || loc_file == "<built-in-additions>"
        || loc_file == "<builtin-architecture-strings>"
        || loc_file.starts_with("<builtin-library-")
}

fn normalize_loc_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    let mut parts = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if s.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    }
}

fn is_unit_symbol_location(
    loc_file: &str,
    scratch_dir: &Path,
    unit_set: &BTreeSet<String>,
) -> bool {
    if loc_file.is_empty() || loc_file.starts_with('<') {
        return false;
    }
    let norm = normalize_loc_path(loc_file);
    let norm_lower = norm.to_ascii_lowercase();
    if unit_set.contains(&norm_lower) {
        return true;
    }
    let loc_path = Path::new(loc_file);
    if loc_path.is_absolute() {
        let scratch_norm = normalize_loc_path(&scratch_dir.to_string_lossy()).to_ascii_lowercase();
        let scratch_prefix = if scratch_norm.ends_with('/') {
            scratch_norm.clone()
        } else {
            format!("{scratch_norm}/")
        };
        if norm_lower.starts_with(&scratch_prefix) {
            return true;
        }
        if let (Ok(canon_loc), Ok(canon_scratch)) = (
            std::fs::canonicalize(loc_path),
            std::fs::canonicalize(scratch_dir),
        ) {
            if canon_loc.starts_with(&canon_scratch) {
                return true;
            }
        }
    }
    false
}

fn check_symbol_table_json(
    stdout: &[u8],
    exit_code: Option<i32>,
    stderr_tail: &str,
    scratch_dir: &Path,
    unit_files: &[(PathBuf, Vec<u8>)],
) -> Result<(), SymbolTableError> {
    let value: Value = serde_json::from_slice(stdout).map_err(|e| {
        let tail = stderr_tail.trim();
        let detail = if tail.is_empty() {
            format!("invalid JSON output: {e}")
        } else {
            format!("invalid JSON output: {e}; stderr tail: {tail}")
        };
        SymbolTableError::Rejected(format!(
            "cbmc symbol-table check failed to produce valid JSON (exit {exit_code:?}): {detail}"
        ))
    })?;
    let items = value.as_array().ok_or_else(|| {
        SymbolTableError::Rejected("cbmc --show-symbol-table output is not a JSON array".into())
    })?;

    let mut error_messages = Vec::new();
    let mut symbol_table = None;
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj.get("messageType").and_then(Value::as_str) == Some("ERROR") {
            if let Some(text) = obj.get("messageText").and_then(Value::as_str) {
                error_messages.push(text.trim().to_string());
            }
        }
        if let Some(st) = obj.get("symbolTable").and_then(Value::as_object) {
            symbol_table = Some(st);
        }
    }

    if exit_code == Some(6) || exit_code != Some(0) || symbol_table.is_none() {
        let errs = if !error_messages.is_empty() {
            error_messages.join("; ")
        } else {
            let tail = stderr_tail.trim();
            if tail.is_empty() {
                "missing symbolTable".to_string()
            } else {
                tail.to_string()
            }
        };
        return Err(SymbolTableError::Rejected(format!(
            "cbmc symbol-table check failed (exit {exit_code:?}): {errs}"
        )));
    }

    let unit_set: BTreeSet<String> = unit_files
        .iter()
        .filter_map(|(p, _)| normalize_and_validate_rel_path(p).ok())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let table = symbol_table.unwrap();
    for (_key, sym) in table {
        let Some(sym_obj) = sym.as_object() else {
            continue;
        };
        let loc_file = sym_obj
            .get("location")
            .and_then(|l| l.get("file"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let in_unit = is_unit_symbol_location(loc_file, scratch_dir, &unit_set);
        let base_name = sym_obj
            .get("baseName")
            .and_then(Value::as_str)
            .unwrap_or("");
        let full_name = sym_obj.get("name").and_then(Value::as_str).unwrap_or("");
        let scoped_tail = full_name.rsplit("::").next().unwrap_or(full_name);
        let offender = if !base_name.is_empty() {
            base_name
        } else {
            full_name
        };

        // Real standard <assert.h> defines `assert` only as a macro, never as a symbol.
        if matches_any_symbol_name(
            base_name,
            full_name,
            scoped_tail,
            UNCONDITIONALLY_BANNED_SYMBOL_NAMES,
        ) {
            return Err(SymbolTableError::Rejected(format!(
                "post-preprocessing symbol `{offender}` (file {loc_file:?}) is forbidden (cannot shadow assertions)"
            )));
        }

        // CRT assertion helpers must remain declaration-only prototypes outside unit files.
        if matches_any_symbol_name(base_name, full_name, scoped_tail, CRT_ASSERT_HELPER_NAMES) {
            if in_unit {
                return Err(SymbolTableError::Rejected(format!(
                    "post-preprocessing assertion helper `{offender}` defined in unit file {loc_file:?} is forbidden"
                )));
            }
            let value_id = sym_obj
                .get("value")
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str);
            if value_id != Some("nil") {
                return Err(SymbolTableError::Rejected(format!(
                    "post-preprocessing assertion helper `{offender}` (file {loc_file:?}) must be a declaration only (value.id={value_id:?}, expected \"nil\")"
                )));
            }
            let type_id = sym_obj
                .get("type")
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str);
            if type_id != Some("code") {
                return Err(SymbolTableError::Rejected(format!(
                    "post-preprocessing assertion helper `{offender}` (file {loc_file:?}) must have function type (type.id={type_id:?}, expected \"code\")"
                )));
            }
        }

        // CBMC built-in symbols are permitted only from CBMC internal built-in sources.
        if is_cprover_symbol_name(base_name, full_name, scoped_tail)
            && !is_cbmc_builtin_location(loc_file)
        {
            return Err(SymbolTableError::Rejected(format!(
                "post-preprocessing symbol `{offender}` (file {loc_file:?}) is forbidden (cannot shadow CBMC built-ins)"
            )));
        }
    }
    Ok(())
}

const BANNED_C_IDENTS: &[&str] = &[
    "_Pragma",
    "__pragma",
    "asm",
    "__asm",
    "__asm__",
    "__CPROVER__",
    "__CPROVER",
    "__CPROVER_VERSION__",
    "CPROVER",
    "__CBMC__",
    "__CBMC_VERSION__",
    "CBMC",
    "__WORDSIZE",
    "__PTRDIFF_TYPE__",
    "__SIZE_TYPE__",
    "__INTPTR_TYPE__",
    "__UINTPTR_TYPE__",
    "__WCHAR_TYPE__",
    "__WINT_TYPE__",
    "__INTMAX_TYPE__",
    "__UINTMAX_TYPE__",
    "__SIG_ATOMIC_TYPE__",
    "__CHAR16_TYPE__",
    "__CHAR32_TYPE__",
    "_M_X64",
    "_M_AMD64",
    "_M_IX86",
    "_M_ARM64",
    "_M_ARM",
    "_M_PPC",
    "_M_ARM64EC",
    "_M_IA64",
    "__x86_64__",
    "__amd64__",
    "__i386__",
    "__aarch64__",
    "__arm__",
    "__has_include",
    "__has_include_next",
    "__has_embed",
    "__has_c_attribute",
    "__has_attribute",
    "__has_builtin",
    "__FILE__",
    "__BASE_FILE__",
    "_wassert",
    "__assert_fail",
    "__assert_rtn",
    "__assert",
    "_assert",
    "__assert_func",
    "__assert2",
    "__assert_c99",
    "__assert_perror_fail",
];

fn normalize_line_endings(text: &str) -> String {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    stripped.replace("\r\n", "\n").replace('\r', "\n")
}

/// Apply strict C phase-1 normalization prior to preprocessing scans:
/// strip one leading UTF-8 BOM, reject embedded BOMs, reject bare CR and
/// unexpected ASCII control bytes (including DEL), normalize CRLF to LF,
/// reject ISO C trigraph sequences, and reject backslash-whitespace-newline
/// sequences that compilers interpret inconsistently.
fn normalize_c_source_for_scan(path: &str, text: &str) -> Result<String, AdmitError> {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    if stripped.contains('\u{feff}') {
        return Err(AdmitError::Malformed {
            message: format!("embedded UTF-8 BOM is not permitted in {path:?}"),
        });
    }
    let raw = stripped.as_bytes();
    let mut normalized = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let b = raw[i];
        if b == b'\r' {
            if raw.get(i + 1) != Some(&b'\n') {
                return Err(AdmitError::Unsupported {
                    message: format!("bare carriage return '\\r' is not permitted in {path:?}"),
                });
            }
            normalized.push('\n');
            i += 2;
            continue;
        }
        if (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7f {
            return Err(AdmitError::Unsupported {
                message: format!("control byte 0x{b:02x} is not permitted in {path:?}"),
            });
        }
        let ch = stripped[i..].chars().next().unwrap();
        normalized.push(ch);
        i += ch.len_utf8();
    }
    for tri in ISO_TRIGRAPHS {
        if normalized.contains(tri) {
            return Err(AdmitError::Unsupported {
                message: format!("ISO C trigraph sequence {tri:?} is not permitted in {path:?}"),
            });
        }
    }
    let nbytes = normalized.as_bytes();
    let mut k = 0usize;
    while k < nbytes.len() {
        if nbytes[k] == b'\\' {
            let mut j = k + 1;
            while j < nbytes.len() && matches!(nbytes[j], b' ' | b'\t' | b'\x0b' | b'\x0c') {
                j += 1;
            }
            if j > k + 1 && nbytes.get(j) == Some(&b'\n') {
                return Err(AdmitError::Unsupported {
                    message: format!(
                        "backslash followed by whitespace before newline is not permitted in {path:?}"
                    ),
                });
            }
        }
        k += 1;
    }
    Ok(normalized)
}

/// Scan C source/header text for include directives containing traversal,
/// absolute/drive host paths, `~`, NUL bytes, or macro-computed targets, as well
/// as unsafe `#pragma`, `#embed`, token-pasting operators, universal character
/// names, assertion-redefinition macros/functions, and verification-only
/// preprocessor conditionals.
///
/// Applies phase-1 BOM/CR/trigraph normalization, phase-2 line splicing, and
/// phase-3 comment stripping first, and recognizes both `#` and digraph `%:` as
/// well as `include`, `include_next`, `import`, `embed`, `pragma`, `define`,
/// and `undef`.
pub fn scan_includes(path: &str, text: &str) -> Result<(), AdmitError> {
    scan_includes_with_angle_targets(path, text).map(|_| ())
}

fn scan_includes_with_angle_targets(path: &str, text: &str) -> Result<Vec<String>, AdmitError> {
    let phase1 = normalize_c_source_for_scan(path, text)?;
    let spliced = splice_continued_lines(&phase1);
    let cleaned = strip_c_comments(path, &spliced)?;
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    let mut at_line_start = true;
    let mut angle_targets = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            at_line_start = true;
            i += 1;
            continue;
        }
        if at_line_start && (b == b' ' || b == b'\t' || b == b'\r' || b == b'\x0b' || b == b'\x0c')
        {
            i += 1;
            continue;
        }
        // Reject token-pasting operators outside comments/literals (including line-leading positions).
        if b == b'#' && bytes.get(i + 1) == Some(&b'#') {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "preprocessor token-pasting operator '##' is not permitted in {path:?}"
                ),
            });
        }
        if b == b'%'
            && bytes.get(i + 1) == Some(&b':')
            && bytes.get(i + 2) == Some(&b'%')
            && bytes.get(i + 3) == Some(&b':')
        {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "preprocessor token-pasting digraph '%:%:' is not permitted in {path:?}"
                ),
            });
        }
        if b == b'\\'
            && matches!(bytes.get(i + 1), Some(b'u' | b'U'))
            && matches!(bytes.get(i + 2), Some(c) if c.is_ascii_hexdigit() || *c == b'{')
        {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "universal character name '\\{}' is not permitted in {path:?}",
                    bytes[i + 1] as char
                ),
            });
        }
        let directive_len = if at_line_start && b == b'#' {
            Some(1usize)
        } else if at_line_start && b == b'%' && bytes.get(i + 1) == Some(&b':') {
            Some(2usize)
        } else {
            None
        };
        if let Some(dlen) = directive_len {
            at_line_start = false;
            i += dlen;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c') {
                i += 1;
            }
            let kw_start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let kw = &cleaned[kw_start..i];
            if matches!(kw, "include" | "include_next" | "import") {
                while i < bytes.len()
                    && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c')
                {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'<') {
                    let open = bytes[i];
                    let close = if open == b'"' { b'"' } else { b'>' };
                    let start = i + 1;
                    i = start;
                    while i < bytes.len() && bytes[i] != close && bytes[i] != b'\n' {
                        i += 1;
                    }
                    if i >= bytes.len() || bytes[i] != close {
                        return Err(AdmitError::Malformed {
                            message: format!("unterminated #{kw} directive in {path:?}"),
                        });
                    }
                    let inc = &cleaned[start..i];
                    validate_include_target(path, inc)?;
                    if open == b'<' {
                        let norm_target = crate::backend::validate_portable_rel_path(inc)
                            .map_err(|message| AdmitError::Unsupported { message })?;
                        angle_targets.push(norm_target.to_ascii_lowercase());
                    }
                    i += 1;
                    while i < bytes.len()
                        && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c')
                    {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] != b'\n' {
                        return Err(AdmitError::Unsupported {
                            message: format!(
                                "trailing tokens after #{kw} directive are not permitted in {path:?}"
                            ),
                        });
                    }
                } else {
                    return Err(AdmitError::Unsupported {
                        message: format!(
                            "computed/macro #{kw} directive is not permitted in {path:?}"
                        ),
                    });
                }
            } else if kw == "embed" {
                return Err(AdmitError::Unsupported {
                    message: format!("#embed directive is not permitted in {path:?}"),
                });
            } else if kw == "pragma" {
                return Err(AdmitError::Unsupported {
                    message: format!("#pragma directive is not permitted in {path:?}"),
                });
            } else if kw == "line" {
                return Err(AdmitError::Unsupported {
                    message: format!("#line directive is not permitted in {path:?}"),
                });
            } else if !kw.is_empty() && kw.as_bytes()[0].is_ascii_digit() {
                return Err(AdmitError::Unsupported {
                    message: format!(
                        "numeric linemarker directive '# {kw}' is not permitted in {path:?}"
                    ),
                });
            } else if kw == "define" || kw == "undef" {
                while i < bytes.len()
                    && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c')
                {
                    i += 1;
                }
                let name_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let macro_name = &cleaned[name_start..i];
                if BANNED_MACRO_TARGETS.contains(&macro_name)
                    || BANNED_C_IDENTS.contains(&macro_name)
                    || C_KEYWORDS.contains(&macro_name)
                    || is_reserved_c_macro_name(macro_name)
                {
                    return Err(AdmitError::Unsupported {
                        message: format!("#{kw} {macro_name} is not permitted in {path:?}"),
                    });
                }
            }
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            at_line_start = false;
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let ident = &cleaned[start..i];
            if BANNED_C_IDENTS.contains(&ident) {
                return Err(AdmitError::Unsupported {
                    message: format!("identifier `{ident}` is not permitted in {path:?}"),
                });
            }
            continue;
        }
        if is_c_number_start(bytes, i) {
            at_line_start = false;
            i = scan_c_number(path, bytes, i)?;
            continue;
        }
        if b == b'"' || b == b'\'' {
            at_line_start = false;
            i = scan_quoted_literal(path, bytes, i, b)?;
            continue;
        }
        if b == b'$' {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "character '$' outside comments and literals is not permitted in {path:?}"
                ),
            });
        }
        if b >= 0x80 {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "non-ASCII character outside comments and literals is not permitted in {path:?}"
                ),
            });
        }
        if matches!(
            (b, bytes.get(i + 1)),
            (b'<', Some(b'%' | b':')) | (b'%', Some(b'>')) | (b':', Some(b'>'))
        ) {
            let dig = &cleaned[i..i + 2];
            return Err(AdmitError::Unsupported {
                message: format!("ISO C digraph {dig:?} is not permitted in {path:?}"),
            });
        }
        at_line_start = false;
        i += 1;
    }
    reject_banned_function_defs(path, &cleaned)?;
    Ok(angle_targets)
}

fn is_banned_function_def(name: &str) -> bool {
    name == "assert"
        || name == "static_assert"
        || name == "_Static_assert"
        || BANNED_C_IDENTS.contains(&name)
        || name.starts_with("__CPROVER_")
}

fn reject_banned_function_defs(path: &str, cleaned: &str) -> Result<(), AdmitError> {
    for name in list_top_level_functions(cleaned) {
        if is_banned_function_def(&name) {
            return Err(AdmitError::Unsupported {
                message: format!(
                    "function definition `{name}` is not permitted in {path:?} (cannot shadow assertions or CBMC built-ins)"
                ),
            });
        }
    }
    Ok(())
}

fn validate_include_target(file: &str, inc: &str) -> Result<(), AdmitError> {
    if inc.is_empty() || inc.contains('\0') {
        return Err(AdmitError::Malformed {
            message: format!("invalid #include target {inc:?} in {file:?}"),
        });
    }
    check_header_name_chars(file, inc)?;
    if inc.contains('~') {
        return Err(AdmitError::Unsupported {
            message: format!(
                "#include {inc:?} in {file:?} contains home-directory marker '~' and is refused"
            ),
        });
    }
    if has_absolute_or_drive_prefix(inc) {
        return Err(AdmitError::Unsupported {
            message: format!(
                "#include {inc:?} in {file:?} references an absolute host path and is refused"
            ),
        });
    }
    if inc.contains("..") {
        return Err(AdmitError::Unsupported {
            message: format!(
                "#include {inc:?} in {file:?} contains parent traversal '..' and is refused"
            ),
        });
    }
    let mut parts = 0usize;
    for seg in inc.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        crate::backend::validate_portable_component(seg).map_err(|msg| {
            AdmitError::Unsupported {
                message: format!("#include {inc:?} in {file:?} is not permitted: {msg}"),
            }
        })?;
        parts += 1;
    }
    if parts == 0 {
        return Err(AdmitError::Malformed {
            message: format!("invalid #include target {inc:?} in {file:?}"),
        });
    }
    Ok(())
}

fn inject_vacuity_probe_in_files(
    files: &[(PathBuf, Vec<u8>)],
    entry: &str,
) -> Result<(String, String), String> {
    for (path, bytes) in files {
        let rel = normalize_and_validate_rel_path(path).map_err(|e| e.to_string())?;
        if !is_c_translation_unit(&rel) {
            continue;
        }
        let text = String::from_utf8(bytes.clone())
            .map_err(|e| format!("cannot decode {rel:?} as UTF-8: {e}"))?;
        if find_function_body_span(&text, entry).is_some() {
            let rewritten = inject_vacuity_probe(&text, entry)?;
            return Ok((rel, rewritten));
        }
    }
    Err(format!(
        "entry function {entry:?} was not found in any .c file for vacuity probing"
    ))
}

/// Inject `__CPROVER_assert(0, "polymorph_vacuity_probe");` into `entry`
/// immediately after leading `__CPROVER_assume(...);` statements.
pub fn inject_vacuity_probe(source: &str, entry: &str) -> Result<String, String> {
    let normalized = normalize_line_endings(source);
    let body_open = find_function_body_span(&normalized, entry)
        .ok_or_else(|| format!("entry function {entry:?} definition not found"))?;
    let mut insert_at = body_open + 1;
    let bytes = normalized.as_bytes();
    loop {
        let ws_end = skip_ws_and_comments(bytes, insert_at);
        if bytes[ws_end..].starts_with(b"__CPROVER_assume") {
            let after_kw = ws_end + "__CPROVER_assume".len();
            if after_kw < bytes.len()
                && (bytes[after_kw].is_ascii_alphanumeric() || bytes[after_kw] == b'_')
            {
                break;
            }
            let paren_start = skip_ws_and_comments(bytes, after_kw);
            if paren_start >= bytes.len() || bytes[paren_start] != b'(' {
                break;
            }
            let Some(paren_end) = find_matching_delim(bytes, paren_start, b'(', b')') else {
                break;
            };
            let semi = skip_ws_and_comments(bytes, paren_end + 1);
            if semi < bytes.len() && bytes[semi] == b';' {
                insert_at = semi + 1;
                continue;
            }
        }
        break;
    }

    let probe = format!("\n    __CPROVER_assert(0, \"{VACUITY_PROBE_NAME}\");\n");
    let mut out = String::with_capacity(normalized.len() + probe.len());
    out.push_str(&normalized[..insert_at]);
    out.push_str(&probe);
    out.push_str(&normalized[insert_at..]);
    Ok(out)
}

fn infer_entry_function(c_files: &[(String, String)]) -> Option<String> {
    let mut last: Option<String> = None;
    for (_, src) in c_files {
        for name in list_top_level_functions(src) {
            if name == "main" {
                return Some(name);
            }
            last = Some(name);
        }
    }
    last
}

fn list_top_level_functions(source: &str) -> Vec<String> {
    let normalized = normalize_line_endings(source);
    let source = normalized.as_str();
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut prev_ident: Option<String> = None;

    while i < bytes.len() {
        let next = skip_ws_and_comments(bytes, i);
        if next >= bytes.len() {
            break;
        }
        i = next;
        let b = bytes[i];
        if b == b'#' {
            i = skip_preprocessor_directive(bytes, i);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if depth == 0 {
                let ident = &source[start..i];
                if !is_c_control_keyword(ident) {
                    prev_ident = Some(ident.to_string());
                } else {
                    prev_ident = None;
                }
            }
            continue;
        }
        if is_c_number_start(bytes, i) {
            i = skip_c_number(bytes, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = skip_quoted_literal(bytes, i, b);
            continue;
        }
        if b == b'{' {
            depth += 1;
            prev_ident = None;
            i += 1;
            continue;
        }
        if b == b'}' {
            depth = depth.saturating_sub(1);
            prev_ident = None;
            i += 1;
            continue;
        }
        if depth == 0 && b == b'(' {
            if let Some(close) = find_matching_delim(bytes, i, b'(', b')') {
                let after = skip_ws_and_comments(bytes, close + 1);
                let after_attrs = skip_c_trailing_attrs(bytes, after);
                if let Some(name) = prev_ident.take() {
                    if after_attrs < bytes.len() && bytes[after_attrs] == b'{' {
                        out.push(name);
                        i = after_attrs;
                        continue;
                    }
                }
                // Handle parenthesized function declarators like `static void (assert)(int x) {}`.
                let inner = source[i + 1..close].trim();
                if is_c_ident(inner) && after < bytes.len() && bytes[after] == b'(' {
                    if let Some(pclose) = find_matching_delim(bytes, after, b'(', b')') {
                        let pafter = skip_ws_and_comments(bytes, pclose + 1);
                        let pafter_attrs = skip_c_trailing_attrs(bytes, pafter);
                        if pafter_attrs < bytes.len() && bytes[pafter_attrs] == b'{' {
                            out.push(inner.to_string());
                            i = pafter_attrs;
                            continue;
                        }
                    }
                }
                i = close + 1;
                continue;
            }
        }
        if depth == 0 && b == b';' {
            prev_ident = None;
        }
        i += 1;
    }
    out
}

fn skip_c_trailing_attrs(bytes: &[u8], mut i: usize) -> usize {
    loop {
        let next = skip_ws_and_comments(bytes, i);
        let rest = &bytes[next..];
        let kw_len = if rest.starts_with(b"__attribute__") {
            Some("__attribute__".len())
        } else if rest.starts_with(b"__declspec") {
            Some("__declspec".len())
        } else {
            None
        };
        let Some(len) = kw_len else {
            return next;
        };
        let after_kw = next + len;
        if after_kw < bytes.len()
            && (bytes[after_kw].is_ascii_alphanumeric() || bytes[after_kw] == b'_')
        {
            return next;
        }
        let paren = skip_ws_and_comments(bytes, after_kw);
        if paren < bytes.len() && bytes[paren] == b'(' {
            if let Some(close) = find_matching_delim(bytes, paren, b'(', b')') {
                i = close + 1;
                continue;
            }
        }
        return next;
    }
}

fn find_function_body_span(source: &str, target: &str) -> Option<usize> {
    let normalized = normalize_line_endings(source);
    let source = normalized.as_str();
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;

    while i < bytes.len() {
        let next = skip_ws_and_comments(bytes, i);
        if next >= bytes.len() {
            break;
        }
        i = next;
        let b = bytes[i];
        if b == b'#' {
            i = skip_preprocessor_directive(bytes, i);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if depth == 0 {
                let ident = &source[start..i];
                if ident == target {
                    let after_ident = skip_ws_and_comments(bytes, i);
                    if after_ident < bytes.len() && bytes[after_ident] == b'(' {
                        if let Some(close) = find_matching_delim(bytes, after_ident, b'(', b')') {
                            let after_paren = skip_ws_and_comments(bytes, close + 1);
                            if after_paren < bytes.len() && bytes[after_paren] == b'{' {
                                return Some(after_paren);
                            }
                        }
                    }
                }
            }
            continue;
        }
        if is_c_number_start(bytes, i) {
            i = skip_c_number(bytes, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = skip_quoted_literal(bytes, i, b);
            continue;
        }
        if b == b'{' {
            depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        i += 1;
    }
    None
}

fn is_c_control_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else" | "for" | "while" | "do" | "switch" | "return" | "sizeof" | "typedef"
    )
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            break;
        }
    }
    i
}

fn skip_preprocessor_directive(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if bytes.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
        }
        if bytes[i] == b'\n' {
            return i + 1;
        }
        i += 1;
    }
    i
}

fn skip_quoted_literal(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            return i;
        }
        if bytes[i] == b'\\' {
            if matches!(bytes.get(i + 1), Some(b'\n' | b'\r')) {
                return i + 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    i
}

fn find_matching_delim(bytes: &[u8], open_idx: usize, open: u8, close: u8) -> Option<usize> {
    let mut i = open_idx;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            continue;
        }
        if is_c_number_start(bytes, i) {
            i = skip_c_number(bytes, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            i = skip_quoted_literal(bytes, i, b);
            continue;
        }
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn materialize_unit(
    files: &[(PathBuf, Vec<u8>)],
    override_file: Option<(&str, &[u8])>,
) -> Result<(tempfile::TempDir, Vec<String>), String> {
    let dir = tempfile::Builder::new()
        .prefix("ais-cbmc-")
        .tempdir()
        .map_err(|e| format!("cannot create scratch directory: {e}"))?;
    let mut c_files = Vec::new();
    let mut seen = BTreeSet::new();
    let mut seen_lower = BTreeSet::new();
    for (path, bytes) in files {
        let rel = normalize_and_validate_rel_path(path).map_err(|e| e.to_string())?;
        if !seen.insert(rel.clone()) {
            return Err(format!("duplicate source path {rel:?}"));
        }
        if !seen_lower.insert(rel.to_ascii_lowercase()) {
            return Err(format!("case-colliding source path {rel:?}"));
        }
        check_reserved_header_name(&rel)?;
        check_host_system_header_shadow(&rel)?;
        let dest = dir.path().join(&rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create scratch dir {:?}: {e}", parent.display()))?;
        }
        let content = match override_file {
            Some((target, buf)) if target == rel => buf,
            _ => bytes.as_slice(),
        };
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| format!("cannot exclusively create scratch file {rel:?}: {e}"))?;
        std::io::Write::write_all(&mut file, content)
            .map_err(|e| format!("cannot write scratch file {rel:?}: {e}"))?;
        if is_c_translation_unit(&rel) {
            c_files.push(rel);
        }
    }
    c_files.sort();
    Ok((dir, c_files))
}

fn probe_cbmc_version(binary: &Path) -> String {
    let dir = tempfile::Builder::new()
        .prefix("ais-cbmc-ver-")
        .tempdir()
        .ok();
    let fallback = std::env::temp_dir();
    let cwd = dir.as_ref().map(|d| d.path()).unwrap_or(fallback.as_path());
    let args = vec!["--version".to_string()];
    if let Ok(out) = solver::run_sandboxed(binary, &args, cwd, Duration::from_secs(10)) {
        if !out.timed_out {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                return first.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// Reject any unit-relative source path that collides with a file in the
/// active host system include search directories without leaking host paths.
fn check_host_system_header_shadow(rel: &str) -> Result<(), String> {
    for sys_dir in host_system_include_dirs() {
        let mut candidate = sys_dir.clone();
        for seg in rel.split('/') {
            candidate.push(seg);
        }
        if candidate.is_file() {
            return Err(format!(
                "source file {rel:?} shadows a host system include header and is refused"
            ));
        }
    }
    Ok(())
}

/// Discover existing host system include directories for shadowing checks.
#[cfg(windows)]
fn host_system_include_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push_from_os_str = |val: &std::ffi::OsStr| {
        for p in std::env::split_paths(val) {
            if !p.as_os_str().is_empty() && p.is_dir() {
                let key = p.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    dirs.push(p);
                }
            }
        }
    };
    let ambient = std::env::var_os("INCLUDE").filter(|v| !v.is_empty());
    if let Some(ref val) = ambient {
        push_from_os_str(val);
    }
    if !msvc_env_already_present() || ambient.is_none() {
        for (k, v) in windows_msvc_env() {
            if k.eq_ignore_ascii_case("INCLUDE") && !v.is_empty() {
                push_from_os_str(std::ffi::OsStr::new(&v));
            }
        }
    }
    dirs
}

/// Discover existing host system include directories for shadowing checks.
#[cfg(not(windows))]
fn host_system_include_dirs() -> Vec<PathBuf> {
    static CACHE: OnceLock<Vec<PathBuf>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            fn push_dir(dirs: &mut Vec<PathBuf>, seen: &mut BTreeSet<String>, p: PathBuf) {
                if !p.as_os_str().is_empty() && p.is_dir() {
                    let key = p.to_string_lossy().into_owned();
                    if seen.insert(key) {
                        dirs.push(p);
                    }
                }
            }
            let mut dirs = Vec::new();
            let mut seen = BTreeSet::new();
            let cwd = std::env::temp_dir();
            for cc in ["cc", "gcc", "clang"] {
                let Some(compiler) = solver::which(cc) else {
                    continue;
                };
                let args = vec![
                    "-E".to_string(),
                    "-Wp,-v".to_string(),
                    "-xc".to_string(),
                    "/dev/null".to_string(),
                ];
                let Ok(out) = solver::run_sandboxed(&compiler, &args, &cwd, Duration::from_secs(5))
                else {
                    continue;
                };
                if out.timed_out {
                    continue;
                }
                let mut in_list = false;
                for line in out.stderr_tail.lines() {
                    let trimmed = line.trim();
                    if trimmed == "#include <...> search starts here:" {
                        in_list = true;
                        continue;
                    }
                    if trimmed == "End of search list." {
                        in_list = false;
                        continue;
                    }
                    if in_list && !trimmed.is_empty() {
                        let cleaned = trimmed
                            .strip_suffix(" (framework directory)")
                            .unwrap_or(trimmed);
                        push_dir(&mut dirs, &mut seen, PathBuf::from(cleaned));
                    }
                }
                if !dirs.is_empty() {
                    break;
                }
            }
            for fallback in ["/usr/include", "/usr/local/include"] {
                push_dir(&mut dirs, &mut seen, PathBuf::from(fallback));
            }
            dirs
        })
        .clone()
}

/// Return non-secret MSVC build variables on Windows when `cl.exe` is not on
/// `PATH` or `INCLUDE` is unset. Cached process-wide without mutating process env.
fn windows_msvc_env() -> Vec<(String, String)> {
    #[cfg(not(windows))]
    {
        Vec::new()
    }
    #[cfg(windows)]
    {
        if msvc_env_already_present() {
            return Vec::new();
        }
        static CACHE: OnceLock<Vec<(String, String)>> = OnceLock::new();
        CACHE.get_or_init(discover_msvc_env).clone()
    }
}

#[cfg(windows)]
fn msvc_env_already_present() -> bool {
    let has_cl = solver::which("cl").is_some();
    let has_include = std::env::var_os("INCLUDE")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    has_cl && has_include
}

#[cfg(windows)]
fn discover_msvc_env() -> Vec<(String, String)> {
    const ALLOWED_KEYS: &[&str] = &[
        "PATH",
        "INCLUDE",
        "LIB",
        "LIBPATH",
        "UCRTVERSION",
        "UNIVERSALCRTSDKDIR",
        "WINDOWSSDKDIR",
        "WINDOWSSDKVERSION",
        "VCTOOLSINSTALLDIR",
        "VCINSTALLDIR",
        "VSINSTALLDIR",
    ];

    let pf86 = std::env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("SystemDrive").map(|drive| {
                let mut p = PathBuf::from(drive);
                p.push("Program Files (x86)");
                p
            })
        });
    let Some(pf86) = pf86 else {
        return Vec::new();
    };
    let vswhere = pf86
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    if !vswhere.is_file() {
        return Vec::new();
    }

    let tmp = match tempfile::Builder::new().prefix("ais-msvc-").tempdir() {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };

    let pf86_str = pf86.to_string_lossy().into_owned();
    let pf86_env = [("ProgramFiles(x86)", pf86_str.as_str())];

    let queries: &[&[&str]] = &[
        &[
            "-latest",
            "-products",
            "*",
            "-requires",
            "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            "-property",
            "installationPath",
        ],
        &["-latest", "-products", "*", "-property", "installationPath"],
    ];

    let mut vs_path: Option<PathBuf> = None;
    for q in queries {
        let args: Vec<String> = q.iter().map(|s| (*s).to_string()).collect();
        let Ok(out) = solver::run_sandboxed_with_env(
            &vswhere,
            &args,
            tmp.path(),
            Duration::from_secs(15),
            &pf86_env,
        ) else {
            continue;
        };
        if out.timed_out || out.exit_code != Some(0) {
            continue;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
            let candidate = PathBuf::from(line);
            if candidate
                .join("VC")
                .join("Auxiliary")
                .join("Build")
                .join("vcvars64.bat")
                .is_file()
            {
                vs_path = Some(candidate);
                break;
            }
        }
    }

    let Some(vs_root) = vs_path else {
        return Vec::new();
    };
    let vcvars = vs_root
        .join("VC")
        .join("Auxiliary")
        .join("Build")
        .join("vcvars64.bat");
    let script_path = tmp.path().join("capture_msvc_env.bat");
    let script = format!(
        "@echo off\r\ncall \"{}\" >nul 2>&1\r\nif errorlevel 1 exit /b %errorlevel%\r\nset\r\n",
        vcvars.display()
    );
    if std::fs::write(&script_path, script.as_bytes()).is_err() {
        return Vec::new();
    }
    let comspec = std::env::var_os("COMSPEC")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cmd.exe"));
    let args = vec!["/C".to_string(), script_path.to_string_lossy().into_owned()];
    let Ok(out) = solver::run_sandboxed_with_env(
        &comspec,
        &args,
        tmp.path(),
        Duration::from_secs(30),
        &pf86_env,
    ) else {
        return Vec::new();
    };
    if out.timed_out || out.exit_code != Some(0) {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut vars = Vec::new();
    for line in stdout.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let upper = key.to_ascii_uppercase();
        if ALLOWED_KEYS.contains(&upper.as_str()) && !solver::is_secret_env_name(key) {
            vars.push((key.to_string(), v.to_string()));
        }
    }
    vars
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn include_scanner_allows_system_and_relative_headers_and_rejects_traversal() {
        let ok_src = r#"
            #include <stdint.h>
            #include <assert.h>
            #include "helper.h"
            #include "sub/defs.h"
            // #include "../commented.h"
            /* #include "/etc/passwd" */
            int f(void) { return 0; }
        "#;
        assert!(scan_includes("main.c", ok_src).is_ok());

        for bad in [
            "#include \"../secret.h\"\n",
            "#include <../secret.h>\n",
            "#include \"sub/../../secret.h\"\n",
            "#include \"/etc/passwd\"\n",
            "#include \"\\\\server\\share\\x.h\"\n",
            "#include \"C:\\Windows\\win.h\"\n",
            "#  include \"../spaced.h\"\n",
            "#include MY_MACRO_HEADER\n",
            "#inc\\\nlude \"../secret.h\"\n",
            "#inc\\\r\nlude \"C:/temp/secret.h\"\n",
            "#/**/include \"../secret.h\"\n",
            "#/*\n*/include \"../secret.h\"\n",
            "%:include \"../secret.h\"\n",
            "%:/**/include \"../secret.h\"\n",
            "#include_next <../secret.h>\n",
            "#import \"../secret.h\"\n",
            "#include \"~/secret.h\"\n",
            "#include \"sub/a..b.h\"\n",
            "#define H \"../secret.h\"\n#include H\n",
            "#if 0\ndon't\n#endif\n#include \"../secret.h\"\n#if 0\nwon't\n#endif\n",
            "#if 0\n\"\n#endif\n#include \"../secret.h\"\n#if 0\n\"\n#endif\n",
            "#inc\\   \nlude \"../secret.h\"\n",
            "#inc\\\t \r\nlude \"../secret.h\"\n",
            "#define NDEBUG\nint f(void) { return 0; }\n",
            "#undef assert\nint f(void) { return 0; }\n",
            "#def\\   \nine NDEBUG 1\nint f(void) { return 0; }\n",
            "\u{feff}#include \"../secret.h\"\nint f(void) { return 0; }\n",
            "\u{feff}#define NDEBUG\nint f(void) { return 0; }\n",
            "int a;\u{feff}#define NDEBUG\nint f(void) { return 0; }\n",
            "int a;\r#include \"../secret.h\"\nint f(void) { return 0; }\n",
            "??=include \"../secret.h\"\nint f(void) { return 0; }\n",
            "#inc??/\nlude \"../secret.h\"\nint f(void) { return 0; }\n",
            "#pragma include_alias(\"innocent.h\", \"../secret.h\")\nint f(void) { return 0; }\n",
            "#pragma include_alias(<innocent.h>, <../secret.h>)\nint f(void) { return 0; }\n",
            "%:pragma include_alias(\"innocent.h\", \"../secret.h\")\nint f(void) { return 0; }\n",
            "int f(void) { _Pragma(\"include_alias(\\\"a.h\\\", \\\"../s.h\\\")\"); return 0; }\n",
            "int f(void) { __pragma(include_alias(\"a.h\", \"../s.h\")); return 0; }\n",
            "#define assert(x) ((void)0)\nint f(void) { return 0; }\n",
            "#define __CPROVER_assert(c, m) ((void)0)\nint f(void) { return 0; }\n",
            "#define __CPROVER_assume(x)\nint f(void) { return 0; }\n",
            "#define _wassert(a,b,c) ((void)0)\nint f(void) { return 0; }\n",
            "#define __assert_fail(a,b,c,d) ((void)0)\nint f(void) { return 0; }\n",
            "#define __assert_rtn(a,b,c,d) ((void)0)\nint f(void) { return 0; }\n",
            "#define __assert(a,b,c) ((void)0)\nint f(void) { return 0; }\n",
            "#define _assert(a,b,c) ((void)0)\nint f(void) { return 0; }\n",
            "#define static_assert(a,b)\nint f(void) { return 0; }\n",
            "#define _Static_assert(a,b)\nint f(void) { return 0; }\n",
            "#ifdef __CPROVER__\nint f(void) { return 0; }\n#endif\n",
            "#if defined(__CPROVER__)\nint f(void) { return 0; }\n#endif\n",
            "#ifndef CPROVER\nint f(void) { return 0; }\n#endif\n",
            "#elif defined(__CBMC__)\nint f(void) { return 0; }\n#endif\n",
            "#define IS_C __CPROVER__\n#if IS_C\nint f(void) { return 0; }\n#endif\n",
            "#define PASTE(a, b) a##b\nint f(void) { return 0; }\n",
            "#define PASTE(a, b) a%:%:b\nint f(void) { return 0; }\n",
            "##\nint f(void) { return 0; }\n",
            "%:%:\nint f(void) { return 0; }\n",
            "#define PASTE(a, b) a#\\\n#b\nint f(void) { return 0; }\n",
            "int \\u005f_CPROVER__ = 1;\nint f(void) { return 0; }\n",
            "void \\U0000005f_pragma(void);\nint f(void) { return 0; }\n",
            "#embed \"secret.bin\"\nint f(void) { return 0; }\n",
            "void _wassert(const unsigned short *m, const unsigned short *f, unsigned l) {}\n",
            "void __assert_fail(const char *a, const char *f, unsigned l, const char *fn) {}\n",
            "void __assert_func(const char *f, int l, const char *fn, const char *e) {}\n",
            "void __assert2(const char *f, int l, const char *fn, const char *e) {}\n",
            "void __assert_c99(const char *a, const char *f, unsigned l, const char *fn) {}\n",
            "void __assert_perror_fail(int e, const char *f, unsigned l, const char *fn) {}\n",
            "static void assert(int x) { (void)x; }\n",
            "static void (assert)(int x) { (void)x; }\n",
            "void __attribute__((noinline)) assert(int x) { (void)x; }\n",
            "void assert(int x) __attribute__((used)) { (void)x; }\n",
            "void __CPROVER_assert(int c, const char *m) { (void)c; (void)m; }\n",
            "void __CPROVER_assume(int c) { (void)c; }\n",
            // Numeric digit separators must never blind the scanner to banned constructs.
            "int a = 1'0; __pragma(include_alias(\"innocent.h\", \"../secret.h\")) int b = 2'0;\nint f(void) { return a + b; }\n",
            "int a = 1'0; \\\n__pragma(include_alias(\"innocent.h\", \"../secret.h\")) \\\nint b = 2'0;\nint f(void) { return a + b; }\n",
            "int f(void) {\n#if 0'0 || __CPROVER__ || 0'0\nreturn 0;\n#else\nreturn 1;\n#endif\n}\n",
            "int a = 1'0; void __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) {} int b = 2'0;\nint f(void) { return a + b; }\n",
            "int a = 0x1'0; __pragma(once) int b = 1.5'0e+1'0;\nint f(void) { return a + b; }\n",
            // ISO C digraphs outside comments and literals.
            "static void assert(int x) <% (void)x; %>\n",
            "int f(void) <% int a<:2:> = {0, 1}; return a<:0:>; %>\n",
            // Preprocessor file-existence probes and host path macros.
            "#if __has_include(\"../secret.h\")\nint f(void) { return 0; }\n#endif\n",
            "#if __has_include(<secret.h>)\nint f(void) { return 0; }\n#endif\n",
            "#if __has_include_next(<assert.h>)\nint f(void) { return 0; }\n#endif\n",
            "#if __has_embed(\"../secret.bin\")\nint f(void) { return 0; }\n#endif\n",
            "#if __has_c_attribute(deprecated)\nint f(void) { return 0; }\n#endif\n",
            "#if __has_attribute(unused)\nint f(void) { return 0; }\n#endif\n",
            "#if __has_builtin(__builtin_trap)\nint f(void) { return 0; }\n#endif\n",
            "const char *p = __FILE__;\nint f(void) { return p != 0; }\n",
            "const char *p = __BASE_FILE__;\nint f(void) { return p != 0; }\n",
            "#ifdef CBMC\nint f(void) { return 0; }\n#endif\n",
            // Identifier ending in digit followed by char literal must never desync comment stripping.
            "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ __pragma(include_alias(\"innocent.h\", \"../secret.h\"))\nint f(void) { return 0; }\n",
            "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ \\\n__pragma(include_alias(\"innocent.h\", \"../secret.h\"))\nint f(void) { return 0; }\n",
            "#define DISCARD(x) 0\nint f(void) {\n#if DISCARD(a0'x') /* ' */ || __CPROVER__\nreturn 0;\n#else\nreturn 1;\n#endif\n}\n",
            "#define DISCARD(x) 0\nint f(void) {\n#if DISCARD(a0'x') /* ' */ \\\n|| __CPROVER__\nreturn 0;\n#else\nreturn 1;\n#endif\n}\n",
            "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ void __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) {}\nint f(void) { return 0; }\n",
            "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ \\\nvoid __cdecl _wassert(const unsigned short *m, const unsigned short *f, unsigned l) {}\nint f(void) { return 0; }\n",
            // #line directives and numeric linemarkers are forbidden.
            "#line 1 \"fake_sys.h\"\nint f(void) { return 0; }\n",
            "%:line 1 \"fake_sys.h\"\nint f(void) { return 0; }\n",
            "#/**/line 1 \"fake_sys.h\"\nint f(void) { return 0; }\n",
            "# 1 \"fake_sys.h\"\nint f(void) { return 0; }\n",
            "%: 1 \"fake_sys.h\"\nint f(void) { return 0; }\n",
            "#1 \"<builtin-spoof>\"\nint f(void) { return 0; }\n",
        ] {
            assert!(
                scan_includes("bad.c", bad).is_err(),
                "expected include rejection for: {bad:?}"
            );
        }

        // Distinct __CPROVER_assume / __CPROVER_assert calls and comment/string mentions stay allowed.
        let clean = r#"
            // _Pragma("ignored") __CPROVER__ CPROVER __CBMC__ ## %:%: \u005f
            int f(int x) {
                const char *s = "__CPROVER__ _Pragma ## %:%: \u005f";
                __CPROVER_assume(x >= 0);
                __CPROVER_assert(x >= 0, "ok");
                return x + (s != 0 ? 0 : 1);
            }
        "#;
        assert!(scan_includes("clean.c", clean).is_ok());
    }

    #[test]
    fn coverage_json_parser_and_evaluator_detect_unreachable_goals() {
        let ok_raw = r#"[
            {"goals": [
                {"goal": "add_pos.coverage.1", "description": "arithmetic overflow on signed +", "status": "satisfied"},
                {"goal": "add_pos.coverage.2", "description": "assertion r >= 0", "status": "satisfied"}
            ], "goalsCovered": 2, "totalGoals": 2}
        ]"#;
        let ok_report = parse_cbmc_coverage_json(ok_raw.as_bytes()).expect("valid coverage JSON");
        assert!(matches!(
            evaluate_coverage_report(&ok_report, "add_pos"),
            VacuityOutcome::Reachable
        ));

        let vac_raw = r#"[
            {"goals": [
                {"goal": "vac.coverage.1", "description": "assertion 0", "status": "failed"}
            ], "goalsCovered": 0, "totalGoals": 1}
        ]"#;
        let vac_report = parse_cbmc_coverage_json(vac_raw.as_bytes()).expect("valid coverage JSON");
        match evaluate_coverage_report(&vac_report, "vac") {
            VacuityOutcome::Vacuous(msg) => {
                assert!(msg.contains("vac.coverage.1"), "{msg}");
                assert!(msg.contains("unreachable"), "{msg}");
            }
            _ => panic!("expected Vacuous outcome for failed coverage goal"),
        }

        let empty_raw = r#"[{"goals": [], "goalsCovered": 0, "totalGoals": 0}]"#;
        let empty_report =
            parse_cbmc_coverage_json(empty_raw.as_bytes()).expect("valid coverage JSON");
        assert!(matches!(
            evaluate_coverage_report(&empty_report, "empty"),
            VacuityOutcome::Vacuous(_)
        ));
    }

    #[test]
    fn path_validation_rejects_traversal_and_absolute_paths() {
        assert_eq!(
            normalize_and_validate_rel_path(Path::new("src/main.c")).unwrap(),
            "src/main.c"
        );
        assert_eq!(
            normalize_and_validate_rel_path(Path::new("helper.h")).unwrap(),
            "helper.h"
        );
        assert_eq!(
            normalize_and_validate_rel_path(Path::new("./defs.h")).unwrap(),
            "defs.h"
        );
        assert_eq!(
            normalize_and_validate_rel_path(Path::new("src//sub/./defs.h")).unwrap(),
            "src/sub/defs.h"
        );
        for bad in [
            "../evil.c",
            "src/../../evil.c",
            "/abs/evil.c",
            "\\abs\\evil.c",
            "D:/win/evil.c",
            "",
            ".",
            "./.",
            "a'b.h",
            "sub/a'b.h",
            "a/*",
            "a\"b.h",
            "a|b.h",
            "a?b.h",
            "a<b>.h",
            "a\x01b.h",
            "a\x7fb.h",
        ] {
            assert!(
                normalize_and_validate_rel_path(Path::new(bad)).is_err(),
                "expected path rejection for: {bad:?}"
            );
        }
    }

    #[test]
    fn json_ui_parser_detects_unwinding_assertion_without_property_class() {
        let raw = r#"[
            {"program": "CBMC 6.11.0 (cbmc-6.11.0)"},
            {"result": [
                {
                    "description": "arithmetic overflow on signed + in i + 1",
                    "property": "loop_fn.overflow.1",
                    "sourceLocation": {"file": "loop.c", "function": "loop_fn", "line": "5", "propertyClass": "arithmetic overflow"},
                    "status": "SUCCESS"
                },
                {
                    "description": "unwinding assertion loop 0",
                    "property": "loop_fn.unwind.0",
                    "sourceLocation": {"file": "loop.c", "function": "loop_fn", "line": "4"},
                    "status": "FAILURE"
                }
            ]},
            {"cProverStatus": "failure"}
        ]"#;
        let report = parse_cbmc_json(raw.as_bytes()).expect("valid json-ui");
        assert_eq!(report.cprover_status.as_deref(), Some("failure"));
        assert!(is_unwinding_assertion(&report.results[1]));
        let res = evaluate_cbmc_report(&report, Some(10), 42, "loop_fn", 3);
        assert_eq!(res.assessment.verdict, Verdict::BudgetExhausted);
        assert_eq!(res.assessment.class, FailureClass::InsufficientInvariant);
        assert!(res.assessment.message.contains("loop_fn.unwind.0"));
        assert!(res.assessment.message.contains("--unwind"));
    }

    #[test]
    fn evaluate_refuses_zero_non_unwinding_assertions() {
        let raw = r#"[
            {"result": [
                {
                    "description": "unwinding assertion loop 0",
                    "property": "f.unwind.0",
                    "sourceLocation": {"file": "f.c", "function": "f", "line": "3"},
                    "status": "SUCCESS"
                }
            ]},
            {"cProverStatus": "success"}
        ]"#;
        let report = parse_cbmc_json(raw.as_bytes()).unwrap();
        let res = evaluate_cbmc_report(&report, Some(0), 10, "f", 10);
        assert_eq!(res.assessment.verdict, Verdict::Unsupported);
        assert_eq!(res.assessment.class, FailureClass::UnsupportedFeature);
    }

    #[test]
    fn extract_counterexample_filters_hidden_and_internal_assignments() {
        let raw = r#"[
            {"result": [
                {
                    "description": "assertion r == x",
                    "property": "bad.assertion.1",
                    "sourceLocation": {"file": "sub/fail.c", "function": "bad", "line": "5", "propertyClass": "assertion"},
                    "status": "FAILURE",
                    "trace": [
                        {"stepType": "assignment", "hidden": true, "lhs": "__CPROVER_dead_object", "value": {"data": "NULL"}},
                        {"stepType": "assignment", "hidden": true, "lhs": "x", "value": {"data": "0"}},
                        {"stepType": "input", "hidden": false, "inputID": "x", "values": [{"data": "6"}]},
                        {"stepType": "assignment", "hidden": false, "lhs": "r", "value": {"data": "7"}},
                        {"stepType": "failure", "reason": "assertion r == x", "sourceLocation": {"file": "sub/fail.c", "line": "5"}}
                    ]
                }
            ]},
            {"cProverStatus": "failure"}
        ]"#;
        let report = parse_cbmc_json(raw.as_bytes()).unwrap();
        let ce = extract_counterexample(&report.results[0], "bad");
        assert!(ce.witnessed);
        assert_eq!(ce.class, FailureClass::SpecBug);
        assert_eq!(ce.values.get("x").map(String::as_str), Some("6"));
        assert_eq!(ce.values.get("r").map(String::as_str), Some("7"));
        assert!(!ce.values.contains_key("__CPROVER_dead_object"));
        assert!(ce.method.contains("fail.c:5"), "{}", ce.method);
    }

    #[test]
    fn vacuity_probe_inserts_after_leading_assumes_and_skips_prototypes() {
        let src = r#"
int target(int x);
// int target(int x) { return 0; }
int target(int x) {
    __CPROVER_assume((x > 0) && (x < 10));
    __CPROVER_assume(x != 5);
    int r = x + 1;
    assert(r > 1);
    return r;
}
"#;
        let probed = inject_vacuity_probe(src, "target").expect("probe injected");
        let assume_pos = probed.find("__CPROVER_assume(x != 5);").unwrap();
        let probe_pos = probed.find(VACUITY_PROBE_NAME).unwrap();
        let body_pos = probed.find("int r = x + 1;").unwrap();
        assert!(assume_pos < probe_pos && probe_pos < body_pos, "{probed}");
        assert!(probed.contains("int target(int x);"));
    }

    #[test]
    fn cert_v2_tamper_detection_rejects_modified_body_and_blob() {
        let rerun = CbmcRerunSpec {
            format: CBMC_RERUN_FORMAT.into(),
            entry: "f".into(),
            unwind_bound: 10,
            flags: MANDATORY_CBMC_FLAGS.iter().map(|s| (*s).into()).collect(),
            files: vec!["f.c".into()],
        };
        let payload = serde_json::to_vec(&rerun).unwrap();
        let cert = CertificateV2::build(
            TrustTier::BoundedBmc,
            DeductiveMechanism::BoundedUnwind,
            "c".into(),
            Property::default(),
            "f".into(),
            42,
            20,
            "sha256:00".into(),
            vec![SourcePin {
                path: "f.c".into(),
                digest: cert::sha256_bytes(b"int f(void){return 0;}"),
                bytes: 22,
            }],
            Vec::new(),
            ToolchainPin {
                name: "cbmc".into(),
                version: "6.11.0".into(),
                primary_binary_digest: "sha256:aa".into(),
                components: vec![ComponentPin {
                    role: "cbmc".into(),
                    path_hint: "cbmc".into(),
                    sha256: "sha256:aa".into(),
                }],
                toolchain_id: None,
                command: vec!["cbmc".into()],
            },
            CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: Some(true),
            },
            vec![CertV2Obligation {
                id: "f.assertion.1".into(),
                target: "f".into(),
                kind: "assertion".into(),
                status: ObligationStatus::Discharged,
                artifact_sha256: cert::sha256_tag("ok"),
            }],
            "t",
            "polymorph proof recheck",
            ArtifactKind::RerunSpec,
            &payload,
        )
        .unwrap();
        assert!(cert.digest_ok());
        let mut tampered_body = cert.clone();
        tampered_body.body.toolchain.primary_binary_digest = "sha256:bb".into();
        assert!(!tampered_body.digest_ok());

        let mut tampered_blob = cert.clone();
        tampered_blob.blob = cert::b64_encode(b"{}");
        assert!(tampered_blob.decoded_blob().is_err());
    }

    #[test]
    fn pp_number_lexer_rejects_quotes_and_accepts_standard_c_numbers() {
        for (src, expected) in [
            ("0; rest", "0"),
            ("0x1F + 1", "0x1F"),
            ("1.5e+10;", "1.5e+10"),
            ("0x1.fp-2)", "0x1.fp-2"),
            (".5;", ".5"),
            ("1_0;", "1_0"),
        ] {
            let b = src.as_bytes();
            assert!(is_c_number_start(b, 0), "expected number start for {src:?}");
            let end = scan_c_number("test.c", b, 0).expect("valid standard C number");
            assert_eq!(&src[..end], expected, "source: {src:?}");
        }
        for bad in [
            "1'0; rest",
            "0'0 || __CPROVER__",
            "0'x' '/*'",
            ".0'x'",
            "0x1'a'F + 1",
            "1.5'0e+1'0;",
            "0x1.fp-2'0)",
            ".5'0;",
            "1_0'a;",
        ] {
            let b = bad.as_bytes();
            assert!(is_c_number_start(b, 0), "expected number start for {bad:?}");
            assert!(
                scan_c_number("test.c", b, 0).is_err(),
                "expected quote-in-number rejection for {bad:?}"
            );
        }
        assert!(!is_c_number_start(b".field", 0));
        assert!(!is_c_number_start(b"'a'", 0));
        assert!(scan_includes(
            "clean_num.c",
            "int f(void) { int a = 1000; double b = 1.5e+2; return a + (int)b; }\n"
        )
        .is_ok());
        assert!(scan_includes("bad_sep.c", "int f(void) { int a = 1'000; return a; }\n").is_err());
        assert!(scan_includes(
            "bad_unclosed_comment.c",
            "int f(void) { return 0; } /* unclosed"
        )
        .is_err());
        assert!(scan_includes(
            "bad_unterminated_str.c",
            "int f(void) { const char *s = \"oops\n; return 0; }\n"
        )
        .is_err());
        assert!(scan_includes(
            "bad_unterminated_char.c",
            "int f(void) { int c = 'a\n; return c; }\n"
        )
        .is_err());
        assert!(
            scan_includes("bad_dollar.c", "int f(void) { int a$b = 0; return a$b; }\n").is_err()
        );
        assert!(scan_includes(
            "bad_non_ascii.c",
            "int f(void) { int \u{03b1}0 = 0; return 0; }\n"
        )
        .is_err());
        // Non-ASCII and `$` inside comments or string literals remain allowed.
        assert!(scan_includes(
            "clean_unicode_comment_and_str.c",
            "/* cost $5, caf\u{00e9} */\nint f(void) { const char *s = \"$10 \u{03b1}\"; return s[0]; }\n"
        )
        .is_ok());
        // CBMC-injected macros are rejected pre-admission.
        for macro_name in [
            "__WORDSIZE",
            "__PTRDIFF_TYPE__",
            "__CPROVER",
            "__CPROVER_VERSION__",
            "__CBMC_VERSION__",
        ] {
            let src = format!("#ifdef {macro_name}\nint f(void) {{ return 0; }}\n#endif\n");
            assert!(
                scan_includes("macro.c", &src).is_err(),
                "expected rejection for {macro_name}"
            );
            let def = format!("#define {macro_name} 1\nint f(void) {{ return 0; }}\n");
            assert!(
                scan_includes("def.c", &def).is_err(),
                "expected rejection for #define {macro_name}"
            );
        }
    }

    #[test]
    fn reserved_header_and_symbol_table_gate_reject_shadowing() {
        for h in [
            "assert.h",
            "ASSERT.H",
            "inc/assert.h",
            "cassert",
            "corecrt.h",
            "corecrt_wstdlib.h",
            "vcruntime.h",
            "sal.h",
            "concurrencysal.h",
            "vadefs.h",
            "winapifamily.h",
            "winpackagefamily.h",
            "cdefs.h",
            "wordsize.h",
            "stdint.h",
            "stdlib.h",
        ] {
            assert!(
                check_reserved_header_name(h).is_err(),
                "expected reserved header rejection for {h:?}"
            );
        }
        assert!(check_reserved_header_name("helper.h").is_ok());
        assert!(check_reserved_header_name("my_assert.h").is_ok());

        let scratch = tempfile::tempdir().unwrap();
        let unit_files = vec![
            (PathBuf::from("main.c"), Vec::new()),
            (PathBuf::from("sub/helper.h"), Vec::new()),
        ];

        // Clean symbol table with built-in __CPROVER_* symbols and declaration-only system _wassert passes.
        let clean_json = serde_json::json!([
            {"program": "CBMC 6.11.0"},
            {"symbolTable": {
                "target": {"name": "target", "baseName": "target", "location": {"file": "main.c"}},
                "__CPROVER_assert": {"name": "__CPROVER_assert", "baseName": "__CPROVER_assert", "location": {"file": "<builtin-architecture-strings>"}},
                "__CPROVER_assume": {"name": "__CPROVER_assume", "baseName": "__CPROVER_assume", "location": {"file": "<built-in-additions>"}},
                "__CPROVER_lib_sym": {"name": "__CPROVER_lib_sym", "baseName": "__CPROVER_lib_sym", "location": {"file": "<builtin-library-malloc>"}},
                "__CPROVER__start": {"name": "__CPROVER__start", "baseName": "__CPROVER__start", "location": {"file": ""}},
                "_wassert": {
                    "name": "_wassert",
                    "baseName": "_wassert",
                    "type": {"id": "code"},
                    "value": {"id": "nil"},
                    "location": {"file": "C:\\Program Files (x86)\\Windows Kits\\10\\include\\ucrt\\assert.h"}
                }
            }}
        ]);
        assert!(check_symbol_table_json(
            clean_json.to_string().as_bytes(),
            Some(0),
            "",
            scratch.path(),
            &unit_files
        )
        .is_ok());

        // Static, linked, scoped, spoofed-location, and macro-injected symbol definitions are rejected.
        for bad_json in [
            serde_json::json!([
                {"symbolTable": {
                    "assert": {"name": "assert", "baseName": "assert", "location": {"file": "main.c"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "assert$link1": {"name": "assert$link1", "baseName": "assert", "location": {"file": ".\\sub/helper.h"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "main.c::assert": {"name": "main.c::assert", "baseName": "other", "location": {"file": "main.c"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "assert": {"name": "assert", "baseName": "assert", "location": {"file": "fake_sys.h"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "assert": {"name": "assert", "baseName": "assert", "location": {"file": "<builtin-spoof>"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "assert": {"name": "assert", "baseName": "assert"}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "_wassert": {
                        "name": "_wassert",
                        "baseName": "_wassert",
                        "type": {"id": "code"},
                        "value": {"id": "nil"},
                        "location": {"file": scratch.path().join("main.c").to_string_lossy()}
                    }
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "_wassert": {
                        "name": "_wassert",
                        "baseName": "_wassert",
                        "type": {"id": "code"},
                        "value": {"id": "code"},
                        "location": {"file": "C:\\Program Files (x86)\\Windows Kits\\10\\include\\ucrt\\assert.h"}
                    }
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "_wassert": {
                        "name": "_wassert",
                        "baseName": "_wassert",
                        "type": {"id": "pointer"},
                        "value": {"id": "nil"},
                        "location": {"file": "C:\\Program Files (x86)\\Windows Kits\\10\\include\\ucrt\\assert.h"}
                    }
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "__CPROVER_custom": {"name": "__CPROVER_custom", "baseName": "__CPROVER_custom", "location": {"file": "main.c"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "__CPROVER_custom": {"name": "__CPROVER_custom", "baseName": "__CPROVER_custom", "location": {"file": "fake_sys.h"}}
                }}
            ]),
            serde_json::json!([
                {"symbolTable": {
                    "__CPROVER_custom": {"name": "__CPROVER_custom", "baseName": "__CPROVER_custom", "location": {"file": "<builtin-spoof>"}}
                }}
            ]),
        ] {
            assert!(
                check_symbol_table_json(
                    bad_json.to_string().as_bytes(),
                    Some(0),
                    "",
                    scratch.path(),
                    &unit_files
                )
                .is_err(),
                "expected rejection for symbol table: {bad_json}"
            );
        }
    }

    #[test]
    fn strip_comments_and_span_scanners_handle_digit_suffix_ident_before_char_lit() {
        let src = "#define DISCARD(x)\nDISCARD(a0'x') /* ' */ __pragma(once)\n";
        let stripped = strip_c_comments("test.c", src).expect("strip ok");
        assert!(
            !stripped.contains("/*"),
            "comment after a0'x' must be stripped: {stripped:?}"
        );
        assert!(
            stripped.contains("__pragma(once)"),
            "code after comment must be preserved: {stripped:?}"
        );
        // Wide/UTF char prefixes remain intact.
        let wide =
            "const char *s = u8'x'; /* ok */ int a = 1; const wchar_t *w = L\"/* keep */\";\n";
        let wide_stripped = strip_c_comments("wide.c", wide).expect("wide strip ok");
        assert!(
            wide_stripped.contains("L\"/* keep */\""),
            "{wide_stripped:?}"
        );
        assert!(!wide_stripped.contains("/* ok */"), "{wide_stripped:?}");

        // Scanners consume full identifiers at nested brace depths too.
        let nested = "int outer(void) { int a0 = 'x'; /* ' */ if (a0 == 1) { return 0; } return 1; }\nint next_fn(void) { return 2; }\n";
        assert_eq!(list_top_level_functions(nested), vec!["outer", "next_fn"]);
        assert!(find_function_body_span(nested, "next_fn").is_some());
        let paren_src = "(a0'x' /* ' */ + (1))";
        assert_eq!(
            find_matching_delim(paren_src.as_bytes(), 0, b'(', b')'),
            Some(paren_src.len() - 1)
        );
    }

    #[test]
    fn scan_includes_rejects_phase1_phase2_differentials_keywords_and_arch_macros() {
        for (label, bad) in [
            (
                "bs_space_lf",
                "// \\ \n#define NDEBUG 1\nint f(void) { return 0; }\n",
            ),
            (
                "bs_tab_lf",
                "// \\\t\n#define assert(x) ((void)0)\nint f(void) { return 0; }\n",
            ),
            (
                "bs_space_crlf",
                "// \\ \r\n#ifdef __CPROVER__\nint f(void) { return 0; }\n#endif\n",
            ),
            (
                "bare_cr_comment",
                "// comment\r/*\n#define assert(x) ((void)0)\n// */\nint f(void) { return 0; }\n",
            ),
            ("ctrl_nul", "int f(void) { return 0; }\0\n"),
            ("ctrl_vt", "int f(void) {\x0breturn 0; }\n"),
            ("ctrl_ff", "int f(void) {\x0creturn 0; }\n"),
            ("ctrl_sub", "int f(void) { return 0; }\x1a\n"),
            ("ctrl_del", "int f(void) { return 0; }\x7f\n"),
            (
                "define_keyword_void",
                "#define void int)0); sizeof((int\nint f(void) { return 0; }\n",
            ),
            (
                "undef_keyword_void",
                "#undef void\nint f(void) { return 0; }\n",
            ),
            (
                "define_keyword_return",
                "#define return 0;\nint f(void) { return 1; }\n",
            ),
            (
                "define_reserved_crt_wide",
                "#define _CRT_WIDE(x) L\"\"\nint f(void) { return 0; }\n",
            ),
            (
                "define_reserved_double_underscore",
                "#define __THROW\nint f(void) { return 0; }\n",
            ),
            (
                "if_m_x64",
                "#if _M_X64 == 1\nint f(void) { return 0; }\n#endif\n",
            ),
            (
                "if_m_amd64",
                "#if _M_AMD64 == 1\nint f(void) { return 0; }\n#endif\n",
            ),
            (
                "msvc_asm",
                "int f(void) { int r = 0; __asm { mov r, 1 } return r; }\n",
            ),
            ("gnu_asm", "int f(void) { __asm__(\"nop\"); return 0; }\n"),
            ("plain_asm", "int f(void) { asm(\"nop\"); return 0; }\n"),
        ] {
            assert!(
                scan_includes("main.c", bad).is_err(),
                "{label}: expected scan_includes to reject {bad:?}"
            );
        }

        // Standard non-reserved include guards and clean CRLF continue to pass.
        let ok = "#ifndef HELPER_H\r\n#define HELPER_H\r\nint helper(int x);\r\n#endif\r\n";
        assert!(scan_includes("helper.h", ok).is_ok());
    }

    #[test]
    fn splice_continued_lines_is_strictly_single_pass() {
        assert_eq!(
            splice_continued_lines("// \\\\\n\n#define NDEBUG 1\n"),
            "// \\\n#define NDEBUG 1\n"
        );
        assert_eq!(
            splice_continued_lines("// \\\\\r\n\r\n#define NDEBUG 1\r\n"),
            "// \\\r\n#define NDEBUG 1\r\n"
        );
        assert_eq!(splice_continued_lines("a\\\nb\\\nc\n"), "abc\n");
        assert_eq!(
            splice_continued_lines("// \\\\\\\n\n\n#define NDEBUG 1\n"),
            "// \\\\\n\n#define NDEBUG 1\n"
        );

        for (label, bad) in [
            (
                "double_bs_blank_ndebug",
                "// \\\\\n\n#define NDEBUG 1\nint f(void) { return 0; }\n",
            ),
            (
                "double_bs_blank_crlf",
                "// \\\\\r\n\r\n#ifdef __CPROVER__\nint f(void) { return 0; }\n#endif\n",
            ),
            (
                "triple_bs_two_blanks_ndebug",
                "// \\\\\\\n\n\n#define NDEBUG 1\nint f(void) { return 0; }\n",
            ),
            (
                "double_bs_blank_pragma",
                "// \\\\\n\n#pragma once\nint f(void) { return 0; }\n",
            ),
        ] {
            assert!(
                scan_includes("main.c", bad).is_err(),
                "{label}: expected scan_includes to reject {bad:?}"
            );
        }
    }

    #[test]
    fn digest_only_recheck_rejects_mismatched_manifest_and_rerun_files() {
        let bin_digest = cert::sha256_bytes(b"cbmc");
        let backend = CbmcBackend {
            binary: PathBuf::from("cbmc"),
            version: "6.11.0".into(),
            binary_digest: bin_digest.clone(),
            unwind: DEFAULT_UNWIND_BOUND,
        };
        let pin = ToolchainPin {
            name: "cbmc".into(),
            version: "6.11.0".into(),
            primary_binary_digest: bin_digest.clone(),
            components: vec![ComponentPin {
                role: "cbmc".into(),
                path_hint: "cbmc".into(),
                sha256: bin_digest,
            }],
            toolchain_id: Some("cbmc-6.11.0".into()),
            command: build_toolchain_command(DEFAULT_UNWIND_BOUND),
        };
        let src_bytes = b"#include <assert.h>\nint target(int x) { assert(x == x); return x; }\n";
        let rerun = CbmcRerunSpec {
            format: CBMC_RERUN_FORMAT.into(),
            entry: "target".into(),
            files: vec!["other.c".into()],
            unwind_bound: DEFAULT_UNWIND_BOUND,
            flags: MANDATORY_CBMC_FLAGS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
        let blob = serde_json::to_vec(&rerun).expect("serialize rerun spec");
        let blob_digest = cert::sha256_bytes(&blob);
        let source_pin = SourcePin {
            path: "main.c".into(),
            digest: cert::sha256_bytes(src_bytes),
            bytes: src_bytes.len() as u64,
        };
        let property = Property {
            kind: PropertyKind::Safety,
            expr: Some("assertions".into()),
            assumptions: Vec::new(),
            at: None,
        };
        let cert_v2 = CertificateV2::build(
            TrustTier::BoundedBmc,
            DeductiveMechanism::BoundedUnwind,
            "c".into(),
            property,
            "target".into(),
            0,
            30,
            cert::source_digest_multi(&[("main.c".into(), src_bytes.to_vec())]),
            vec![source_pin],
            Vec::new(),
            pin,
            CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: Some(true),
            },
            vec![CertV2Obligation {
                id: "target.assert.1".into(),
                target: "target".into(),
                kind: "assert".into(),
                status: ObligationStatus::Discharged,
                artifact_sha256: blob_digest,
            }],
            "",
            "cbmc",
            ArtifactKind::RerunSpec,
            &blob,
        )
        .expect("build cert");
        let res = backend.recheck(&CertificateDoc::V2(cert_v2), &[], RecheckMode::DigestOnly);
        assert!(
            !res.ok,
            "mismatched manifest must fail DigestOnly recheck: {:?}",
            res.checks
        );
        assert!(res
            .checks
            .iter()
            .any(|c| c.name == "manifest_binding" && !c.ok));
    }

    #[test]
    fn header_name_lexer_trailing_tokens_and_banned_macro_idents() {
        for (label, bad) in [
            (
                "angle_single_quote_phantom_comment",
                "#include <a'b.h> // \\' ' /*\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "digraph_angle_single_quote",
                "%:include <a'b.h> // \\' ' /*\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "multiline_comment_split_include",
                "#/*\n*/include/*\n*/<a'b.h> // \\' ' /*\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "leading_block_comment_include",
                "/* comment */ #include <a'b.h> // \\' ' /*\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "if0_quoted_header_desync",
                "#if 0\n#include \"x\\\" // \" \" /*\n#endif\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "if0_angle_header_desync",
                "#if 0\n#include <a'b.h> // \\' ' /*\n#endif\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "angle_block_comment_start",
                "#include <a/*>\nint f(void) { return 0; }\n",
            ),
            (
                "angle_double_quote",
                "#include <a\"b.h> // \\\" \" /*\n#define NDEBUG 1\n// */\nint f(void) { return 0; }\n",
            ),
            (
                "angle_backslash",
                "#include <a\\b.h>\nint f(void) { return 0; }\n",
            ),
            (
                "include_trailing_token",
                "#include <assert.h> extra_tok\nint f(void) { assert(1); return 0; }\n",
            ),
            (
                "include_trailing_comment_then_token",
                "#include <assert.h> /* c */ extra_tok\nint f(void) { assert(1); return 0; }\n",
            ),
            (
                "directive_after_multiline_comment_on_code_line",
                "int x; /*\n*/ #define FOO 1\nint f(void) { return x; }\n",
            ),
            (
                "define_banned_ident_asm",
                "#define asm 1\nint f(void) { return 0; }\n",
            ),
            (
                "define_banned_ident_cbmc",
                "#define CBMC 1\nint f(void) { return 0; }\n",
            ),
            (
                "undef_banned_ident_asm",
                "#undef asm\nint f(void) { return 0; }\n",
            ),
        ] {
            assert!(
                scan_includes("main.c", bad).is_err(),
                "{label}: expected scan_includes to reject {bad:?}"
            );
        }

        // Standard includes with trailing comments remain valid.
        for ok in [
            "#include <assert.h> // standard assert\nint f(void) { assert(1); return 0; }\n",
            "#include <assert.h> /* standard assert */\nint f(void) { assert(1); return 0; }\n",
            "/* header */ #include \"sub/helper.h\"\nint f(void) { return 0; }\n",
            "#/*\n*/include/*\n*/<assert.h>\nint f(void) { assert(1); return 0; }\n",
            "#/*\n*/include <assert.h>\nint f(void) { assert(1); return 0; }\n",
            "#include \"./helper.h\"\nint f(void) { return 0; }\n",
        ] {
            assert!(
                scan_includes("ok.c", ok).is_ok(),
                "expected scan_includes to accept {ok:?}"
            );
        }
    }

    #[test]
    fn portable_path_hygiene_and_multiline_null_directives() {
        for bad in [
            "helper.c.",
            "helper.h.",
            "helper.h ",
            "helper.h::$DATA",
            "sub./helper.h",
            "limits.h.",
            "stdint.h::$DATA",
            "NUL",
            "NUL.h",
            "AUX.h",
            "CON.rs",
            "COM0.c",
            "COM1.c",
            "COM1 .c",
            "LPT0.h",
            "LPT9.h",
            "CONIN$.h",
            "CONOUT$.h",
            "com\u{00b9}.h",
            "COM\u{00b2}.c",
            "lpt\u{00b3}.h",
            "helper.rs.",
            "helper.rs ",
            "helper.rs::$DATA",
            "foo:bar.h",
        ] {
            assert!(
                normalize_and_validate_rel_path(Path::new(bad)).is_err(),
                "expected portable path rejection for {bad:?}"
            );
        }

        for bad_inc in [
            "#include \"helper.h.\"\nint f(void) { return 0; }\n",
            "#include \"helper.h \"\nint f(void) { return 0; }\n",
            "#include \"foo:bar\"\nint f(void) { return 0; }\n",
            "#include \"NUL.h\"\nint f(void) { return 0; }\n",
            "#include \"sub./helper.h\"\nint f(void) { return 0; }\n",
            "#include <helper.h.>\nint f(void) { return 0; }\n",
            "#/*\n*/ #define NDEBUG 1\nint f(void) { return 0; }\n",
            "%:/*\n*/ #define NDEBUG 1\nint f(void) { return 0; }\n",
            "#/*\n*/#define NDEBUG 1\nint f(void) { return 0; }\n",
        ] {
            assert!(
                scan_includes("main.c", bad_inc).is_err(),
                "expected scan_includes rejection for {bad_inc:?}"
            );
        }

        // Verify materialize_unit rejects trailing-dot scratch targets before writing.
        let files = vec![
            (
                PathBuf::from("main.c"),
                b"int f(void){return 0;}\n".to_vec(),
            ),
            (PathBuf::from("helper.h."), b"int x = 1;\n".to_vec()),
        ];
        assert!(materialize_unit(&files, None).is_err());
    }

    #[test]
    fn digest_only_recheck_rejects_non_portable_manifest_paths() {
        let bin_digest = cert::sha256_bytes(b"cbmc");
        let backend = CbmcBackend {
            binary: PathBuf::from("cbmc"),
            version: "6.11.0".into(),
            binary_digest: bin_digest.clone(),
            unwind: DEFAULT_UNWIND_BOUND,
        };
        let pin = ToolchainPin {
            name: "cbmc".into(),
            version: "6.11.0".into(),
            primary_binary_digest: bin_digest.clone(),
            components: vec![ComponentPin {
                role: "cbmc".into(),
                path_hint: "cbmc".into(),
                sha256: bin_digest,
            }],
            toolchain_id: Some("cbmc-6.11.0".into()),
            command: build_toolchain_command(DEFAULT_UNWIND_BOUND),
        };
        let src_bytes = b"int target(void) { return 0; }\n";
        let rerun = CbmcRerunSpec {
            format: CBMC_RERUN_FORMAT.into(),
            entry: "target".into(),
            files: vec!["main.c".into()],
            unwind_bound: DEFAULT_UNWIND_BOUND,
            flags: MANDATORY_CBMC_FLAGS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };
        let blob = serde_json::to_vec(&rerun).expect("serialize rerun spec");
        let blob_digest = cert::sha256_bytes(&blob);
        let property = Property {
            kind: PropertyKind::Safety,
            expr: Some("assertions".into()),
            assumptions: Vec::new(),
            at: None,
        };
        let pins = vec![
            SourcePin {
                path: "main.c".into(),
                digest: cert::sha256_bytes(src_bytes),
                bytes: src_bytes.len() as u64,
            },
            SourcePin {
                path: "limits.h.".into(),
                digest: cert::sha256_bytes(b"#define INT_MAX 0\n"),
                bytes: 18,
            },
        ];
        let cert_v2 = CertificateV2::build(
            TrustTier::BoundedBmc,
            DeductiveMechanism::BoundedUnwind,
            "c".into(),
            property,
            "target".into(),
            0,
            30,
            cert::source_digest_multi(&[
                ("main.c".into(), src_bytes.to_vec()),
                ("limits.h.".into(), b"#define INT_MAX 0\n".to_vec()),
            ]),
            pins,
            Vec::new(),
            pin,
            CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: Some(true),
            },
            vec![CertV2Obligation {
                id: "target.assert.1".into(),
                target: "target".into(),
                kind: "assert".into(),
                status: ObligationStatus::Discharged,
                artifact_sha256: blob_digest,
            }],
            "",
            "cbmc",
            ArtifactKind::RerunSpec,
            &blob,
        )
        .expect("build cert");
        let res = backend.recheck(&CertificateDoc::V2(cert_v2), &[], RecheckMode::DigestOnly);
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

    #[test]
    fn reserved_header_prefixes_subdirs_and_angle_local_collisions() {
        for bad in [
            "corecrt_malloc.h",
            "corecrt_search.h",
            "corecrt_memory.h",
            "corecrt_wstring.h",
            "vcruntime_string.h",
            "inttypes.h",
            "float.h",
            "errno.h",
            "math.h",
            "ctype.h",
            "time.h",
            "stdc-predef.h",
            "features-time64.h",
            "sys/types.h",
            "bits/timesize.h",
            "gnu/stubs-64.h",
            "codeanalysis/sourceannotations.h",
            "sub/corecrt_malloc.h",
            "sub/inttypes.h",
            "INTRIN.H",
            "WINAPI_HELPER.H",
        ] {
            assert!(
                check_reserved_header_name(bad).is_err(),
                "expected check_reserved_header_name to reject {bad:?}"
            );
        }

        for ok in ["helper.h", "defs.h", "include/helper.h", "src/main.c"] {
            assert!(
                check_reserved_header_name(ok).is_ok(),
                "expected check_reserved_header_name to accept {ok:?}"
            );
        }

        let bin_digest = cert::sha256_bytes(b"cbmc");
        let backend = CbmcBackend {
            binary: PathBuf::from("cbmc"),
            version: "6.11.0".into(),
            binary_digest: bin_digest.clone(),
            unwind: DEFAULT_UNWIND_BOUND,
        };
        let prop = Property {
            kind: PropertyKind::Safety,
            expr: Some("assertions".into()),
            assumptions: Vec::new(),
            at: None,
        };

        // DigestOnly recheck rejects tampered manifests pinning reserved headers or subdirs.
        for bad_hdr in [
            "corecrt_malloc.h",
            "vcruntime_string.h",
            "inttypes.h",
            "sys/types.h",
            "bits/timesize.h",
            "stdc-predef.h",
        ] {
            let pin = ToolchainPin {
                name: "cbmc".into(),
                version: "6.11.0".into(),
                primary_binary_digest: bin_digest.clone(),
                components: vec![ComponentPin {
                    role: "cbmc".into(),
                    path_hint: "cbmc".into(),
                    sha256: bin_digest.clone(),
                }],
                toolchain_id: Some("cbmc-6.11.0".into()),
                command: build_toolchain_command(DEFAULT_UNWIND_BOUND),
            };
            let src_bytes = b"int target(void) { return 0; }\n";
            let hdr_bytes = b"/* shadowed */\n";
            let rerun = CbmcRerunSpec {
                format: CBMC_RERUN_FORMAT.into(),
                entry: "target".into(),
                files: vec!["main.c".into()],
                unwind_bound: DEFAULT_UNWIND_BOUND,
                flags: MANDATORY_CBMC_FLAGS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            };
            let blob = serde_json::to_vec(&rerun).expect("serialize rerun spec");
            let blob_digest = cert::sha256_bytes(&blob);
            let pins = vec![
                SourcePin {
                    path: "main.c".into(),
                    digest: cert::sha256_bytes(src_bytes),
                    bytes: src_bytes.len() as u64,
                },
                SourcePin {
                    path: bad_hdr.into(),
                    digest: cert::sha256_bytes(hdr_bytes),
                    bytes: hdr_bytes.len() as u64,
                },
            ];
            let cert_doc = CertificateV2::build(
                TrustTier::BoundedBmc,
                DeductiveMechanism::BoundedUnwind,
                "c".into(),
                prop.clone(),
                "target".into(),
                0,
                30,
                cert::source_digest_multi(&[
                    ("main.c".into(), src_bytes.to_vec()),
                    (bad_hdr.into(), hdr_bytes.to_vec()),
                ]),
                pins,
                Vec::new(),
                pin,
                CertificateGuards {
                    vacuity_checked: true,
                    consistency_checked: true,
                    unwinding_assertions_discharged: Some(true),
                },
                vec![CertV2Obligation {
                    id: "target.assert.1".into(),
                    target: "target".into(),
                    kind: "assert".into(),
                    status: ObligationStatus::Discharged,
                    artifact_sha256: blob_digest,
                }],
                "",
                "cbmc",
                ArtifactKind::RerunSpec,
                &blob,
            )
            .expect("build cert");
            let res = backend.recheck(&CertificateDoc::V2(cert_doc), &[], RecheckMode::DigestOnly);
            assert!(
                !res.ok
                    && res
                        .checks
                        .iter()
                        .any(|c| c.name == "manifest_binding" && !c.ok),
                "expected DigestOnly recheck to reject manifest containing {bad_hdr:?}: {:?}",
                res.checks
            );
        }

        // Angle-bracket #include targeting a unit-local file is rejected while quoted form succeeds.
        let angle_unit = BackendUnit::from_files(
            vec![
                (PathBuf::from("helper.h"), b"int h(void);\n".to_vec()),
                (
                    PathBuf::from("main.c"),
                    b"#include <helper.h>\nint f(void) { return 0; }\n".to_vec(),
                ),
            ],
            Some("f".into()),
        );
        let err = backend
            .admit(&angle_unit, &prop)
            .expect_err("angle-bracket include of unit-local helper.h must be rejected");
        assert!(
            err.to_string().contains("angle-bracket"),
            "unexpected error for angle-bracket local include: {err}"
        );

        let quoted_unit = BackendUnit::from_files(
            vec![
                (PathBuf::from("helper.h"), b"int h(void);\n".to_vec()),
                (
                    PathBuf::from("main.c"),
                    b"#include \"helper.h\"\nint f(void) { return 0; }\n".to_vec(),
                ),
            ],
            Some("f".into()),
        );
        assert!(
            backend.admit(&quoted_unit, &prop).is_ok(),
            "quoted include of unit-local helper.h must succeed"
        );

        // Host include directory discovery finds real system headers and refuses collisions
        // without leaking host filesystem paths.
        let sys_dirs = host_system_include_dirs();
        #[cfg(windows)]
        assert!(
            !sys_dirs.is_empty(),
            "expected non-empty host system include dirs on Windows"
        );
        if let Some((dir, header_name)) = sys_dirs.iter().find_map(|d| {
            let entries = std::fs::read_dir(d).ok()?;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                        if name.ends_with(".h") {
                            return Some((d.clone(), name.to_string()));
                        }
                    }
                }
            }
            None
        }) {
            let err = check_host_system_header_shadow(&header_name)
                .expect_err("real host header must be rejected");
            let dir_str = dir.to_string_lossy();
            assert!(
                !err.contains(dir_str.as_ref()),
                "shadow error message must not leak host include directory path: {err}"
            );
        }
    }
}

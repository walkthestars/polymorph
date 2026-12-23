//! The proof gate: AIS as the highest deterministic gate in the drive.
//!
//! Hierarchy: `proof > tests > LSP > LLM review`. A fix turn that
//! leaves the verified unit unproved cannot pass, even if the reviewer liked the
//! diff — the reviewer never sees this finding until the harness injects it, so
//! "the model said it looks right" cannot outvote a refuted obligation.
//!
//! Backends are resolved lazily through [`polymorph_ais::backend::BackendRegistry`]:
//! `smtlib2` (over `ais-core`), `verus` (over native Rust), and `cbmc` (over
//! native C, bounded model checking). When `smtlib2` checks a companion `.ais`
//! model alongside non-`.ais` target artifacts, the effective trust tier is
//! reported honestly as `modelled` rather than `formal_deductive`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use polymorph_ais::backend::{BackendDescriptor, BackendRegistry, ProofBackend, SmtLib2Backend};
use polymorph_ais::cbmc_backend::CbmcBackend;
use polymorph_ais::cert::{CertificateDoc, TrustTier};
use polymorph_ais::solver::{Checker, SolverSpec};
use polymorph_ais::verus_backend::VerusBackend;
use polymorph_core::{path_guard, Finding, Severity};

use crate::binding::HarnessGate;

/// The gate's last word, for the event ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofSummary {
    /// `proved` / `disproved` / `budget_exhausted` / …
    pub verdict: String,
    /// Taxonomy class, when the verdict was not a pass.
    pub class: Option<String>,
    /// `sha256:` of the certificate, when one was produced.
    pub certificate_digest: Option<String>,
    /// Solver wall clock this invocation spent, in milliseconds.
    pub solver_ms: u64,
    /// One line a human can read.
    pub summary: String,
    /// Honest trust tier (`formal_deductive`, `bounded_bmc`, `modelled`, or `none`).
    pub trust_tier: String,
    /// Backend identifier (`smtlib2`, `verus`, `cbmc`, ...).
    pub backend: String,
}

/// Compute the honest trust tier for a backend run against `target_artifacts`.
///
/// When `smtlib2` proves an `ais-core` / `ais` unit alongside any non-`.ais`
/// target file (such as `.rs`, `.py`, `.c`, `.h`, `.ts`, `.js`, `.go`, or
/// `.java`), the proof covers a companion model rather than the target
/// implementation itself, so the effective tier is downgraded to `Modelled`.
pub fn effective_trust_tier(desc: &BackendDescriptor, target_artifacts: &[PathBuf]) -> TrustTier {
    effective_trust_tier_with_diff(desc, target_artifacts, false)
}

/// Compute the honest trust tier, accounting for `--diff` mode where non-`.ais`
/// files may be discovered dynamically across rounds.
pub fn effective_trust_tier_with_diff(
    desc: &BackendDescriptor,
    target_artifacts: &[PathBuf],
    diff_mode: bool,
) -> TrustTier {
    if desc.id == "smtlib2"
        && (diff_mode
            || target_artifacts.iter().any(|p| {
                !p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("ais"))
            }))
    {
        TrustTier::Modelled
    } else {
        desc.trust_tier
    }
}

fn trust_tier_str(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::FormalDeductive => "formal_deductive",
        TrustTier::BoundedBmc => "bounded_bmc",
        TrustTier::Modelled => "modelled",
    }
}

/// Shared state of the proof gate: the request, optional verifier overrides,
/// companion target artifacts, and the invocation history.
pub struct ProofGate {
    request: polymorph_ais::Request,
    checker: Option<Checker>,
    solver_override: Option<SolverSpec>,
    backend_override: Option<Arc<dyn ProofBackend>>,
    target_artifacts: std::sync::Mutex<Vec<PathBuf>>,
    diff_mode: bool,
    cbmc_unwind: Option<usize>,
    bmc_depth: usize,
    /// One summary per invocation, in order; the last is the gate's verdict.
    history: std::sync::Mutex<Vec<ProofSummary>>,
    /// The on-disk files the last certificate pins, as `(canonical_path, digest)`.
    /// `None` when the last invocation produced no certificate.
    proved_sources: std::sync::Mutex<Option<Vec<(PathBuf, String)>>>,
}

impl std::fmt::Debug for ProofGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProofGate")
            .field("function", &self.request.source.entry)
            .field("backend", &self.request.backend.name)
            .field("checker", &self.checker.as_ref().map(|c| &c.binary))
            .finish()
    }
}

impl ProofGate {
    /// Build a gate over one request and one pre-resolved SMT-LIB2 checker.
    pub fn new(request: polymorph_ais::Request, checker: Checker, bmc_depth: usize) -> Self {
        Self {
            request,
            checker: Some(checker),
            solver_override: None,
            backend_override: None,
            target_artifacts: std::sync::Mutex::new(Vec::new()),
            diff_mode: false,
            cbmc_unwind: None,
            bmc_depth: bmc_depth.clamp(1, 32),
            history: std::sync::Mutex::new(Vec::new()),
            proved_sources: std::sync::Mutex::new(None),
        }
    }

    /// Build a gate that resolves its backend lazily in [`ProofGate::check`]
    /// using [`BackendRegistry::resolve`].
    pub fn from_request(
        request: polymorph_ais::Request,
        solver_override: Option<SolverSpec>,
        bmc_depth: usize,
    ) -> Self {
        Self {
            request,
            checker: None,
            solver_override,
            backend_override: None,
            target_artifacts: std::sync::Mutex::new(Vec::new()),
            diff_mode: false,
            cbmc_unwind: None,
            bmc_depth: bmc_depth.clamp(1, 32),
            history: std::sync::Mutex::new(Vec::new()),
            proved_sources: std::sync::Mutex::new(None),
        }
    }

    /// Attach the drive's target artifact paths so companion `.ais` models over
    /// non-`.ais` files are honestly classified as `modelled`.
    pub fn with_target_artifacts(self, paths: Vec<PathBuf>) -> Self {
        self.set_target_artifacts(paths);
        self
    }

    /// Replace the tracked target artifact paths dynamically (e.g. after
    /// expanding globs or `--diff` discoveries).
    pub fn set_target_artifacts(&self, paths: Vec<PathBuf>) {
        if let Ok(mut guard) = self.target_artifacts.lock() {
            *guard = paths;
        }
    }

    /// Extend the tracked target artifact paths dynamically, skipping duplicates.
    pub fn add_target_artifacts(&self, paths: impl IntoIterator<Item = PathBuf>) {
        if let Ok(mut guard) = self.target_artifacts.lock() {
            for p in paths {
                if !guard.contains(&p) {
                    guard.push(p);
                }
            }
        }
    }

    /// Mark whether this drive reviews a git `--diff`, so companion `.ais`
    /// models without an explicit `.ais`-only target list are honestly reported
    /// as `modelled`.
    pub fn with_diff_mode(mut self, diff_mode: bool) -> Self {
        self.diff_mode = diff_mode;
        self
    }

    /// Inject a concrete [`ProofBackend`] implementation (primarily for tests).
    pub fn with_backend(mut self, backend: Arc<dyn ProofBackend>) -> Self {
        self.backend_override = Some(backend);
        self
    }

    /// Override the loop unwind bound used when resolving the `cbmc` backend.
    pub fn with_cbmc_unwind(mut self, unwind: usize) -> Self {
        self.cbmc_unwind = Some(unwind.max(1));
        self
    }

    /// Record a pre-execution failure summary, clear any prior source pin, and
    /// emit a single blocking veto finding tagged with `proof-gate:<backend_id>`.
    fn fail_closed(
        &self,
        backend_id: &str,
        trust_tier: &str,
        class: &str,
        message: String,
    ) -> Vec<Finding> {
        let summary = ProofSummary {
            verdict: "unsupported".to_string(),
            class: Some(class.to_string()),
            certificate_digest: None,
            solver_ms: 0,
            summary: format!("{class}: {message}"),
            trust_tier: trust_tier.to_string(),
            backend: backend_id.to_string(),
        };
        if let Ok(mut history) = self.history.lock() {
            history.push(summary);
        }
        if let Ok(mut sources) = self.proved_sources.lock() {
            *sources = None;
        }
        vec![Finding {
            severity: Severity::P1,
            file: format!("proof-gate:{backend_id}"),
            line: None,
            issue: format!(
                "Proof gate (harness-observed): verdict `unsupported`, class `{class}`: {message}"
            ),
            proposed_fix:
                "Repair the proof request paths or backend configuration, then re-run the drive."
                    .to_string(),
        }]
    }

    /// Run the resolved proof backend once in `workdir`, record the summary,
    /// and return the veto findings (empty = the unit is proved).
    pub async fn check(&self, workdir: &Path) -> Vec<Finding> {
        let mut request = self.request.clone();

        let desc = match BackendRegistry::resolve(&request.source.language, &request.backend.name) {
            Ok(d) => d,
            Err(err) => {
                let raw_name = request.backend.name.trim().to_ascii_lowercase();
                let fallback_id = if raw_name.is_empty() {
                    "ais".to_string()
                } else {
                    raw_name
                };
                return self.fail_closed(&fallback_id, "none", "unsupported_feature", err);
            }
        };

        let backend_id = desc.id;
        let targets = self
            .target_artifacts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let trust_tier = trust_tier_str(effective_trust_tier_with_diff(
            desc,
            &targets,
            self.diff_mode,
        ));

        // Enforce canonical workdir containment on every on-disk source file
        // before resolving or invoking any backend binary.
        let mut on_disk_map: BTreeMap<String, PathBuf> = BTreeMap::new();
        let has_on_disk = request.source.files.iter().any(|f| f.text.is_none());
        let canon_workdir = if has_on_disk {
            match std::fs::canonicalize(workdir) {
                Ok(p) => Some(p),
                Err(err) => {
                    return self.fail_closed(
                        backend_id,
                        trust_tier,
                        "unsupported_feature",
                        format!(
                            "cannot canonicalize proof gate workdir {:?}: {err}",
                            workdir.display()
                        ),
                    );
                }
            }
        } else {
            None
        };

        for file in &mut request.source.files {
            if file.text.is_some() {
                continue;
            }
            let raw_path = file.path.clone();
            let canon_path = match path_guard::contain_within(workdir, Path::new(&raw_path)) {
                Ok(p) => p,
                Err(err) => {
                    return self.fail_closed(
                        backend_id,
                        trust_tier,
                        "unsupported_feature",
                        format!("source file path {raw_path:?} rejected: {err}"),
                    );
                }
            };
            let rel_path = match rel_path_for_backend(
                &raw_path,
                &canon_path,
                canon_workdir.as_deref().expect("canonicalized above"),
            ) {
                Ok(r) => r,
                Err(err) => {
                    return self.fail_closed(
                        backend_id,
                        trust_tier,
                        "unsupported_feature",
                        format!("source file path {raw_path:?} rejected: {err}"),
                    );
                }
            };
            let bytes = match std::fs::read(&canon_path) {
                Ok(b) => b,
                Err(err) => {
                    return self.fail_closed(
                        backend_id,
                        trust_tier,
                        "unsupported_feature",
                        format!("cannot read contained source file {rel_path:?}: {err}"),
                    );
                }
            };
            let text = match String::from_utf8(bytes) {
                Ok(t) => t,
                Err(err) => {
                    return self.fail_closed(
                        backend_id,
                        trust_tier,
                        "unsupported_feature",
                        format!("source file {rel_path:?} is not valid UTF-8: {err}"),
                    );
                }
            };
            file.path = rel_path.clone();
            file.text = Some(text);
            on_disk_map.insert(rel_path, canon_path);
        }

        let backend = match self.resolve_backend(backend_id, &request) {
            Ok(b) => b,
            Err(err) => {
                return self.fail_closed(backend_id, trust_tier, "unsupported_feature", err);
            }
        };

        let mut cfg = polymorph_ais::driver::BackendDriverConfig::deterministic();
        cfg.bmc_depth = self.bmc_depth;
        let out = polymorph_ais::driver::run_with_backend(request.clone(), backend, cfg).await;
        let findings = proof_findings_for_backend(&out.response, backend_id);

        // Inline-text files travel with the request; only files read from the
        // workdir can later go missing, so only those are pinned here.
        let (certificate_digest, proved_sources) =
            extract_certificate_pins(out.certificate_doc.as_ref(), &on_disk_map);

        let summary = ProofSummary {
            verdict: out.response.verdict.as_str().to_string(),
            class: out
                .response
                .failure
                .as_ref()
                .map(|f| f.class.as_str().to_string()),
            certificate_digest,
            solver_ms: out.response.cost.solver_ms,
            summary: match &out.response.failure {
                Some(f) => format!("{}: {}", f.class.as_str(), f.message),
                None => "all obligations discharged".to_string(),
            },
            trust_tier: trust_tier.to_string(),
            backend: backend_id.to_string(),
        };
        if let Ok(mut history) = self.history.lock() {
            history.push(summary);
        }
        if let Ok(mut sources) = self.proved_sources.lock() {
            *sources = proved_sources;
        }
        findings
    }

    fn resolve_backend(
        &self,
        backend_id: &str,
        request: &polymorph_ais::Request,
    ) -> Result<Arc<dyn ProofBackend>, String> {
        if let Some(backend) = &self.backend_override {
            return Ok(Arc::clone(backend));
        }
        match backend_id {
            "smtlib2" => {
                let checker = match &self.checker {
                    Some(c) => c.clone(),
                    None => {
                        let timeout = Duration::from_secs(request.budget.solver_timeout_s.max(1));
                        let spec = self
                            .solver_override
                            .clone()
                            .unwrap_or_else(|| SolverSpec::z3(timeout));
                        Checker::resolve(spec)?
                    }
                };
                Ok(Arc::new(SmtLib2Backend::new(checker)))
            }
            "verus" => Ok(Arc::new(VerusBackend::resolve()?)),
            "cbmc" => {
                let mut backend = CbmcBackend::resolve()?;
                if let Some(unwind) = self.cbmc_unwind {
                    backend = backend.with_unwind(unwind);
                }
                Ok(Arc::new(backend))
            }
            other => Err(format!("backend {other:?} is not supported by ProofGate")),
        }
    }

    /// The last result, if the gate has run.
    pub fn summary(&self) -> Option<ProofSummary> {
        self.history.lock().ok().and_then(|h| h.last().cloned())
    }

    /// Every invocation's result, in order.
    pub fn history(&self) -> Vec<ProofSummary> {
        self.history.lock().map(|h| h.clone()).unwrap_or_default()
    }

    /// Whether the bytes the last certificate was proved over are still on
    /// disk, re-read now. A drive that halts rolls its tree back (or discards
    /// its worktree), so a certificate from a mid-drive round can outlive its
    /// source; the ledger says so instead of implying the tree is proved.
    /// `None` when the last invocation produced no certificate.
    pub fn certificate_source_present(&self) -> Option<bool> {
        let sources = self.proved_sources.lock().ok()?.clone()?;
        Some(sources.iter().all(|(path, digest)| {
            std::fs::read(path)
                .map(|bytes| polymorph_ais::cert::sha256_bytes(&bytes) == *digest)
                .unwrap_or(false)
        }))
    }
}

/// Produce a validated POSIX relative path for a contained on-disk source file.
fn rel_path_for_backend(
    raw: &str,
    canon_path: &Path,
    canon_workdir: &Path,
) -> Result<String, String> {
    let raw_p = Path::new(raw);
    let rel_raw = if raw_p.is_absolute() {
        canon_path
            .strip_prefix(canon_workdir)
            .map_err(|_| {
                format!(
                    "contained path escaped workdir {:?}",
                    canon_workdir.display()
                )
            })?
            .to_string_lossy()
            .into_owned()
    } else {
        raw.to_string()
    };
    path_guard::validate_rel_path_hygiene(&rel_raw).map_err(|e| e.to_string())
}

/// Extract `(certificate_digest, on_disk_source_pins)` from a versioned certificate.
fn extract_certificate_pins(
    doc: Option<&CertificateDoc>,
    on_disk_map: &BTreeMap<String, PathBuf>,
) -> (Option<String>, Option<Vec<(PathBuf, String)>>) {
    let Some(doc) = doc else {
        return (None, None);
    };
    let (digest, source_files) = match doc {
        CertificateDoc::V1(c) => (c.digest.clone(), &c.body.source_files),
        CertificateDoc::V2(c) => (c.digest.clone(), &c.body.source_files),
    };
    let pins = source_files
        .iter()
        .filter_map(|pin| {
            let norm = path_guard::normalize_rel_path(&pin.path);
            on_disk_map
                .get(&norm)
                .map(|canon| (canon.clone(), pin.digest.clone()))
        })
        .collect();
    (Some(digest), Some(pins))
}

/// The veto findings for one response, tagged with `proof-gate:<backend_id>`.
///
/// A `proved` verdict without a certificate is treated exactly like a failure:
/// the certificate is the artifact, and an unbacked claim is not evidence.
pub fn proof_findings_for_backend(
    response: &polymorph_ais::Response,
    backend_id: &str,
) -> Vec<Finding> {
    if response.verdict.is_pass() && response.certificate.is_some() {
        return Vec::new();
    }
    let (class, message) = match &response.failure {
        Some(f) => (f.class.as_str(), f.message.clone()),
        None => (
            "missing_certificate",
            "the checker reported a pass without a certificate".to_string(),
        ),
    };
    let mut issue = format!(
        "Proof gate (harness-observed): verdict `{}`, class `{}`: {}",
        response.verdict.as_str(),
        class,
        message
    );
    if let Some(ce) = response
        .counterexamples
        .iter()
        .find(|c| c.witnessed)
        .or_else(|| response.counterexamples.first())
    {
        issue.push_str(&format!(
            " Counterexample on {}: {}",
            ce.obligation,
            ce.values
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    let tag = if backend_id.trim().is_empty() {
        "ais"
    } else {
        backend_id.trim()
    };
    vec![Finding {
        severity: Severity::P1,
        file: format!("proof-gate:{tag}"),
        line: None,
        issue,
        proposed_fix: if response
            .failure
            .as_ref()
            .map(|f| f.needs_human)
            .unwrap_or(false)
        {
            "This needs a human: the property or the code is wrong, and weakening the claim is not \
             an option the harness may take."
                .to_string()
        } else {
            "Repair the code or the annotations so every obligation discharges, then re-run the \
             drive."
                .to_string()
        },
    }]
}

/// The veto findings for one response, deriving `backend_id` from
/// `response.provenance.backend` when non-empty and not `"none"`, else `"ais"`.
pub fn proof_findings(response: &polymorph_ais::Response) -> Vec<Finding> {
    let backend = response.provenance.backend.trim();
    let backend_id = if backend.is_empty() || backend.eq_ignore_ascii_case("none") {
        "ais"
    } else {
        backend
    };
    proof_findings_for_backend(response, backend_id)
}

/// Default `Finding.file` of proof-gate findings when no backend name is present:
/// not a path, so the evidence block's file-existence check does not try to open it.
pub const PROOF_FINDING_FILE: &str = "proof-gate:ais";

/// Fixer-side decorator: run the inner turn, then re-check the verified unit and
/// record the veto findings on the shared harness gate.
pub struct ProofGateRunner {
    /// The turn runner to decorate.
    pub inner: Arc<dyn polymorph_delegate::TurnRunner>,
    /// The shared harness gate the reviewer reads.
    pub gate: Arc<HarnessGate>,
    /// The proof gate itself.
    pub proof: Arc<ProofGate>,
}

#[async_trait]
impl polymorph_delegate::TurnRunner for ProofGateRunner {
    async fn run_turn(
        &self,
        ctx: polymorph_delegate::TurnContext,
    ) -> anyhow::Result<polymorph_delegate::TurnOutput> {
        let workdir = ctx.workdir.as_path().to_path_buf();
        let out = self.inner.run_turn(ctx).await;
        // A failed turn clears the veto: the loop escalates on executor failure,
        // and a stale proof finding would misattribute the cause.
        let veto = match &out {
            Ok(_) => self.proof.check(&workdir).await,
            Err(_) => Vec::new(),
        };
        self.gate.record(veto);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use polymorph_ais::types::{
        Budget, Determinism, Failure, FailureClass, FileSpec, Property, PropertyKind, Request,
        Response, Source, Verdict,
    };

    fn response(verdict: Verdict, with_cert: bool) -> Response {
        Response {
            verdict,
            inferred: false,
            annotations: Vec::new(),
            certificate: with_cert.then(|| polymorph_ais::types::CertificateRef {
                format: "ais-cert-v1".into(),
                checker: "smtlib2".into(),
                blob: "AA==".into(),
                digest: "sha256:00".into(),
            }),
            counterexamples: Vec::new(),
            rounds: Vec::new(),
            cost: Default::default(),
            provenance: Default::default(),
            failure: None,
        }
    }

    #[test]
    fn a_proved_verdict_with_a_certificate_is_no_finding() {
        assert!(proof_findings(&response(Verdict::Proved, true)).is_empty());
    }

    #[test]
    fn a_proved_verdict_without_a_certificate_is_a_veto() {
        let f = proof_findings(&response(Verdict::Proved, false));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::P1);
        assert_eq!(f[0].file, "proof-gate:ais");
        assert!(f[0].issue.contains("missing_certificate"), "{:?}", f[0]);
    }

    #[test]
    fn a_failure_names_its_class_and_escalation() {
        let mut r = response(Verdict::Disproved, false);
        r.provenance.backend = "verus".into();
        r.failure = Some(Failure {
            class: FailureClass::SpecBug,
            message: "a real execution violates the property".into(),
            obligations: vec!["fn.post0".into()],
            needs_human: true,
        });
        let f = proof_findings(&r);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].file, "proof-gate:verus");
        assert!(f[0].issue.contains("spec_bug"), "{:?}", f[0]);
        assert!(f[0].proposed_fix.contains("needs a human"), "{:?}", f[0]);
    }

    #[test]
    fn companion_ais_model_alongside_non_ais_target_is_modelled() {
        let smt = BackendRegistry::resolve("ais-core", "smtlib2").unwrap();
        let verus = BackendRegistry::resolve("rust", "verus").unwrap();
        let cbmc = BackendRegistry::resolve("c", "cbmc").unwrap();

        assert_eq!(effective_trust_tier(smt, &[]), TrustTier::FormalDeductive);
        assert_eq!(
            effective_trust_tier(smt, &[PathBuf::from("spec.ais")]),
            TrustTier::FormalDeductive
        );
        assert_eq!(
            effective_trust_tier(smt, &[PathBuf::from("src/lib.rs")]),
            TrustTier::Modelled
        );
        assert_eq!(
            effective_trust_tier(smt, &[PathBuf::from("spec.ais"), PathBuf::from("app.py")]),
            TrustTier::Modelled
        );
        assert_eq!(
            effective_trust_tier(smt, &[PathBuf::from("src/main.c")]),
            TrustTier::Modelled
        );
        assert_eq!(
            effective_trust_tier(verus, &[PathBuf::from("src/lib.rs")]),
            TrustTier::FormalDeductive
        );
        assert_eq!(
            effective_trust_tier(cbmc, &[PathBuf::from("src/main.c")]),
            TrustTier::BoundedBmc
        );
        // Diff mode downgrades companion smtlib2 models even when declared list is empty.
        assert_eq!(
            effective_trust_tier_with_diff(smt, &[], true),
            TrustTier::Modelled
        );
        assert_eq!(
            effective_trust_tier_with_diff(verus, &[], true),
            TrustTier::FormalDeductive
        );
        // Dynamic update helpers mutate target_artifacts safely.
        let gate = ProofGate::from_request(request_for("fn f() -> int { return 1; }\n"), None, 4);
        gate.add_target_artifacts([PathBuf::from("src/lib.rs"), PathBuf::from("src/lib.rs")]);
        assert_eq!(gate.target_artifacts.lock().unwrap().len(), 1);
        gate.set_target_artifacts(vec![PathBuf::from("spec.ais")]);
        assert_eq!(
            *gate.target_artifacts.lock().unwrap(),
            vec![PathBuf::from("spec.ais")]
        );
    }

    #[test]
    fn proof_findings_for_backend_tags_file() {
        let r = response(Verdict::Disproved, false);
        assert_eq!(
            proof_findings_for_backend(&r, "smtlib2")[0].file,
            "proof-gate:smtlib2"
        );
        assert_eq!(
            proof_findings_for_backend(&r, "verus")[0].file,
            "proof-gate:verus"
        );
        assert_eq!(
            proof_findings_for_backend(&r, "cbmc")[0].file,
            "proof-gate:cbmc"
        );
    }

    fn request_for(text: &str) -> Request {
        Request {
            source: Source {
                language: "ais-core".into(),
                files: vec![FileSpec {
                    path: "unit.ais".into(),
                    text: Some(text.to_string()),
                }],
                entry: None,
            },
            property: Property {
                kind: PropertyKind::Postcondition,
                expr: None,
                assumptions: Vec::new(),
                at: None,
            },
            backend: polymorph_ais::types::BackendSpec {
                name: "smtlib2".into(),
                binary: None,
                version: None,
            },
            budget: Budget {
                max_rounds: 2,
                solver_timeout_s: 20,
                token_budget: 0,
                total_wall_s: 120,
            },
            determinism: Determinism::default(),
            emit: Vec::new(),
        }
    }

    #[tokio::test]
    async fn the_gate_proves_a_good_unit_and_vetoes_a_false_property() {
        // Skips without a system `z3` (CI sets POLYMORPH_REQUIRE_Z3=1 to fail
        // instead); the fake-solver tests in `tests/` cover the gate offline.
        let checker = match polymorph_ais::solver::Checker::resolve(
            polymorph_ais::solver::SolverSpec::z3(std::time::Duration::from_secs(20)),
        ) {
            Ok(c) => c,
            Err(e) if std::env::var_os("POLYMORPH_REQUIRE_Z3").is_none() => {
                eprintln!("SKIPPED the_gate_proves_a_good_unit_and_vetoes_a_false_property: {e}");
                return;
            }
            Err(e) => panic!("POLYMORPH_REQUIRE_Z3 is set but no `z3` resolved: {e}"),
        };
        let dir = tempfile::tempdir().unwrap();
        let good = "fn inc(x: int) -> int\n  ensures result == x + 1\n{\n  return x + 1;\n}\n";
        let gate = ProofGate::new(request_for(good), checker.clone(), 4);
        let findings = gate.check(dir.path()).await;
        assert!(findings.is_empty(), "good unit vetoed: {findings:?}");
        let summary = gate.summary().expect("summary recorded");
        assert_eq!(summary.verdict, "proved");
        assert_eq!(summary.backend, "smtlib2");
        assert_eq!(summary.trust_tier, "formal_deductive");
        assert!(summary.certificate_digest.is_some());

        let mut bad_request = request_for(good);
        bad_request.property.expr = Some("result == x + 2".into());
        let gate = ProofGate::new(bad_request, checker, 4);
        let findings = gate.check(dir.path()).await;
        assert_eq!(findings.len(), 1, "false property not vetoed");
        assert_eq!(findings[0].file, "proof-gate:smtlib2");
        assert!(findings[0].issue.contains("disproved"), "{:?}", findings[0]);
        let summary = gate.summary().unwrap();
        assert_eq!(summary.verdict, "disproved");
        assert_eq!(summary.backend, "smtlib2");
        assert_eq!(summary.trust_tier, "formal_deductive");
    }
}

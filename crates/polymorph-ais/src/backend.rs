//! Backend contract: the language-agnostic [`ProofBackend`] trait, static
//! [`BackendRegistry`], and the shipped [`SmtLib2Backend`] over `ais-core`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use crate::cert::{self, Certificate, RecheckMode, RecheckOutcome, SourcePin};
use crate::classify::{self, Assessment, BmcResult, Outcome};
use crate::ir::Program;
use crate::propose::{self, HeuristicProposer, LoopBrief, Proposal};
use crate::solver::{BatchItem, Checker, Sat};
use crate::types::{
    Annotation, Counterexample, FailureClass, Obligation, ObligationStatus, Property, PropertyKind,
    Request, Verdict,
};
use crate::vc::{self, Goal, VcSet};

pub use crate::cert::{
    ArtifactKind, CertV2Obligation, CertificateDoc, CertificateGuards, CertificateV2,
    CertificateV2Body, ComponentPin, DeductiveMechanism, RecheckV2Recipe, ToolchainPin, TrustTier,
};

/// Legacy capability descriptor preserved for existing callers.
pub struct Capabilities;

impl Capabilities {
    /// Backend family name.
    pub fn name(&self) -> &'static str {
        "smtlib2"
    }
    /// Accepted source languages.
    pub fn languages(&self) -> Vec<&'static str> {
        vec!["ais-core"]
    }
    /// Declared fragment limits, so a caller can fail fast.
    pub fn limits(&self) -> Vec<&'static str> {
        vec![
            "no concurrency",
            "no heap or aliasing beyond integer arrays",
            "no floating point",
            "no pointers or references",
            "no ghost code; `old(...)`, calls and `lemma` blocks parse but are refused as an expressiveness ceiling",
            "unbounded integer arithmetic (SMT `Int`), not machine words",
        ]
    }
}

/// Legacy resolved backend wrapper preserved for existing callers.
pub struct Backend {
    /// The pinned checker.
    pub checker: Checker,
    /// What it accepts.
    pub capabilities: Capabilities,
}

impl Backend {
    /// Wrap a resolved checker.
    pub fn new(checker: Checker) -> Self {
        Self {
            checker,
            capabilities: Capabilities,
        }
    }
}

/// Structured capability metadata declared by a [`ProofBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendCapabilities {
    /// Stable backend identifier (`smtlib2`, `verus`, `cbmc`, ...).
    pub name: &'static str,
    /// Source languages accepted by this backend.
    pub languages: Vec<&'static str>,
    /// Honest trust tier of proofs produced by this backend.
    pub trust_tier: TrustTier,
    /// Checking mechanism used to establish verdicts.
    pub mechanism: DeductiveMechanism,
    /// Declared fragment limits so callers can fail fast.
    pub limits: Vec<&'static str>,
}

/// Multi-file unit preserving exact relative paths and byte boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendUnit {
    /// Ordered `(path, bytes)` entries.
    pub files: Vec<(PathBuf, Vec<u8>)>,
    /// Optional entry function symbol.
    pub entry: Option<String>,
    /// Per-file SHA-256 and byte-length pins.
    pub source_pins: Vec<SourcePin>,
    /// Length-prefixed multi-file digest:
    /// `sha256(for (p, b) in sorted files: u64_be(p.len()) || p || u64_be(b.len()) || b)`.
    pub source_digest: String,
}

impl BackendUnit {
    /// Construct a unit from raw `(path, bytes)` pairs, computing per-file pins
    /// and the length-prefixed multi-file `source_digest`.
    pub fn from_files(files: Vec<(PathBuf, Vec<u8>)>, entry: Option<String>) -> Self {
        let mut normalized: Vec<(String, Vec<u8>)> = files
            .iter()
            .map(|(p, b)| (p.to_string_lossy().replace('\\', "/"), b.clone()))
            .collect();
        normalized.sort_by(|a, b| a.0.cmp(&b.0));
        let source_pins: Vec<SourcePin> = normalized
            .iter()
            .map(|(path, bytes)| SourcePin {
                path: path.clone(),
                digest: cert::sha256_bytes(bytes),
                bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            })
            .collect();
        let source_digest = cert::source_digest_multi(&normalized);
        Self {
            files,
            entry,
            source_pins,
            source_digest,
        }
    }

    /// Load a [`BackendUnit`] from a [`Request`], preserving request file order.
    pub fn from_request(req: &Request) -> Result<Self, String> {
        let mut files = Vec::with_capacity(req.source.files.len());
        for f in &req.source.files {
            let bytes = match &f.text {
                Some(t) => t.as_bytes().to_vec(),
                None => std::fs::read(&f.path)
                    .map_err(|e| format!("cannot read source {:?}: {e}", f.path))?,
            };
            files.push((PathBuf::from(&f.path), bytes));
        }
        Ok(Self::from_files(files, req.source.entry.clone()))
    }
}

/// Reason a backend refused a unit before running verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdmitError {
    #[error("{message}")]
    Unsupported { message: String },
    #[error("{message}")]
    Ceiling { message: String },
    #[error("{message}")]
    Malformed { message: String },
}

impl AdmitError {
    /// Map this admission failure to the crate's failure taxonomy.
    pub fn class(&self) -> FailureClass {
        match self {
            AdmitError::Unsupported { .. } => FailureClass::UnsupportedFeature,
            AdmitError::Ceiling { .. } => FailureClass::ExpressivenessCeiling,
            AdmitError::Malformed { .. } => FailureClass::ProposerMalformed,
        }
    }
}

/// Backend-prepared unit carried through the driver loop.
#[derive(Debug, Clone)]
pub struct PreparedUnit {
    /// Resolved entry symbol.
    pub entry: String,
    /// Normalized source language.
    pub language: String,
    /// Original multi-file unit with length-prefixed `source_digest`.
    pub unit: BackendUnit,
    /// Requested property.
    pub property: Property,
    /// Parsed `ais-core` program, when applicable.
    pub program: Option<Program>,
    /// Normalized `ais-core` goal, when applicable.
    pub goal: Option<Goal>,
    /// Joined UTF-8 source text for backends that operate over a single buffer.
    pub source_text: String,
    /// Legacy v1 `\n`-joined digest (used only for byte-identical v1 certificates).
    pub legacy_source_digest: String,
    /// Legacy v1 per-file pins in original request order.
    pub legacy_source_pins: Vec<SourcePin>,
    /// Currently applied annotations.
    pub annotations: Vec<Annotation>,
}

/// Result of backend precheck (vacuity and fragment checks before solving).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Precheck {
    Consistent,
    Inconsistent(String),
    Unknown(String),
    Ceiling(String),
    Error(String),
}

/// Result of checking a prepared unit once inside the driver loop.
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Verification obligations checked in this round.
    pub obligations: Vec<Obligation>,
    /// Per-obligation status keyed by obligation id.
    pub outcomes: BTreeMap<String, ObligationStatus>,
    /// Structured counterexamples extracted from refuted obligations.
    pub counterexamples: Vec<Counterexample>,
    /// Loop/target ids whose invariant/consistency probe proved contradictory.
    pub contradictory: Vec<String>,
    /// Loop/target ids whose consistency probe returned `unknown`/timeout.
    pub undecided_consistency: Vec<String>,
    /// Loop/target ids whose consistency probe errored.
    pub errored_consistency: Vec<String>,
    /// Verifier wall-clock time attributed to this check in milliseconds.
    pub solver_ms: u64,
    /// Line-oriented transcript digested into the certificate.
    pub transcript: String,
    /// Classification computed by the backend for this round.
    pub assessment: Assessment,
    /// Elaborated verification condition set when applicable (`smtlib2`).
    pub vc: Option<VcSet>,
}

/// Result of Houdini-style candidate pruning, when supported by a backend.
#[derive(Debug, Clone)]
pub struct HoudiniResult {
    pub unit: PreparedUnit,
    pub annotations: Vec<Annotation>,
    pub solver_ms: u64,
}

/// Language-agnostic proof backend contract.
pub trait ProofBackend: Send + Sync {
    /// Static capability metadata for this backend.
    fn capabilities(&self) -> BackendCapabilities;

    /// Pinned toolchain metadata for provenance and certificates.
    fn toolchain_pin(&self) -> ToolchainPin;

    /// Admit and parse a source unit and property before spending budget.
    fn admit(&self, unit: &BackendUnit, property: &Property) -> Result<PreparedUnit, AdmitError>;

    /// Describe loop/proof targets for untrusted proposers.
    fn describe_targets(&self, unit: &PreparedUnit) -> Vec<LoopBrief>;

    /// Check satisfiability of preconditions and pre-solve fragment constraints.
    fn precheck(&self, unit: &PreparedUnit, timeout: Duration, seed: u64) -> Precheck;

    /// Return non-prunable caller-supplied baseline annotations on the unit.
    fn baseline_annotations(&self, _unit: &PreparedUnit) -> Vec<Annotation> {
        Vec::new()
    }

    /// Optional deterministic initial proposal when `use_pool` is enabled.
    fn default_proposal(&self, _unit: &PreparedUnit) -> Option<Proposal> {
        None
    }

    /// Apply candidate annotations to produce an updated prepared unit.
    fn apply_annotations(
        &self,
        unit: &PreparedUnit,
        annotations: &[Annotation],
    ) -> Result<PreparedUnit, String>;

    /// Optional Houdini pruning pass over candidate annotations.
    fn houdini_prune(
        &self,
        _unit: &PreparedUnit,
        _annotations: &[Annotation],
        _fixed: &BTreeMap<String, usize>,
        _timeout: Duration,
        _seed: u64,
    ) -> Option<HoudiniResult> {
        None
    }

    /// Check every obligation of `unit` and return structured outcomes.
    fn check(&self, unit: &PreparedUnit, timeout: Duration, seed: u64) -> CheckResult;

    /// Optional bounded model check to distinguish weak invariants from real bugs.
    fn bmc_check(
        &self,
        unit: &PreparedUnit,
        depth: usize,
        timeout: Duration,
        seed: u64,
    ) -> BmcResult {
        let _ = (unit, depth, timeout, seed);
        BmcResult::not_run()
    }

    /// Re-verify a serialized certificate document against source files.
    fn recheck(
        &self,
        cert: &CertificateDoc,
        sources: &[(String, Vec<u8>)],
        mode: RecheckMode,
    ) -> RecheckOutcome;

    /// Build a certificate document for a proved `CheckResult`.
    fn build_certificate(
        &self,
        unit: &PreparedUnit,
        result: &CheckResult,
        seed: u64,
        timeout_s: u64,
        recheck_command: &str,
    ) -> Result<CertificateDoc, String>;

    /// Source digest reported in response provenance.
    fn provenance_source_digest(&self, unit: &PreparedUnit) -> String {
        unit.unit.source_digest.clone()
    }

    /// Extra notes emitted during elaboration for proposer feedback.
    fn feedback_notes(&self, result: &CheckResult) -> Vec<String> {
        result
            .vc
            .as_ref()
            .map(|v| v.notes.clone())
            .unwrap_or_default()
    }

    /// Optional post-check property completeness gate (e.g., termination variant check).
    fn check_post_proved(
        &self,
        _unit: &PreparedUnit,
        _result: &CheckResult,
        assessment: Assessment,
    ) -> Assessment {
        assessment
    }
}

/// Static descriptor for a registered proof backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendDescriptor {
    /// Canonical backend id.
    pub id: &'static str,
    /// Accepted language names.
    pub languages: &'static [&'static str],
    /// Trust tier of proofs produced by this backend.
    pub trust_tier: TrustTier,
    /// Checking mechanism.
    pub mechanism: DeductiveMechanism,
}

const REGISTERED_BACKENDS: &[BackendDescriptor] = &[
    BackendDescriptor {
        id: "smtlib2",
        languages: &["ais-core", "ais"],
        trust_tier: TrustTier::FormalDeductive,
        mechanism: DeductiveMechanism::SmtVerdict,
    },
    BackendDescriptor {
        id: "verus",
        languages: &["rust"],
        trust_tier: TrustTier::FormalDeductive,
        mechanism: DeductiveMechanism::NativeDeductive,
    },
    BackendDescriptor {
        id: "cbmc",
        languages: &["c"],
        trust_tier: TrustTier::BoundedBmc,
        mechanism: DeductiveMechanism::BoundedUnwind,
    },
];

/// Compile-time static backend registry (no dynamic library loading).
pub struct BackendRegistry;

impl BackendRegistry {
    /// All compile-time registered backends.
    pub fn all() -> &'static [BackendDescriptor] {
        REGISTERED_BACKENDS
    }

    /// Resolve a backend descriptor for `(language, backend_name)`.
    ///
    /// Rejects unknown languages, unknown backend names, and language/backend
    /// mismatches without falling back silently.
    pub fn resolve(
        language: &str,
        backend_name: &str,
    ) -> Result<&'static BackendDescriptor, String> {
        let lang = language.trim().to_ascii_lowercase();
        let name = backend_name.trim().to_ascii_lowercase();
        let canonical = match name.as_str() {
            "smtlib2" | "smtlib2-z3" => "smtlib2",
            "verus" => "verus",
            "cbmc" => "cbmc",
            other => {
                return Err(format!("backend {other:?} is not registered in this build"));
            }
        };
        let desc = REGISTERED_BACKENDS
            .iter()
            .find(|b| b.id == canonical)
            .ok_or_else(|| format!("backend {canonical:?} is not available"))?;
        if !desc.languages.contains(&lang.as_str()) {
            return Err(format!(
                "language {language:?} is not supported by backend {:?}",
                desc.id
            ));
        }
        Ok(desc)
    }
}

/// The `smtlib2` backend over the `ais-core` fragment.
///
/// Emits byte-identical `ais-cert-v1` certificates so existing verifiers and
/// archived certificates remain compatible.
#[derive(Debug, Clone)]
pub struct SmtLib2Backend {
    /// Pinned SMT-LIB2 solver checker.
    pub checker: Checker,
}

impl SmtLib2Backend {
    /// Wrap a resolved SMT-LIB2 checker.
    pub fn new(checker: Checker) -> Self {
        Self { checker }
    }

    fn run_vc_round(&self, vc: &VcSet, seed: u64) -> InternalRoundReport {
        let mut items: Vec<BatchItem> = vc
            .obligations
            .iter()
            .map(|o| BatchItem {
                script: o.smt.clone(),
                probes: o.probes.clone(),
            })
            .collect();
        for c in &vc.consistency {
            items.push(BatchItem {
                script: c.query.text(),
                probes: Vec::new(),
            });
        }
        let runs = self.checker.run_batch_with_seed(&items, Some(seed));
        let mut outcomes = BTreeMap::new();
        let mut counterexamples = Vec::new();
        let mut contradictory = Vec::new();
        let mut undecided_consistency = Vec::new();
        let mut errored_consistency = Vec::new();
        let mut solver_ms = 0u64;
        let mut transcript = String::new();
        for (i, o) in vc.obligations.iter().enumerate() {
            let run = runs.get(i);
            let (outcome, values, digest) = match run {
                Some(r) => {
                    solver_ms = solver_ms.saturating_add(r.elapsed_ms);
                    let outcome = match &r.sat {
                        Sat::Sat => Outcome::Refuted,
                        Sat::Unsat => Outcome::Discharged,
                        Sat::Unknown => Outcome::Unknown,
                        Sat::Timeout => Outcome::TimedOut,
                        Sat::Error(e) => Outcome::Error(e.clone()),
                    };
                    (outcome, r.values.clone(), r.stdout_digest.clone())
                }
                None => (
                    Outcome::Error("the checker returned no run for this obligation".into()),
                    Vec::new(),
                    String::new(),
                ),
            };
            transcript.push_str(&format!(
                "{}\t{}\t{}\n",
                o.id,
                outcome_name(&outcome),
                digest
            ));
            if outcome == Outcome::Refuted {
                if let Some(check) = vc.checks.iter().find(|c| c.id == o.id) {
                    let class = match o.kind.as_str() {
                        "init" | "preserve" => FailureClass::UnsoundInvariant,
                        "assert" | "bmc" => FailureClass::SpecBug,
                        _ => FailureClass::InsufficientInvariant,
                    };
                    if let Some(ce) =
                        classify::counterexample(o, check, class, &values, o.kind == "bmc")
                    {
                        counterexamples.push(ce);
                    }
                }
            }
            outcomes.insert(o.id.clone(), outcome);
        }
        for (j, c) in vc.consistency.iter().enumerate() {
            let run = runs.get(vc.obligations.len() + j);
            if let Some(r) = run {
                solver_ms = solver_ms.saturating_add(r.elapsed_ms);
                transcript.push_str(&format!(
                    "{}\tconsistency:{}\t{}\n",
                    c.id,
                    match r.sat {
                        Sat::Sat => "sat",
                        Sat::Unsat => "unsat",
                        Sat::Unknown => "unknown",
                        Sat::Timeout => "timeout",
                        Sat::Error(_) => "error",
                    },
                    r.stdout_digest
                ));
            }
            match run.map(|r| &r.sat) {
                Some(Sat::Sat) => {}
                Some(Sat::Unsat) => contradictory.push(c.id.clone()),
                Some(Sat::Unknown) | Some(Sat::Timeout) => undecided_consistency.push(c.id.clone()),
                Some(Sat::Error(_)) | None => errored_consistency.push(c.id.clone()),
            }
        }
        InternalRoundReport {
            outcomes,
            counterexamples,
            contradictory,
            undecided_consistency,
            errored_consistency,
            solver_ms,
            transcript,
        }
    }
}

struct InternalRoundReport {
    outcomes: BTreeMap<String, Outcome>,
    counterexamples: Vec<Counterexample>,
    contradictory: Vec<String>,
    undecided_consistency: Vec<String>,
    errored_consistency: Vec<String>,
    solver_ms: u64,
    transcript: String,
}

fn outcome_name(o: &Outcome) -> &'static str {
    match o {
        Outcome::Discharged => "unsat/discharged",
        Outcome::Refuted => "sat/refuted",
        Outcome::Unknown => "unknown",
        Outcome::TimedOut => "timeout",
        Outcome::Error(_) => "error",
    }
}

fn outcome_to_status(o: Option<&Outcome>) -> ObligationStatus {
    match o {
        Some(Outcome::Discharged) => ObligationStatus::Discharged,
        Some(Outcome::Refuted) => ObligationStatus::Refuted,
        Some(Outcome::Unknown) => ObligationStatus::Unknown,
        Some(Outcome::TimedOut) => ObligationStatus::TimedOut,
        _ => ObligationStatus::Error,
    }
}

impl ProofBackend for SmtLib2Backend {
    fn capabilities(&self) -> BackendCapabilities {
        let caps = Capabilities;
        BackendCapabilities {
            name: caps.name(),
            languages: caps.languages(),
            trust_tier: TrustTier::FormalDeductive,
            mechanism: DeductiveMechanism::SmtVerdict,
            limits: caps.limits(),
        }
    }

    fn toolchain_pin(&self) -> ToolchainPin {
        let path_hint = self
            .checker
            .binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "z3".to_string());
        ToolchainPin {
            name: "smtlib2".into(),
            version: self.checker.version.clone(),
            primary_binary_digest: self.checker.binary_digest.clone(),
            components: vec![ComponentPin {
                role: "solver".into(),
                path_hint,
                sha256: self.checker.binary_digest.clone(),
            }],
            toolchain_id: None,
            command: self.checker.spec.command.clone(),
        }
    }

    fn admit(&self, unit: &BackendUnit, property: &Property) -> Result<PreparedUnit, AdmitError> {
        // Compute legacy `\n`-joined pins/digest in original request order for v1 parity.
        let mut all_texts = Vec::with_capacity(unit.files.len());
        let mut legacy_pins = Vec::with_capacity(unit.files.len());
        for (path, bytes) in &unit.files {
            let text = String::from_utf8(bytes.clone()).map_err(|e| AdmitError::Unsupported {
                message: format!("cannot read source {:?}: {e}", path.display()),
            })?;
            legacy_pins.push(SourcePin {
                path: path.to_string_lossy().into_owned(),
                digest: cert::sha256_tag(&text),
                bytes: u64::try_from(text.len()).unwrap_or(u64::MAX),
            });
            all_texts.push(text);
        }
        let source_text = all_texts.join("\n");
        let legacy_source_digest = cert::sha256_tag(&source_text);

        let program = Program::parse(&source_text).map_err(|e| AdmitError::Unsupported {
            message: format!("the unit did not parse: {e}"),
        })?;
        let entry = match &unit.entry {
            Some(f) => f.clone(),
            None => program
                .functions
                .last()
                .map(|f| f.name.clone())
                .ok_or_else(|| AdmitError::Unsupported {
                    message: "the unit defines no function".into(),
                })?,
        };
        if !program.functions.iter().any(|f| f.name == entry) {
            return Err(AdmitError::Unsupported {
                message: format!("entry function {entry:?} is not defined"),
            });
        }
        let goal = crate::driver::goal_from_property(property)
            .map_err(|message| AdmitError::Ceiling { message })?;

        Ok(PreparedUnit {
            entry,
            language: "ais-core".into(),
            unit: unit.clone(),
            property: property.clone(),
            program: Some(program),
            goal: Some(goal),
            source_text,
            legacy_source_digest,
            legacy_source_pins: legacy_pins,
            annotations: Vec::new(),
        })
    }

    fn describe_targets(&self, unit: &PreparedUnit) -> Vec<LoopBrief> {
        unit.program
            .as_ref()
            .map(propose::loop_briefs)
            .unwrap_or_default()
    }

    fn precheck(&self, unit: &PreparedUnit, timeout: Duration, seed: u64) -> Precheck {
        let (Some(program), Some(goal)) = (&unit.program, &unit.goal) else {
            return Precheck::Error("unit was not admitted by smtlib2".into());
        };
        let timeout_s = timeout.as_secs().max(1);
        let per_function = match vc::elaborate_all(program, &unit.entry, goal, timeout_s, seed) {
            Ok(v) => v,
            Err(e) => {
                if matches!(e, vc::ElabError::Ceiling(_)) {
                    return Precheck::Ceiling(e.to_string());
                }
                return Precheck::Error(format!("the unit could not be elaborated: {e}"));
            }
        };
        for (name, set) in &per_function {
            let Some(q) = set.precondition_query(timeout_s, seed) else {
                continue;
            };
            let run = self.checker.run(&q);
            match run.sat {
                Sat::Sat => {}
                Sat::Unsat => {
                    return Precheck::Inconsistent(format!(
                        "function {name}: the preconditions/assumptions are unsatisfiable, so \
                         every property of {name} holds vacuously; refusing to report a proof \
                         of a vacuous specification"
                    ))
                }
                Sat::Unknown | Sat::Timeout => {
                    return Precheck::Unknown(format!(
                        "function {name}: the solver could not decide whether the preconditions \
                         are satisfiable"
                    ))
                }
                Sat::Error(e) => return Precheck::Error(format!("the checker could not run: {e}")),
            }
        }
        Precheck::Consistent
    }

    fn baseline_annotations(&self, unit: &PreparedUnit) -> Vec<Annotation> {
        unit.program
            .as_ref()
            .map(crate::driver::baseline_annotations)
            .unwrap_or_default()
    }

    fn default_proposal(&self, unit: &PreparedUnit) -> Option<Proposal> {
        let program = Program::parse(&unit.source_text).ok()?;
        let function = program.functions.iter().find(|f| f.name == unit.entry)?;
        Some(HeuristicProposer.initial(&program, function))
    }

    fn apply_annotations(
        &self,
        unit: &PreparedUnit,
        annotations: &[Annotation],
    ) -> Result<PreparedUnit, String> {
        let mut next = unit.clone();
        let mut program = unit
            .program
            .clone()
            .ok_or_else(|| "unit was not admitted by smtlib2".to_string())?;
        crate::driver::apply_annotations(&mut program, annotations)?;
        next.program = Some(program);
        next.annotations = annotations.to_vec();
        Ok(next)
    }

    fn houdini_prune(
        &self,
        unit: &PreparedUnit,
        annotations: &[Annotation],
        fixed: &BTreeMap<String, usize>,
        timeout: Duration,
        seed: u64,
    ) -> Option<HoudiniResult> {
        let program = unit.program.as_ref()?;
        let goal = unit.goal.as_ref()?;
        let timeout_s = timeout.as_secs().max(1);
        let mut current: Vec<Annotation> = annotations.to_vec();
        let mut solver_ms = 0u64;
        for _ in 0..64 {
            let mut candidate = program.clone();
            if crate::driver::apply_annotations(&mut candidate, &current).is_err() {
                let mut out_unit = unit.clone();
                out_unit.program = Some(candidate);
                out_unit.annotations = current.clone();
                return Some(HoudiniResult {
                    unit: out_unit,
                    annotations: current,
                    solver_ms,
                });
            }
            let per_function =
                match vc::elaborate_all(&candidate, &unit.entry, goal, timeout_s, seed) {
                    Ok(v) => v,
                    Err(_) => {
                        let mut out_unit = unit.clone();
                        out_unit.program = Some(candidate);
                        out_unit.annotations = current.clone();
                        return Some(HoudiniResult {
                            unit: out_unit,
                            annotations: current,
                            solver_ms,
                        });
                    }
                };
            let vc = crate::driver::merge_vcs(&per_function);
            let report = self.run_vc_round(&vc, seed);
            solver_ms = solver_ms.saturating_add(report.solver_ms);
            let mut drop: Vec<(String, usize, String)> = Vec::new();
            for o in &vc.obligations {
                if report.outcomes.get(&o.id) != Some(&Outcome::Refuted) {
                    continue;
                }
                if o.kind != "init" && o.kind != "preserve" {
                    continue;
                }
                if let Some((target, idx, kind)) = crate::driver::obligation_candidate(&o.id) {
                    if idx >= fixed.get(&target).copied().unwrap_or(0) {
                        drop.push((target, idx, kind));
                    }
                }
            }
            if drop.is_empty() {
                let mut out_unit = unit.clone();
                out_unit.program = Some(candidate);
                out_unit.annotations = current.clone();
                return Some(HoudiniResult {
                    unit: out_unit,
                    annotations: current,
                    solver_ms,
                });
            }
            let mut drop_set: BTreeMap<String, std::collections::BTreeSet<usize>> = BTreeMap::new();
            for (target, idx, _) in &drop {
                drop_set.entry(target.clone()).or_default().insert(*idx);
            }
            let mut counters: BTreeMap<String, usize> = BTreeMap::new();
            for a in current.iter_mut() {
                if a.kind != "invariant" {
                    continue;
                }
                let cursor = counters.entry(a.target.clone()).or_insert(0);
                if drop_set
                    .get(&a.target)
                    .map(|s| s.contains(cursor))
                    .unwrap_or(false)
                {
                    a.kind = "dropped".into();
                }
                *cursor += 1;
            }
            current.retain(|a| a.kind != "dropped");
        }
        let mut candidate = program.clone();
        let _ = crate::driver::apply_annotations(&mut candidate, &current);
        let mut out_unit = unit.clone();
        out_unit.program = Some(candidate);
        out_unit.annotations = current.clone();
        Some(HoudiniResult {
            unit: out_unit,
            annotations: current,
            solver_ms,
        })
    }

    fn check(&self, unit: &PreparedUnit, timeout: Duration, seed: u64) -> CheckResult {
        let timeout_s = timeout.as_secs().max(1);
        let (Some(program), Some(goal)) = (&unit.program, &unit.goal) else {
            return CheckResult {
                obligations: Vec::new(),
                outcomes: BTreeMap::new(),
                counterexamples: Vec::new(),
                contradictory: Vec::new(),
                undecided_consistency: Vec::new(),
                errored_consistency: Vec::new(),
                solver_ms: 0,
                transcript: String::new(),
                assessment: Assessment {
                    class: FailureClass::UnsupportedFeature,
                    verdict: Verdict::Unsupported,
                    failed: Vec::new(),
                    message: "unit was not admitted by smtlib2".into(),
                },
                vc: None,
            };
        };

        let per_function = match vc::elaborate_all(program, &unit.entry, goal, timeout_s, seed) {
            Ok(v) => v,
            Err(e) => {
                let (class, verdict) = match e {
                    vc::ElabError::Unbound(_, _) | vc::ElabError::NoSuchLoop(_, _) => {
                        (FailureClass::ProposerMalformed, Verdict::BudgetExhausted)
                    }
                    vc::ElabError::Ceiling(_) => {
                        (FailureClass::ExpressivenessCeiling, Verdict::Unsupported)
                    }
                    _ => (FailureClass::UnsupportedFeature, Verdict::Unsupported),
                };
                return CheckResult {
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
                        message: e.to_string(),
                    },
                    vc: None,
                };
            }
        };

        let vc = crate::driver::merge_vcs(&per_function);
        if vc.obligations.is_empty() {
            return CheckResult {
                obligations: Vec::new(),
                outcomes: BTreeMap::new(),
                counterexamples: Vec::new(),
                contradictory: Vec::new(),
                undecided_consistency: Vec::new(),
                errored_consistency: Vec::new(),
                solver_ms: 0,
                transcript: String::new(),
                assessment: Assessment {
                    class: FailureClass::UnsupportedFeature,
                    verdict: Verdict::Unsupported,
                    failed: Vec::new(),
                    message: "the unit elaborates to an empty obligation set: there is nothing to \
                              prove, so the unit is refused rather than proved"
                        .into(),
                },
                vc: None,
            };
        }

        let report = self.run_vc_round(&vc, seed);
        let mut assessment = classify::assess(&vc.obligations, &report.outcomes);
        if !report.contradictory.is_empty() {
            assessment = Assessment {
                class: FailureClass::UnsoundInvariant,
                verdict: Verdict::BudgetExhausted,
                failed: report.contradictory.clone(),
                message: format!(
                    "the proposed invariant set is contradictory ({}); assuming it would \
                     discharge every obligation for free, so it is rejected",
                    report.contradictory.join(", ")
                ),
            };
        } else if !report.undecided_consistency.is_empty() {
            assessment = Assessment {
                class: FailureClass::SolverIncompleteness,
                verdict: Verdict::Timeout,
                failed: report.undecided_consistency.clone(),
                message: format!(
                    "the solver could not decide whether the invariant set of {} is \
                     satisfiable; an undecided consistency probe is not a consistency pass, \
                     so the round is not proved",
                    report.undecided_consistency.join(", ")
                ),
            };
        } else if !report.errored_consistency.is_empty() {
            assessment = Assessment {
                class: FailureClass::UnsupportedFeature,
                verdict: Verdict::Unsupported,
                failed: report.errored_consistency.clone(),
                message: format!(
                    "the consistency probe for {} errored, so the invariant set was not \
                     shown consistent and the round is not proved",
                    report.errored_consistency.join(", ")
                ),
            };
        }

        let statuses = vc
            .obligations
            .iter()
            .map(|o| (o.id.clone(), outcome_to_status(report.outcomes.get(&o.id))))
            .collect();
        let obligations = vc.obligations.clone();
        CheckResult {
            obligations,
            outcomes: statuses,
            counterexamples: report.counterexamples,
            contradictory: report.contradictory,
            undecided_consistency: report.undecided_consistency,
            errored_consistency: report.errored_consistency,
            solver_ms: report.solver_ms,
            transcript: report.transcript,
            assessment,
            vc: Some(vc),
        }
    }

    fn bmc_check(
        &self,
        unit: &PreparedUnit,
        depth: usize,
        timeout: Duration,
        seed: u64,
    ) -> BmcResult {
        let (Some(program), Some(goal)) = (&unit.program, &unit.goal) else {
            return BmcResult::not_run();
        };
        let timeout_s = timeout.as_secs().max(1);
        let per_function = match vc::bounded_check_all(
            program,
            &unit.entry,
            goal,
            depth.max(1),
            timeout_s,
            seed,
        ) {
            Ok(v) => v,
            Err(_) => return BmcResult::not_run(),
        };
        let vc = crate::driver::merge_vcs(&per_function);
        let report = self.run_vc_round(&vc, seed);
        let mut violation = None;
        let mut undecided = false;
        for o in &vc.obligations {
            match report.outcomes.get(&o.id) {
                Some(Outcome::Refuted) => {
                    if let Some(ce) = report
                        .counterexamples
                        .iter()
                        .find(|c| c.obligation == o.id)
                        .cloned()
                    {
                        violation = Some(ce);
                        break;
                    }
                }
                Some(Outcome::Unknown) | Some(Outcome::TimedOut) => undecided = true,
                _ => {}
            }
        }
        BmcResult {
            depth: depth.max(1),
            violation,
            undecided,
        }
    }

    fn recheck(
        &self,
        cert: &CertificateDoc,
        sources: &[(String, Vec<u8>)],
        mode: RecheckMode,
    ) -> RecheckOutcome {
        match cert {
            CertificateDoc::V1(c) => {
                let opt = if sources.is_empty() {
                    None
                } else {
                    Some(sources)
                };
                cert::recheck_sources(c, opt, &self.checker, mode)
            }
            CertificateDoc::V2(c) => RecheckOutcome {
                ok: false,
                verdict: "failed".into(),
                checks: vec![cert::RecheckCheck {
                    name: "backend".into(),
                    ok: false,
                    detail: format!(
                        "smtlib2 backend cannot re-check {} certificate for backend {:?}",
                        c.format, c.body.toolchain.name
                    ),
                }],
            },
        }
    }

    fn build_certificate(
        &self,
        unit: &PreparedUnit,
        result: &CheckResult,
        seed: u64,
        timeout_s: u64,
        recheck_command: &str,
    ) -> Result<CertificateDoc, String> {
        let backend = cert::BackendPin {
            name: "smtlib2".into(),
            version: self.checker.version.clone(),
            binary_digest: self.checker.binary_digest.clone(),
            command: self.checker.spec.command.clone(),
        };
        let cert = Certificate::build(
            unit.property.clone(),
            unit.entry.clone(),
            seed,
            timeout_s,
            unit.legacy_source_digest.clone(),
            unit.legacy_source_pins.clone(),
            unit.annotations.clone(),
            backend,
            &result.obligations,
            &result.outcomes,
            &result.transcript,
            recheck_command,
        )?;
        Ok(CertificateDoc::V1(cert))
    }

    fn provenance_source_digest(&self, unit: &PreparedUnit) -> String {
        unit.legacy_source_digest.clone()
    }

    fn check_post_proved(
        &self,
        unit: &PreparedUnit,
        result: &CheckResult,
        assessment: Assessment,
    ) -> Assessment {
        if unit.property.kind == PropertyKind::Termination && assessment.verdict == Verdict::Proved
        {
            let target = unit
                .goal
                .as_ref()
                .and_then(|g| g.termination_target.clone())
                .unwrap_or_else(|| "loop1".into());
            let has_variant = result
                .obligations
                .iter()
                .any(|o| o.kind == "variant" && o.id.starts_with(&format!("{target}.")));
            if !has_variant {
                return Assessment {
                    class: FailureClass::InsufficientInvariant,
                    verdict: Verdict::BudgetExhausted,
                    failed: Vec::new(),
                    message: format!(
                        "{target}: termination was requested but no `variant` annotation \
                         exists or was proposed, so termination is not proved"
                    ),
                };
            }
        }
        assessment
    }
}

/// Validate a single relative path or header-name component for cross-platform
/// and Windows NTFS safety.
///
/// Rejects empty components, NUL and ASCII control bytes, colons (drive prefixes
/// and alternate data streams), forbidden portable characters, trailing dots or
/// ASCII spaces, and reserved Windows device names (including superscript digits).
pub(crate) fn validate_portable_component(component: &str) -> Result<(), String> {
    if component.is_empty() {
        return Err("path component must be non-empty".into());
    }
    if component.contains('\0') {
        return Err(format!("path component {component:?} contains a NUL byte"));
    }
    for ch in component.chars() {
        if ch == ':' {
            return Err(format!(
                "path component {component:?} must not contain ':' (drive prefix or alternate data stream)"
            ));
        }
        if matches!(ch, '\'' | '"' | '*' | '?' | '<' | '>' | '|' | '\\') {
            return Err(format!(
                "path component {component:?} must not contain forbidden character {ch:?}"
            ));
        }
        if ch.is_ascii() {
            let b = ch as u8;
            if b < 0x20 || b == 0x7f {
                return Err(format!(
                    "path component {component:?} must not contain control byte 0x{b:02x}"
                ));
            }
        }
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(format!(
            "path component {component:?} must not end with '.' or ASCII space"
        ));
    }
    let stem = component
        .split(['.', ':'])
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    if is_reserved_windows_device_stem(stem) {
        return Err(format!(
            "path component {component:?} uses reserved Windows device name {stem:?}"
        ));
    }
    Ok(())
}

fn is_reserved_windows_device_stem(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "COM\u{00b9}"
            | "COM\u{00b2}"
            | "COM\u{00b3}"
            | "LPT\u{00b9}"
            | "LPT\u{00b2}"
            | "LPT\u{00b3}"
    )
}

/// Normalize and validate a relative unit file path across all operating systems.
///
/// Rejects empty/whitespace-only strings, NUL bytes, leading `/` or `\`, parent
/// traversal (`..`), and any segment rejected by [`validate_portable_component`].
/// Returns the normalized `/`-separated relative path.
pub(crate) fn validate_portable_rel_path(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("source path must be non-empty".into());
    }
    if raw.contains('\0') {
        return Err(format!("source path {raw:?} contains a NUL byte"));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(format!("source path {raw:?} must be relative"));
    }
    let norm = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in norm.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!(
                "source path {raw:?} must not contain parent traversal '..'"
            ));
        }
        validate_portable_component(seg)
            .map_err(|reason| format!("source path {raw:?} is not permitted: {reason}"))?;
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(format!("source path {raw:?} resolves to empty path"));
    }
    Ok(parts.join("/"))
}

//! The loop: normalize → propose → elaborate → check → classify → refine →
//! certificate. Deterministic control flow; the untrusted half can only change
//! *how many* rounds are spent, never the verdict.
//!
//! Budgets (rounds, tokens, wall clock) are enforced here, not by a proposer.
//! Nothing in this file may convert a `sat`, an `unknown`, a timeout, a
//! contradiction or a malformed proposal into `proved`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::backend::{
    BackendRegistry, BackendUnit, Precheck, PreparedUnit, ProofBackend, SmtLib2Backend,
};
use crate::cert::{Certificate, CertificateDoc};
use crate::classify::{self, Assessment};
use crate::ir::{parse_expr, Expr, Program};
use crate::propose::{self, Feedback, Proposal, ProposalContext, Proposer, ProposerError};
use crate::solver::Checker;
use crate::types::{
    Annotation, CertificateRef, Cost, Counterexample, Failure, FailureClass, ObligationStatus,
    Provenance, Request, Response, Round, Verdict,
};
use crate::vc::{self, Goal, VcSet};

/// Backend-agnostic configuration for [`run_with_backend`].
#[derive(Clone)]
pub struct BackendDriverConfig {
    /// The untrusted proposer/refiner. `None` = deterministic pool only.
    pub proposer: Option<Arc<dyn Proposer>>,
    /// Bounded model-check depth used to separate "too weak" from "false".
    pub bmc_depth: usize,
    /// Run Houdini pruning over every proposal when the backend supports it.
    pub houdini: bool,
    /// Seed round 0 with the backend's deterministic candidate pool.
    pub use_pool: bool,
    /// The recheck command recorded in the certificate.
    pub recheck_command: String,
}

impl BackendDriverConfig {
    /// A config that uses only the deterministic pool.
    pub fn deterministic() -> Self {
        Self {
            proposer: None,
            bmc_depth: 6,
            houdini: true,
            use_pool: true,
            recheck_command: "polymorph proof recheck --cert <certificate.json> --source <file>..."
                .into(),
        }
    }
}

/// Everything the driver needs that is not in the request (legacy wrapper).
#[derive(Clone)]
pub struct DriverConfig {
    /// The resolved, pinned checker.
    pub checker: Checker,
    /// Optional explicit backend override; defaults to [`SmtLib2Backend`].
    pub backend: Option<Arc<dyn ProofBackend>>,
    /// The untrusted proposer/refiner. `None` = deterministic pool only.
    pub proposer: Option<Arc<dyn Proposer>>,
    /// Bounded model-check depth used to separate "too weak" from "false".
    pub bmc_depth: usize,
    /// Run Houdini pruning over every proposal (recommended, and the default).
    pub houdini: bool,
    /// Seed round 0 with the deterministic candidate pool.
    pub use_pool: bool,
    /// The recheck command recorded in the certificate.
    pub recheck_command: String,
}

impl DriverConfig {
    /// A config that uses only the deterministic pool.
    pub fn deterministic(checker: Checker) -> Self {
        Self {
            checker,
            backend: None,
            proposer: None,
            bmc_depth: 6,
            houdini: true,
            use_pool: true,
            recheck_command: "polymorph proof recheck --cert <certificate.json> --source <file>..."
                .into(),
        }
    }
}

/// The driver's whole result: the wire response plus the certificate when one
/// was produced (the response carries a reference to it).
#[derive(Debug)]
pub struct DriverOutcome {
    /// The response returned to the caller.
    pub response: Response,
    /// The v1 certificate object, when the verdict is `proved` and the backend emitted v1.
    pub certificate: Option<Certificate>,
    /// The versioned certificate document (v1 or v2), when the verdict is `proved`.
    pub certificate_doc: Option<CertificateDoc>,
}

/// Run one request to a verdict using `cfg.backend` (or [`SmtLib2Backend`] by default).
pub async fn run(request: Request, cfg: DriverConfig) -> DriverOutcome {
    let backend: Arc<dyn ProofBackend> = cfg
        .backend
        .clone()
        .unwrap_or_else(|| Arc::new(SmtLib2Backend::new(cfg.checker.clone())));
    let bcfg = BackendDriverConfig {
        proposer: cfg.proposer,
        bmc_depth: cfg.bmc_depth,
        houdini: cfg.houdini,
        use_pool: cfg.use_pool,
        recheck_command: cfg.recheck_command,
    };
    run_with_backend(request, backend, bcfg).await
}

/// Run one request to a verdict against any [`ProofBackend`].
pub async fn run_with_backend(
    request: Request,
    backend: Arc<dyn ProofBackend>,
    cfg: BackendDriverConfig,
) -> DriverOutcome {
    let mut d = Driver::new(request, backend, cfg);
    d.drive().await
}

struct Driver {
    req: Request,
    backend: Arc<dyn ProofBackend>,
    cfg: BackendDriverConfig,
    prepared: Option<PreparedUnit>,
    source_digest: String,
    rounds: Vec<Round>,
    cexs: Vec<Counterexample>,
    tokens: u64,
    /// Any proposal so far charged estimated (not provider-reported) tokens.
    tokens_estimated: bool,
    solver_ms: u64,
    started: Instant,
    proposer_label: String,
    refiner_label: String,
    bmc: Option<classify::BmcResult>,
    annotations: Vec<Annotation>,
    last: Option<Assessment>,
}

impl Driver {
    fn new(req: Request, backend: Arc<dyn ProofBackend>, cfg: BackendDriverConfig) -> Self {
        Self {
            req,
            backend,
            cfg,
            prepared: None,
            source_digest: String::new(),
            rounds: Vec::new(),
            cexs: Vec::new(),
            tokens: 0,
            tokens_estimated: false,
            solver_ms: 0,
            started: Instant::now(),
            proposer_label: "none".into(),
            refiner_label: "none".into(),
            bmc: None,
            annotations: Vec::new(),
            last: None,
        }
    }

    async fn drive(&mut self) -> DriverOutcome {
        // 1. Validate before spending anything.
        if let Err(e) = self.req.validate() {
            return self.fail(
                Verdict::Unsupported,
                FailureClass::UnsupportedFeature,
                format!("request rejected: {e}"),
            );
        }

        // 2. Load multi-file source unit.
        let unit = match BackendUnit::from_request(&self.req) {
            Ok(u) => u,
            Err(e) => {
                return self.fail(Verdict::Unsupported, FailureClass::UnsupportedFeature, e);
            }
        };
        let caps = self.backend.capabilities();
        let req_lang = self.req.source.language.to_ascii_lowercase();
        if !caps
            .languages
            .iter()
            .any(|l| l.eq_ignore_ascii_case(&req_lang))
            && BackendRegistry::resolve(&req_lang, caps.name).is_err()
        {
            return self.fail(
                Verdict::Unsupported,
                FailureClass::UnsupportedFeature,
                format!(
                    "language {:?} is outside the fragment; this backend admits {} only \
                     (concurrency, heaps, floats, pointers and other languages are declared \
                     unsupported rather than approximated)",
                    self.req.source.language,
                    caps.languages.join(", ")
                ),
            );
        }

        // 3. Admit unit + property via backend.
        let base_prepared = match self.backend.admit(&unit, &self.req.property) {
            Ok(p) => p,
            Err(e) => {
                return self.fail(Verdict::Unsupported, e.class(), e.to_string());
            }
        };
        self.source_digest = self.backend.provenance_source_digest(&base_prepared);
        self.prepared = Some(base_prepared.clone());

        let timeout = Duration::from_secs(self.req.budget.solver_timeout_s.max(1));
        let seed = self.req.determinism.seed;

        // 4. Precondition satisfiability: a vacuous spec proves nothing.
        match self.backend.precheck(&base_prepared, timeout, seed) {
            Precheck::Consistent => {}
            Precheck::Inconsistent(msg) => {
                return self.fail(Verdict::SpecInconsistent, FailureClass::SpecBug, msg)
            }
            Precheck::Unknown(msg) => {
                return self.fail(Verdict::Timeout, FailureClass::SolverIncompleteness, msg)
            }
            Precheck::Ceiling(msg) => {
                return self.fail(
                    Verdict::Unsupported,
                    FailureClass::ExpressivenessCeiling,
                    msg,
                );
            }
            Precheck::Error(msg) => {
                return self.fail(Verdict::Unsupported, FailureClass::UnsupportedFeature, msg)
            }
        }

        // 5. The loop.
        let max_rounds = self.req.budget.max_rounds;
        let mut feedback: Option<Feedback> = None;
        let mut previous: Vec<Annotation> = Vec::new();
        for round in 0..max_rounds {
            if self.out_of_wall_clock() {
                let a = self.take_assessment().unwrap_or_else(|| {
                    self.classify("the wall-clock budget ran out before a verdict".into())
                });
                return self.finish(a);
            }
            let ctx = ProposalContext {
                source: base_prepared.source_text.clone(),
                loops: self.backend.describe_targets(&base_prepared),
                property: self.req.property.clone(),
                round,
                previous: previous.clone(),
            };
            // ---- proposal
            let proposal = match self
                .next_proposal(&base_prepared, &ctx, round, feedback.as_ref())
                .await
            {
                Ok(p) => p,
                Err(ProposerError::Declined(why)) => {
                    let a = self
                        .take_assessment()
                        .unwrap_or_else(|| self.classify(format!("no further proposals: {why}")));
                    return self.finish(a);
                }
                Err(e) => {
                    let a = Assessment {
                        class: FailureClass::ProposerMalformed,
                        verdict: Verdict::BudgetExhausted,
                        failed: Vec::new(),
                        message: format!("the proposer produced no usable annotation: {e}"),
                    };
                    self.last = Some(a.clone());
                    self.rounds.push(Round {
                        round,
                        proposer: self.proposer_label.clone(),
                        candidates: 0,
                        obligations_checked: 0,
                        obligations_discharged: 0,
                        failed: Vec::new(),
                        class: Some(FailureClass::ProposerMalformed),
                        solver_ms: 0,
                        tokens: 0,
                        tokens_estimated: false,
                        annotations: Vec::new(),
                    });
                    feedback = Some(Feedback {
                        class: FailureClass::ProposerMalformed,
                        message: a.message.clone(),
                        failed: Vec::new(),
                        counterexamples: Vec::new(),
                        notes: Vec::new(),
                    });
                    if round + 1 >= max_rounds || self.cfg.proposer.is_none() {
                        return self.finish(a);
                    }
                    continue;
                }
            };
            self.tokens = self.tokens.saturating_add(proposal.tokens);
            self.tokens_estimated |= proposal.tokens_estimated;
            previous = proposal.annotations.clone();

            // ---- elaboration + optional Houdini pruning
            let baseline = self.backend.baseline_annotations(&base_prepared);
            let fixed = fixed_counts(&baseline);
            let mut applied = baseline;
            applied.extend(proposal.annotations.clone());
            let mut prune_ms = 0u64;
            let mut round_unit = base_prepared.clone();
            if self.cfg.houdini {
                if let Some(h) =
                    self.backend
                        .houdini_prune(&round_unit, &applied, &fixed, timeout, seed)
                {
                    prune_ms = h.solver_ms;
                    self.solver_ms = self.solver_ms.saturating_add(prune_ms);
                    applied = h.annotations;
                    round_unit = h.unit;
                }
            }
            let round_unit = match self.backend.apply_annotations(&base_prepared, &applied) {
                Ok(u) => {
                    let _ = round_unit;
                    u
                }
                Err(e) => {
                    let a = Assessment {
                        class: FailureClass::ProposerMalformed,
                        verdict: Verdict::BudgetExhausted,
                        failed: Vec::new(),
                        message: format!("annotation did not elaborate: {e}"),
                    };
                    self.last = Some(a.clone());
                    self.rounds.push(Round {
                        round,
                        proposer: self.proposer_label.clone(),
                        candidates: u32::try_from(applied.len()).unwrap_or(u32::MAX),
                        obligations_checked: 0,
                        obligations_discharged: 0,
                        failed: Vec::new(),
                        class: Some(FailureClass::ProposerMalformed),
                        solver_ms: prune_ms,
                        tokens: proposal.tokens,
                        tokens_estimated: proposal.tokens_estimated,
                        annotations: applied.clone(),
                    });
                    feedback = Some(Feedback {
                        class: FailureClass::ProposerMalformed,
                        message: a.message.clone(),
                        failed: Vec::new(),
                        counterexamples: Vec::new(),
                        notes: Vec::new(),
                    });
                    if round + 1 >= max_rounds || self.cfg.proposer.is_none() {
                        return self.finish(a);
                    }
                    continue;
                }
            };
            self.annotations = applied.clone();

            // ---- check
            let result = self.backend.check(&round_unit, timeout, seed);
            let mut assessment = result.assessment.clone();
            if result.obligations.is_empty() && assessment.verdict != Verdict::Proved {
                return self.finish(assessment);
            }
            self.cexs.extend(result.counterexamples.clone());
            self.solver_ms = self.solver_ms.saturating_add(result.solver_ms);
            let discharged = result
                .obligations
                .iter()
                .filter(|o| result.outcomes.get(&o.id) == Some(&ObligationStatus::Discharged))
                .count();
            self.rounds.push(Round {
                round,
                proposer: proposal.label.clone(),
                candidates: u32::try_from(applied.len()).unwrap_or(u32::MAX),
                obligations_checked: u32::try_from(result.obligations.len()).unwrap_or(u32::MAX),
                obligations_discharged: u32::try_from(discharged).unwrap_or(u32::MAX),
                failed: assessment.failed.clone(),
                class: if assessment.verdict == Verdict::Proved {
                    None
                } else {
                    Some(assessment.class)
                },
                solver_ms: result.solver_ms.saturating_add(prune_ms),
                tokens: proposal.tokens,
                tokens_estimated: proposal.tokens_estimated,
                annotations: applied.clone(),
            });

            assessment = self
                .backend
                .check_post_proved(&round_unit, &result, assessment);

            if assessment.verdict == Verdict::Proved {
                let cert_result = self.backend.build_certificate(
                    &round_unit,
                    &result,
                    seed,
                    self.req.budget.solver_timeout_s,
                    &self.cfg.recheck_command,
                );
                self.last = Some(assessment.clone());
                return self.finish_proved(assessment, cert_result);
            }

            // ---- a real counterexample beats "too weak": bounded model check
            if matches!(
                assessment.class,
                FailureClass::InsufficientInvariant | FailureClass::SpecBug
            ) {
                let bmc = match &self.bmc {
                    Some(b) => b.clone(),
                    None => {
                        let b = self.backend.bmc_check(
                            &base_prepared,
                            self.cfg.bmc_depth.max(1),
                            timeout,
                            seed,
                        );
                        self.bmc = Some(b.clone());
                        b
                    }
                };
                if let Some(ce) = &bmc.violation {
                    self.cexs.push(ce.clone());
                }
                assessment = classify::upgrade_with_bmc(assessment, &bmc);
            }
            self.last = Some(assessment.clone());

            // ---- refine
            feedback = Some(Feedback {
                class: assessment.class,
                message: assessment.message.clone(),
                failed: assessment.failed.clone(),
                counterexamples: result.counterexamples.clone(),
                notes: self.backend.feedback_notes(&result),
            });
            if round + 1 >= max_rounds {
                break;
            }
            if self.cfg.proposer.is_none() {
                break;
            }
            if self.req.budget.token_budget > 0 && self.tokens >= self.req.budget.token_budget {
                break;
            }
        }

        let a = self
            .take_assessment()
            .unwrap_or_else(|| self.classify("the round budget ran out before a verdict".into()));
        self.finish(a)
    }

    async fn next_proposal(
        &mut self,
        unit: &PreparedUnit,
        ctx: &ProposalContext,
        round: u32,
        feedback: Option<&Feedback>,
    ) -> Result<Proposal, ProposerError> {
        let bound = self.cfg.proposer.clone();
        match (bound, round, feedback) {
            (Some(p), 0, _) => {
                let label = p.label();
                let out = p.propose(ctx).await;
                self.proposer_label = label;
                out
            }
            (Some(p), _, Some(fb)) => {
                let label = p.label();
                let out = p.refine(ctx, fb).await;
                self.refiner_label = label;
                out
            }
            (_, 0, _) | (None, _, _) | (Some(_), _, None) => {
                if !self.cfg.use_pool {
                    self.proposer_label = "none".into();
                    return Ok(Proposal {
                        annotations: Vec::new(),
                        tokens: 0,
                        tokens_estimated: false,
                        label: "none".into(),
                    });
                }
                self.proposer_label = "heuristic".into();
                self.backend.default_proposal(unit).ok_or_else(|| {
                    ProposerError::Declined("no deterministic pool available".into())
                })
            }
        }
    }

    fn out_of_wall_clock(&self) -> bool {
        let limit = std::time::Duration::from_secs(self.req.budget.total_wall_s);
        self.started.elapsed() >= limit
    }

    fn take_assessment(&mut self) -> Option<Assessment> {
        self.last.clone()
    }

    fn classify(&self, message: String) -> Assessment {
        Assessment {
            class: FailureClass::BudgetExhausted,
            verdict: Verdict::BudgetExhausted,
            failed: Vec::new(),
            message,
        }
    }

    fn provenance(&self) -> Provenance {
        self.provenance_with_version(crate::types::AIS_VERSION)
    }

    fn provenance_with_version(&self, ais_version: &str) -> Provenance {
        let caps = self.backend.capabilities();
        let pin = self.backend.toolchain_pin();
        Provenance {
            proposer: self.proposer_label.clone(),
            refiner: self.refiner_label.clone(),
            backend: caps.name.to_string(),
            backend_version: pin.version,
            backend_digest: pin.primary_binary_digest,
            source_digest: self.source_digest.clone(),
            seed: self.req.determinism.seed,
            temperature: self.req.determinism.temperature.clone(),
            ais_version: ais_version.into(),
        }
    }

    fn cost(&self) -> Cost {
        Cost {
            tokens: self.tokens,
            tokens_estimated: self.tokens_estimated,
            solver_ms: self.solver_ms,
            wall_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    fn emit(&self, mut response: Response) -> Response {
        use crate::types::Emit;
        if self.req.emit.is_empty() {
            return response;
        }
        if !self.req.emit.contains(&Emit::Ledger) {
            response.rounds.clear();
        }
        if !self.req.emit.contains(&Emit::Counterexamples) {
            response.counterexamples.clear();
        }
        response
    }

    fn finish_proved(
        &self,
        assessment: Assessment,
        cert_result: Result<CertificateDoc, String>,
    ) -> DriverOutcome {
        let (cert_doc, cert_error) = match cert_result {
            Ok(doc) => (Some(doc), None),
            Err(err) => (None, Some(err)),
        };
        let cert_ref = cert_doc.as_ref().map(|doc| match doc {
            CertificateDoc::V1(c) => CertificateRef {
                format: c.format.clone(),
                checker: c.body.backend.name.clone(),
                blob: c.blob.clone(),
                digest: c.digest.clone(),
            },
            CertificateDoc::V2(c) => CertificateRef {
                format: c.format.clone(),
                checker: c.body.toolchain.name.clone(),
                blob: c.blob.clone(),
                digest: c.digest.clone(),
            },
        });
        let certificate = cert_doc.as_ref().and_then(|doc| match doc {
            CertificateDoc::V1(c) => Some(c.clone()),
            CertificateDoc::V2(_) => None,
        });
        let ais_version = match cert_doc.as_ref() {
            Some(CertificateDoc::V2(_)) => crate::types::AIS_V2_VERSION,
            Some(CertificateDoc::V1(_)) | None => crate::types::AIS_VERSION,
        };
        let has_cert = cert_doc.is_some();
        let response = Response {
            verdict: if has_cert {
                Verdict::Proved
            } else {
                Verdict::Unsupported
            },
            inferred: false,
            annotations: self.annotations.clone(),
            certificate: cert_ref,
            counterexamples: self.cexs.clone(),
            rounds: self.rounds.clone(),
            cost: self.cost(),
            provenance: self.provenance_with_version(ais_version),
            failure: cert_error.map(|err| {
                let detail = if assessment.message.trim().is_empty() {
                    err
                } else {
                    format!("{err} ({})", assessment.message)
                };
                Failure {
                    class: FailureClass::UnsupportedFeature,
                    message: format!(
                        "every obligation discharged but the certificate could not be built: {detail}"
                    ),
                    obligations: assessment.failed,
                    needs_human: true,
                }
            }),
        };
        DriverOutcome {
            response: self.emit(response),
            certificate,
            certificate_doc: cert_doc,
        }
    }

    fn finish(&self, assessment: Assessment) -> DriverOutcome {
        let mut verdict = assessment.verdict;
        if verdict == Verdict::Proved {
            verdict = Verdict::BudgetExhausted;
        }
        let response = Response {
            verdict,
            inferred: false,
            annotations: self.annotations.clone(),
            certificate: None,
            counterexamples: self.cexs.clone(),
            rounds: self.rounds.clone(),
            cost: self.cost(),
            provenance: self.provenance(),
            failure: Some(Failure {
                class: assessment.class,
                message: assessment.message.clone(),
                obligations: assessment.failed.clone(),
                needs_human: assessment.class.needs_human(),
            }),
        };
        DriverOutcome {
            response: self.emit(response),
            certificate: None,
            certificate_doc: None,
        }
    }

    fn fail(&self, verdict: Verdict, class: FailureClass, message: String) -> DriverOutcome {
        let response = Response {
            verdict,
            inferred: false,
            annotations: Vec::new(),
            certificate: None,
            counterexamples: Vec::new(),
            rounds: Vec::new(),
            cost: self.cost(),
            provenance: self.provenance(),
            failure: Some(Failure {
                class,
                message,
                obligations: Vec::new(),
                needs_human: class.needs_human(),
            }),
        };
        DriverOutcome {
            response: self.emit(response),
            certificate: None,
            certificate_doc: None,
        }
    }
}

/// Normalize a property into an elaboration [`Goal`]: the caller's assumptions
/// become extra preconditions, `property.expr` an extra postcondition (or the
/// safety assertion), `at` the termination target. Shared by the driver and by
/// the certificate re-check so both elaborate exactly the same way.
pub(crate) fn goal_from_property(property: &crate::types::Property) -> Result<Goal, String> {
    use crate::types::PropertyKind;
    let mut goal = Goal::default();
    for a in &property.assumptions {
        goal.assumptions
            .push(parse_expr(a).map_err(|e| format!("property.assumptions entry {a:?}: {e}"))?);
    }
    match property.kind {
        // `infer` is not an inference. It elaborates exactly like
        // `postcondition` — the unit's own `ensures`, plus `property.expr`
        // when one is given — and the response reports `inferred: false`.
        PropertyKind::Postcondition | PropertyKind::Infer => {
            if let Some(e) = &property.expr {
                goal.ensures
                    .push(parse_expr(e).map_err(|e| format!("property.expr {e}"))?);
            }
        }
        PropertyKind::Safety => {
            let e = property
                .expr
                .as_ref()
                .ok_or_else(|| "safety needs property.expr".to_string())?;
            goal.assertion = Some(parse_expr(e).map_err(|err| format!("property.expr: {err}"))?);
        }
        PropertyKind::Termination => {
            let target = property.at.clone().unwrap_or_else(|| "loop1".to_string());
            goal.termination_target = Some(target);
        }
        PropertyKind::Refinement => {
            return Err(
                "refinement needs a two-state logic with `old(...)`, which this fragment does \
                 not have; it is reported as an expressiveness ceiling instead of approximated"
                    .into(),
            )
        }
    }
    Ok(goal)
}

/// Merge every function's [`VcSet`] into one, in source order: the round
/// check, the zero-obligation refusal, the certificate and the feedback all
/// run over the merged set, so a single failing function fails the whole unit.
/// The merged set carries no single precondition — preconditions are per
/// function and are prechecked per function by the driver.
pub(crate) fn merge_vcs(sets: &[(String, VcSet)]) -> VcSet {
    let mut merged = VcSet::default();
    for (_function, set) in sets {
        merged.obligations.extend(set.obligations.iter().cloned());
        merged.checks.extend(set.checks.iter().cloned());
        merged.consistency.extend(set.consistency.iter().cloned());
        merged.notes.extend(set.notes.iter().cloned());
    }
    merged
}

/// The unit's own invariants and variants, in source order.
pub fn baseline_annotations(program: &Program) -> Vec<Annotation> {
    let mut out = Vec::new();
    for brief in propose::loop_briefs(program) {
        for inv in &brief.invariants {
            out.push(Annotation {
                target: brief.id.clone(),
                kind: "invariant".into(),
                text: inv.clone(),
            });
        }
        if let Some(v) = &brief.variant {
            out.push(Annotation {
                target: brief.id.clone(),
                kind: "variant".into(),
                text: v.clone(),
            });
        }
    }
    out
}

/// How many leading annotations per target are fixed (non-prunable).
fn fixed_counts(baseline: &[Annotation]) -> BTreeMap<String, usize> {
    let mut out: BTreeMap<String, usize> = BTreeMap::new();
    for a in baseline {
        if a.kind == "invariant" {
            *out.entry(a.target.clone()).or_insert(0) += 1;
        }
    }
    out
}

/// `loop3.init2@4` → `("loop3", 2, "init")`. Only invariant obligations map to a
/// candidate; everything else returns `None`.
pub fn obligation_candidate(id: &str) -> Option<(String, usize, String)> {
    // Strip a @n disambiguator.
    let base = id.split('@').next()?;
    let (target, rest) = base.split_once('.')?;
    if !target.starts_with("loop") {
        return None;
    }
    let digits: String = rest.chars().skip_while(|c| !c.is_ascii_digit()).collect();
    let kind: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if kind != "init" && kind != "preserve" {
        return None;
    }
    let idx = digits.parse::<usize>().ok()?;
    Some((target.to_string(), idx, kind))
}

/// Apply annotations to a program copy. Unknown targets and unparsable text are
/// the proposer's fault, reported as such.
pub(crate) fn apply_annotations(
    program: &mut Program,
    annotations: &[Annotation],
) -> Result<(), String> {
    let mut by_target: BTreeMap<String, (Vec<Expr>, Option<Expr>)> = BTreeMap::new();
    for a in annotations {
        let e = vc::parse_annotation(&a.text)
            .map_err(|err| format!("annotation {:?} did not parse: {err}", a.text))?;
        let slot = by_target
            .entry(a.target.clone())
            .or_insert_with(|| (Vec::new(), None));
        match a.kind.as_str() {
            "invariant" => slot.0.push(e),
            "variant" => slot.1 = Some(e),
            other => return Err(format!("unknown annotation kind {other:?}")),
        }
    }
    for (target, (invariants, variant)) in by_target {
        if !program.set_invariants(&target, invariants) {
            return Err(format!(
                "annotation targets {:?}, which is not a loop in the unit",
                target
            ));
        }
        if variant.is_some() {
            program.set_variant(&target, variant);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obligation_ids_map_back_to_their_candidate() {
        assert_eq!(
            obligation_candidate("loop3.init2"),
            Some(("loop3".into(), 2, "init".into()))
        );
        assert_eq!(
            obligation_candidate("loop1.preserve11@4"),
            Some(("loop1".into(), 11, "preserve".into()))
        );
        assert_eq!(obligation_candidate("loop1.variant_nonneg"), None);
        assert_eq!(obligation_candidate("f.post0"), None);
        assert_eq!(obligation_candidate("bmc.f.post0"), None);
    }

    #[test]
    fn apply_annotations_refuses_unknown_targets_and_bad_syntax() {
        let src = "fn f(n: int) -> int\n{\n  return n;\n}\n";
        let mut program = Program::parse(src).unwrap();
        let err = apply_annotations(
            &mut program,
            &[Annotation {
                target: "loop1".into(),
                kind: "invariant".into(),
                text: "n >= 0".into(),
            }],
        )
        .unwrap_err();
        assert!(err.contains("not a loop"), "{err}");

        let err = apply_annotations(
            &mut program,
            &[Annotation {
                target: "f".into(),
                kind: "invariant".into(),
                text: "n >< 0".into(),
            }],
        )
        .unwrap_err();
        assert!(err.contains("did not parse"), "{err}");
    }

    #[test]
    fn baseline_annotations_mirror_the_unit_and_fixed_counts_are_per_target() {
        let src = "fn f(n: int) -> int\n{\n  var i: int = 0;\n  while (i < n)\n    invariant i >= 0\n    variant n - i\n  {\n    i = i + 1;\n  }\n  return i;\n}\n";
        let program = Program::parse(src).unwrap();
        let base = baseline_annotations(&program);
        assert_eq!(base.len(), 2);
        assert_eq!(base[0].kind, "invariant");
        assert_eq!(base[1].kind, "variant");
        let fixed = fixed_counts(&base);
        assert_eq!(fixed.get("loop1"), Some(&1));
    }

    struct CertFailingBackend;

    impl ProofBackend for CertFailingBackend {
        fn capabilities(&self) -> crate::backend::BackendCapabilities {
            crate::backend::BackendCapabilities {
                name: "cert-fail-stub",
                languages: vec!["stub"],
                mechanism: crate::cert::DeductiveMechanism::SmtVerdict,
                trust_tier: crate::cert::TrustTier::FormalDeductive,
                limits: Vec::new(),
            }
        }

        fn toolchain_pin(&self) -> crate::cert::ToolchainPin {
            crate::cert::ToolchainPin {
                name: "stub".into(),
                version: "1.0.0".into(),
                primary_binary_digest: "sha256:00".into(),
                toolchain_id: Some("stub-1".into()),
                command: vec!["stub".into()],
                components: Vec::new(),
            }
        }

        fn admit(
            &self,
            unit: &BackendUnit,
            property: &crate::types::Property,
        ) -> Result<PreparedUnit, crate::backend::AdmitError> {
            Ok(PreparedUnit {
                entry: "f".into(),
                language: "stub".into(),
                unit: unit.clone(),
                property: property.clone(),
                program: None,
                goal: None,
                source_text: String::new(),
                legacy_source_digest: unit.source_digest.clone(),
                legacy_source_pins: unit.source_pins.clone(),
                annotations: Vec::new(),
            })
        }

        fn describe_targets(&self, _unit: &PreparedUnit) -> Vec<crate::propose::LoopBrief> {
            Vec::new()
        }

        fn precheck(&self, _unit: &PreparedUnit, _timeout: Duration, _seed: u64) -> Precheck {
            Precheck::Consistent
        }

        fn apply_annotations(
            &self,
            unit: &PreparedUnit,
            _annotations: &[Annotation],
        ) -> Result<PreparedUnit, String> {
            Ok(unit.clone())
        }

        fn check(
            &self,
            _unit: &PreparedUnit,
            _timeout: Duration,
            _seed: u64,
        ) -> crate::backend::CheckResult {
            let mut outcomes = BTreeMap::new();
            outcomes.insert("f.post0".into(), ObligationStatus::Discharged);
            crate::backend::CheckResult {
                obligations: vec![crate::types::Obligation {
                    id: "f.post0".into(),
                    function: "f".into(),
                    kind: "exit".into(),
                    smt: "(check-sat)".into(),
                    probes: Vec::new(),
                }],
                outcomes,
                counterexamples: Vec::new(),
                contradictory: Vec::new(),
                undecided_consistency: Vec::new(),
                errored_consistency: Vec::new(),
                solver_ms: 1,
                transcript: String::new(),
                assessment: Assessment {
                    class: FailureClass::SpecBug,
                    verdict: Verdict::Proved,
                    failed: Vec::new(),
                    message: "all obligations discharged".into(),
                },
                vc: None,
            }
        }

        fn recheck(
            &self,
            _cert: &CertificateDoc,
            _sources: &[(String, Vec<u8>)],
            _mode: crate::cert::RecheckMode,
        ) -> crate::cert::RecheckOutcome {
            unreachable!("not used in driver cert-error test")
        }

        fn build_certificate(
            &self,
            _unit: &PreparedUnit,
            _result: &crate::backend::CheckResult,
            _seed: u64,
            _timeout_s: u64,
            _recheck_command: &str,
        ) -> Result<CertificateDoc, String> {
            Err("certificate encoder refused payload".into())
        }
    }

    #[tokio::test]
    async fn build_certificate_error_is_surfaced_in_failure_message() {
        let req = Request {
            source: crate::types::Source {
                language: "stub".into(),
                files: vec![crate::types::FileSpec {
                    path: "u.stub".into(),
                    text: Some("fn f() {}".into()),
                }],
                entry: Some("f".into()),
            },
            property: crate::types::Property::default(),
            backend: crate::types::BackendSpec {
                name: "cert-fail-stub".into(),
                binary: None,
                version: None,
            },
            budget: crate::types::Budget::default(),
            determinism: crate::types::Determinism::default(),
            emit: Vec::new(),
        };
        let cfg = BackendDriverConfig {
            use_pool: false,
            ..BackendDriverConfig::deterministic()
        };
        let outcome = run_with_backend(req, Arc::new(CertFailingBackend), cfg).await;
        assert_eq!(outcome.response.verdict, Verdict::Unsupported);
        assert!(outcome.certificate.is_none());
        assert!(outcome.certificate_doc.is_none());
        let failure = outcome.response.failure.expect("failure must be populated");
        assert_eq!(failure.class, FailureClass::UnsupportedFeature);
        assert!(
            failure
                .message
                .contains("certificate encoder refused payload"),
            "missing build_certificate error in failure message: {}",
            failure.message
        );
        assert!(
            failure.message.contains("all obligations discharged"),
            "assessment context lost: {}",
            failure.message
        );
    }
}

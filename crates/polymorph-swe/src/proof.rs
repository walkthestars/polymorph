//! `polymorph proof` — the AIS surface on the substrate CLI.
//!
//! Four verbs, one contract: a request in, a verdict out, and a certificate a
//! third party can re-check without this binary's cooperation.
//!
//! * `run` — execute one request; exit 0 only on `proved`.
//! * `recheck` — re-derive and replay a certificate against its source files.
//! * `bench` — the curated deterministic corpus.
//! * `backends` — registered backends, trust tiers, and toolchain availability.
//!
//! The model proposer lives here, not in `polymorph-ais`: the primitive's core
//! stays free of LLM dependencies and can be audited without one.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use clap::Subcommand;

use polymorph_ais::backend::{BackendRegistry, ProofBackend, SmtLib2Backend};
use polymorph_ais::cbmc_backend::CbmcBackend;
use polymorph_ais::cert::{self, CertificateDoc, TrustTier};
use polymorph_ais::driver::{self, BackendDriverConfig};
use polymorph_ais::propose::{Feedback, Proposal, ProposalContext, Proposer, ProposerError};
use polymorph_ais::solver::{Checker, SolverSpec};
use polymorph_ais::types::{Annotation, Request, Response};
use polymorph_ais::verus_backend::VerusBackend;

/// `polymorph proof <verb>`.
#[derive(Debug, Subcommand)]
pub enum ProofCmd {
    /// Run one proof request (JSON; format in docs/PROOF.md) to a verdict.
    Run {
        /// Request JSON file (`-` reads stdin).
        #[arg(long)]
        request: PathBuf,
        /// Write the certificate body here (JSON).
        #[arg(long)]
        cert_out: Option<PathBuf>,
        /// Write the round ledger as `ais_round` events here.
        #[arg(long)]
        events_json: Option<PathBuf>,
        /// Let a configured model propose and refine invariants (the `plan`
        /// role proposes, the `review` role refines). Off by default: the
        /// deterministic pool is used and no model is called.
        #[arg(long)]
        use_model: bool,
        /// Pin one model as proposer and refiner. Implies `--use-model`.
        #[arg(long)]
        model: Option<String>,
        /// Never call a model: deterministic pool only. This is the default.
        #[arg(long, conflicts_with_all = ["use_model", "model"])]
        deterministic: bool,
        /// Bounded model-check depth used to separate "too weak" from "false".
        #[arg(long, default_value_t = 6)]
        bmc_depth: usize,
        /// Solver command line containing `{input}` (default: `POLYMORPH_AIS_SOLVER`,
        /// else `z3 -smt2 {input}`).
        #[arg(long)]
        solver: Option<String>,
        /// Print the full response JSON instead of a human summary.
        #[arg(long)]
        json: bool,
    },
    /// Re-check a certificate: digests, backend pin, re-derived payload, and
    /// every obligation.
    Recheck {
        /// Certificate JSON file.
        #[arg(long)]
        cert: PathBuf,
        /// Source file the certificate should be bound to. Repeat once per
        /// pinned file, in the certificate's pin order: files are matched to
        /// the pins by path when every pin path is present, otherwise the
        /// supplied order is used, and a single blob is taken as the joined
        /// source text.
        #[arg(long)]
        source: Vec<PathBuf>,
        /// Skip payload re-derivation: verify digests and replay the payload
        /// only. A rewritten property (or rewritten queries) with recomputed
        /// digests is not detected in this mode.
        #[arg(long)]
        digest_only: bool,
        /// Also replay every discharged obligation under a second solver
        /// (command line containing `{input}`, e.g. `cvc5 {input}`) and
        /// require agreement: a `differential` check row. Extra evidence,
        /// not a trust upgrade.
        #[arg(long)]
        differential: Option<String>,
        /// Allow matching the toolchain version family (`major.minor`) instead
        /// of byte-exact binary digests. Only accepted when paired with
        /// `--differential` or a `proof_term_kernel` certificate.
        #[arg(long)]
        allow_version_family: bool,
        /// Print the check list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the curated deterministic benchmark.
    Bench {
        /// Write the full report as JSON here.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Print the registered proof backends, trust tiers, and toolchain status.
    Backends,
}

/// Dispatch one `proof` subcommand with default trust options and online mode.
#[allow(dead_code)]
pub async fn run(
    cmd: ProofCmd,
    overrides: &polymorph_core::config::CliOverrides,
) -> anyhow::Result<()> {
    run_with_context(
        cmd,
        overrides,
        &polymorph_core::config::TrustOptions::default(),
        false,
    )
    .await
}

/// Dispatch one `proof` subcommand with explicit trust and offline settings.
pub async fn run_with_context(
    cmd: ProofCmd,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    offline: bool,
) -> anyhow::Result<()> {
    match cmd {
        ProofCmd::Run {
            request,
            cert_out,
            events_json,
            use_model,
            model,
            deterministic: _,
            bmc_depth,
            solver,
            json,
        } => {
            let use_model = wants_model(use_model, model.as_deref());
            run_one(
                &request,
                cert_out.as_deref(),
                events_json.as_deref(),
                model,
                use_model,
                bmc_depth,
                solver,
                json,
                overrides,
                trust_opts,
                offline,
            )
            .await
        }
        ProofCmd::Recheck {
            cert,
            source,
            digest_only,
            differential,
            allow_version_family,
            json,
        } => recheck_one(
            &cert,
            &source,
            digest_only,
            differential.as_deref(),
            allow_version_family,
            json,
        ),
        ProofCmd::Bench { json } => run_bench(json.as_deref()).await,
        ProofCmd::Backends => {
            print_backends();
            Ok(())
        }
    }
}

fn print_backends() {
    let caps = polymorph_ais::backend::Capabilities;
    for (i, desc) in BackendRegistry::all().iter().enumerate() {
        if i > 0 {
            println!();
        }
        println!("backend      {}", desc.id);
        println!("languages    {}", desc.languages.join(", "));
        println!("trust_tier   {}", trust_tier_label(desc.trust_tier));
        println!("mechanism    {}", mechanism_label(desc.mechanism));
        println!("toolchain    {}", backend_status(desc.id));
        if desc.id == "smtlib2" {
            println!("limits");
            for l in caps.limits() {
                println!("  - {l}");
            }
        }
    }
}

fn trust_tier_label(tier: TrustTier) -> &'static str {
    match tier {
        TrustTier::FormalDeductive => "formal_deductive",
        TrustTier::BoundedBmc => "bounded_bmc",
        TrustTier::Modelled => "modelled",
    }
}

fn mechanism_label(mech: polymorph_ais::cert::DeductiveMechanism) -> &'static str {
    use polymorph_ais::cert::DeductiveMechanism;
    match mech {
        DeductiveMechanism::SmtVerdict => "smt_verdict",
        DeductiveMechanism::NativeDeductive => "native_deductive",
        DeductiveMechanism::BoundedUnwind => "bounded_unwind",
        DeductiveMechanism::ProofTermKernel => "proof_term_kernel",
    }
}

fn backend_status(id: &str) -> String {
    match id {
        "smtlib2" => solver_description(),
        "verus" => match VerusBackend::resolve() {
            Ok(b) => {
                let pin = b.toolchain_pin();
                format!("{} ({})", pin.version, pin.primary_binary_digest)
            }
            Err(e) => format!("unresolved: {e}"),
        },
        "cbmc" => match CbmcBackend::resolve() {
            Ok(b) => format!("{} ({})", b.version(), b.binary_digest()),
            Err(e) => format!("unresolved: {e}"),
        },
        other => format!("unknown backend {other:?}"),
    }
}

/// Whether `proof run` may call a model. Off unless asked for: a pinned
/// model is an explicit request to call it.
fn wants_model(use_model: bool, model: Option<&str>) -> bool {
    use_model || model.is_some()
}

fn solver_description() -> String {
    let spec = match default_solver() {
        Ok(s) => s,
        Err(e) => return format!("invalid: {e}"),
    };
    match Checker::resolve(spec) {
        Ok(c) => format!(
            "{} ({}) digest {}",
            c.version,
            c.binary.display(),
            c.binary_digest
        ),
        Err(e) => format!("unresolved: {e}"),
    }
}

#[cfg(test)]
fn parse_solver_env(raw: Option<&str>, timeout: Duration) -> anyhow::Result<SolverSpec> {
    Ok(parse_solver_override(raw, timeout)?.unwrap_or_else(|| SolverSpec::z3(timeout)))
}

fn parse_solver_override(
    raw: Option<&str>,
    timeout: Duration,
) -> anyhow::Result<Option<SolverSpec>> {
    match raw {
        Some(line) if !line.trim().is_empty() => SolverSpec::from_command_line(line, timeout)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("invalid POLYMORPH_AIS_SOLVER: {e}")),
        _ => Ok(None),
    }
}

pub(crate) fn solver_override_from_env(timeout: Duration) -> anyhow::Result<Option<SolverSpec>> {
    let raw = match std::env::var("POLYMORPH_AIS_SOLVER") {
        Ok(v) => Some(v),
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => anyhow::bail!("POLYMORPH_AIS_SOLVER is not valid UTF-8: {e}"),
    };
    parse_solver_override(raw.as_deref(), timeout)
}

fn default_solver_with_timeout(timeout: Duration) -> anyhow::Result<SolverSpec> {
    Ok(solver_override_from_env(timeout)?.unwrap_or_else(|| SolverSpec::z3(timeout)))
}

fn default_solver() -> anyhow::Result<SolverSpec> {
    default_solver_with_timeout(Duration::from_secs(30))
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("cannot create parent dir {}: {e}", parent.display()))?;
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| anyhow::anyhow!("cannot create temp file in {}: {e}", parent.display()))?;
    tmp.write_all(bytes)
        .map_err(|e| anyhow::anyhow!("cannot write temp file for {}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| anyhow::anyhow!("cannot sync temp file for {}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("cannot persist {}: {}", path.display(), e.error))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_one(
    request_path: &Path,
    cert_out: Option<&Path>,
    events_json: Option<&Path>,
    model: Option<String>,
    use_model: bool,
    bmc_depth: usize,
    solver: Option<String>,
    json: bool,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    offline: bool,
) -> anyhow::Result<()> {
    let text = read_request(request_path)?;
    let mut request: Request = serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("request is not valid AIS JSON: {e}"))?;
    if request.budget.max_rounds == 0 {
        request.budget.max_rounds = 1;
    }
    request.validate().map_err(|e| anyhow::anyhow!("{e}"))?;

    let desc = BackendRegistry::resolve(&request.source.language, &request.backend.name)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let timeout = Duration::from_secs(request.budget.solver_timeout_s.max(1));

    let mut cfg = BackendDriverConfig::deterministic();
    cfg.bmc_depth = bmc_depth.clamp(1, 32);

    let backend: Arc<dyn ProofBackend> = match desc.id {
        "smtlib2" => {
            // `--solver` wins; otherwise the same variable `recheck` reads, so a
            // certificate is re-checked under the solver that produced it.
            let spec = match solver {
                Some(line) => SolverSpec::from_command_line(&line, timeout)
                    .map_err(|e| anyhow::anyhow!("{e}"))?,
                None => default_solver_with_timeout(timeout)?,
            };
            let checker = Checker::resolve(spec).map_err(|e| anyhow::anyhow!("{e}"))?;
            if use_model {
                match build_llm_proposer(model, overrides, trust_opts, offline).await? {
                    ProposerBuildResult::Ready(p) => cfg.proposer = Some(p),
                    ProposerBuildResult::NoProviders => {
                        eprintln!("note: running deterministically (no providers configured)");
                    }
                }
            }
            Arc::new(SmtLib2Backend::new(checker))
        }
        "verus" => Arc::new(VerusBackend::resolve().map_err(|e| anyhow::anyhow!("{e}"))?),
        "cbmc" => Arc::new(CbmcBackend::resolve().map_err(|e| anyhow::anyhow!("{e}"))?),
        other => anyhow::bail!("backend {other:?} is not wired into `proof run`"),
    };

    let out = driver::run_with_backend(request.clone(), backend, cfg).await;
    let response = &out.response;
    if let Some(path) = events_json {
        write_events(
            path,
            &request,
            response,
            out.certificate_doc.as_ref(),
            desc.trust_tier,
        )?;
    }
    if let Some(path) = cert_out {
        if let Some(doc) = &out.certificate_doc {
            write_bytes_atomic(path, &serde_json::to_vec_pretty(doc)?)?;
            eprintln!("certificate written to {}", path.display());
        } else {
            eprintln!(
                "no certificate: the verdict was {}",
                response.verdict.as_str()
            );
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(response)?);
    } else {
        print_summary(response);
    }
    if response.verdict.is_pass() {
        Ok(())
    } else {
        anyhow::bail!("verdict: {}", response.verdict.as_str())
    }
}

fn read_request(path: &Path) -> anyhow::Result<String> {
    if path == Path::new("-") {
        use std::io::Read as _;
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        return Ok(s);
    }
    std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))
}

fn print_summary(r: &Response) {
    println!("verdict      {}", r.verdict.as_str());
    if let Some(f) = &r.failure {
        println!(
            "class        {} ({})",
            f.class.as_str(),
            if f.needs_human {
                "needs human"
            } else {
                "automatic"
            }
        );
        println!("why          {}", f.message);
        if !f.obligations.is_empty() {
            println!("obligations  {}", f.obligations.join(", "));
        }
    }
    if let Some(c) = &r.certificate {
        println!(
            "certificate  {} {} blob={}B",
            c.format,
            c.digest,
            c.blob.len()
        );
    }
    println!(
        "backend      {} {} ({})",
        r.provenance.backend, r.provenance.backend_version, r.provenance.backend_digest
    );
    println!("source       {}", r.provenance.source_digest);
    println!(
        "proposer     {} / refiner {}",
        r.provenance.proposer, r.provenance.refiner
    );
    println!(
        "cost         {} tokens ({}), {} ms solver, {} ms wall",
        r.cost.tokens,
        if r.cost.tokens_estimated {
            "estimated"
        } else {
            "measured"
        },
        r.cost.solver_ms,
        r.cost.wall_ms
    );
    if !r.rounds.is_empty() {
        println!("rounds");
        for rnd in &r.rounds {
            println!(
                "  {} {} discharged {}/{} failed={:?} class={:?}",
                rnd.round,
                rnd.proposer,
                rnd.obligations_discharged,
                rnd.obligations_checked,
                rnd.failed,
                rnd.class.map(|c| c.as_str())
            );
        }
    }
    if !r.annotations.is_empty() {
        println!("annotations");
        for a in &r.annotations {
            println!("  {} {} {}", a.target, a.kind, a.text);
        }
    }
    if !r.counterexamples.is_empty() {
        println!("counterexamples");
        for c in &r.counterexamples {
            println!(
                "  {} [{}{}] {}",
                c.obligation,
                c.class.as_str(),
                if c.witnessed {
                    ", witnessed execution"
                } else {
                    ", model only"
                },
                c.values
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
        }
    }
}

fn write_events(
    path: &Path,
    request: &Request,
    response: &Response,
    certificate: Option<&CertificateDoc>,
    trust_tier: TrustTier,
) -> anyhow::Result<()> {
    let effective_tier = certificate.map(|c| c.trust_tier()).unwrap_or(trust_tier);
    let mut events = Vec::new();
    for r in &response.rounds {
        events.push(serde_json::json!({
            "type": "ais_round",
            "round": r.round,
            "proposer": r.proposer,
            "candidates": r.candidates,
            "obligations_checked": r.obligations_checked,
            "obligations_discharged": r.obligations_discharged,
            "failed": r.failed,
            "class": r.class.map(|c| c.as_str()),
            "solver_ms": r.solver_ms,
            "tokens": r.tokens,
            "tokens_estimated": r.tokens_estimated,
        }));
    }
    events.push(serde_json::json!({
        "type": "ais_finished",
        "verdict": response.verdict.as_str(),
        "inferred": response.inferred,
        "class": response.failure.as_ref().map(|f| f.class.as_str()),
        "needs_human": response.failure.as_ref().map(|f| f.needs_human).unwrap_or(false),
        "certificate_digest": certificate.map(|c| c.digest().to_string()),
        "certificate_format": certificate.map(|c| c.format().to_string()),
        "trust_tier": trust_tier_label(effective_tier),
        "backend": response.provenance.backend,
        "counterexamples": response.counterexamples.iter().map(|c| serde_json::json!({
            "obligation": c.obligation,
            "class": c.class.as_str(),
            "witnessed": c.witnessed,
            "values": c.values,
        })).collect::<Vec<_>>(),
        "cost": {
            "tokens": response.cost.tokens,
            "solver_ms": response.cost.solver_ms,
            "wall_ms": response.cost.wall_ms,
            "tokens_estimated": response.cost.tokens_estimated,
        },
        "provenance": response.provenance,
        "property": request.property,
        "source_digest": response.provenance.source_digest,
    }));
    write_bytes_atomic(path, &serde_json::to_vec_pretty(&events)?)
}

/// Enforce version-family guard: `--allow-version-family` is permitted only when paired
/// with `--differential` or a `proof_term_kernel` certificate artifact.
fn validate_version_family(
    doc: &CertificateDoc,
    allow_version_family: bool,
    has_differential: bool,
) -> anyhow::Result<()> {
    if !allow_version_family {
        return Ok(());
    }
    match doc {
        CertificateDoc::V1(_) => {
            if !has_differential {
                anyhow::bail!(
                    "--allow-version-family on ais-cert-v1 requires --differential replay"
                );
            }
            Ok(())
        }
        CertificateDoc::V2(cert_v2) => {
            if !has_differential
                && cert_v2.body.mechanism
                    != polymorph_ais::cert::DeductiveMechanism::ProofTermKernel
            {
                anyhow::bail!(
                    "--allow-version-family requires --differential or a proof_term_kernel certificate (got {:?})",
                    cert_v2.body.mechanism
                );
            }
            Ok(())
        }
    }
}

fn recheck_one(
    cert_path: &Path,
    sources: &[PathBuf],
    digest_only: bool,
    differential: Option<&str>,
    allow_version_family: bool,
    json: bool,
) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(cert_path)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", cert_path.display()))?;
    let doc: CertificateDoc =
        serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("not a certificate: {e}"))?;
    validate_version_family(&doc, allow_version_family, differential.is_some())?;
    // One `(path, bytes)` pair per `--source`, in the supplied order; the
    // re-check matches them to the certificate's per-file pins.
    let mut pairs_vec: Vec<(String, Vec<u8>)> = Vec::with_capacity(sources.len());
    for p in sources {
        let bytes =
            std::fs::read(p).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", p.display()))?;
        pairs_vec.push((p.display().to_string(), bytes));
    }
    let mode = if digest_only {
        cert::RecheckMode::DigestOnly
    } else {
        cert::RecheckMode::Full
    };

    let (outcome, backend_summary) = match &doc {
        CertificateDoc::V1(certificate) => {
            let checker =
                Checker::resolve(default_solver()?).map_err(|e| anyhow::anyhow!("{e}"))?;
            let pairs_opt = if pairs_vec.is_empty() {
                None
            } else {
                Some(pairs_vec.as_slice())
            };
            let mut outcome = cert::recheck_sources(certificate, pairs_opt, &checker, mode);
            if let Some(line) = differential {
                let timeout = Duration::from_secs(certificate.body.solver_timeout_s.max(1));
                let spec = SolverSpec::from_command_line(line, timeout)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let second = Checker::resolve(spec).map_err(|e| anyhow::anyhow!("{e}"))?;
                outcome.push_check(cert::differential(certificate, &second));
            }
            let summary = format!("{} ({})", checker.version, checker.binary_digest);
            (outcome, summary)
        }
        CertificateDoc::V2(cert_v2) => {
            if differential.is_some() {
                let backend_name = cert_v2.body.toolchain.name.as_str();
                if backend_name != "smtlib2" {
                    anyhow::bail!(
                        "--differential is only supported for smtlib2 v1 certificates, not v2 {:?}",
                        cert_v2.body.toolchain.name
                    );
                }
                anyhow::bail!(
                    "--differential is only supported for smtlib2 v1 certificates (v2 smtlib2 re-check does not support differential replay)"
                );
            }
            let opts = cert::RecheckOptions {
                allow_version_family,
                differential: differential.is_some(),
            };
            let backend_name = cert_v2.body.toolchain.name.as_str();
            match backend_name {
                "verus" => {
                    let backend = VerusBackend::resolve().map_err(|e| anyhow::anyhow!("{e}"))?;
                    let pin = backend.toolchain_pin();
                    let outcome = backend.recheck_with_options(&doc, &pairs_vec, mode, opts);
                    let summary = format!(
                        "{} {} ({})",
                        pin.name, pin.version, pin.primary_binary_digest
                    );
                    (outcome, summary)
                }
                "cbmc" => {
                    let backend = CbmcBackend::resolve().map_err(|e| anyhow::anyhow!("{e}"))?;
                    let pin = backend.toolchain_pin();
                    let outcome = backend.recheck_with_options(&doc, &pairs_vec, mode, opts);
                    let summary = format!(
                        "{} {} ({})",
                        pin.name, pin.version, pin.primary_binary_digest
                    );
                    (outcome, summary)
                }
                "smtlib2" => {
                    let checker =
                        Checker::resolve(default_solver()?).map_err(|e| anyhow::anyhow!("{e}"))?;
                    let backend = SmtLib2Backend::new(checker);
                    let pin = backend.toolchain_pin();
                    let outcome = backend.recheck(&doc, &pairs_vec, mode);
                    let summary = format!(
                        "{} {} ({})",
                        pin.name, pin.version, pin.primary_binary_digest
                    );
                    (outcome, summary)
                }
                other => anyhow::bail!("unsupported certificate backend {other:?}"),
            }
        }
    };

    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        println!("recheck      {}", outcome.verdict);
        println!("certificate  {}", doc.digest());
        println!("trust_tier   {}", trust_tier_label(doc.trust_tier()));
        println!("backend      {backend_summary}");
        for c in &outcome.checks {
            println!(
                "  {} {} — {}",
                if c.ok { "ok  " } else { "FAIL" },
                c.name,
                c.detail
            );
        }
    }
    if outcome.ok {
        Ok(())
    } else {
        anyhow::bail!("certificate did not re-check")
    }
}

async fn run_bench(json: Option<&Path>) -> anyhow::Result<()> {
    let checker = polymorph_ais::bench::default_checker().map_err(|e| anyhow::anyhow!("{e}"))?;
    let report = polymorph_ais::bench::run(checker).await;
    print!("{}", report.table());
    if let Some(path) = json {
        let rows: Vec<serde_json::Value> = report
            .results
            .iter()
            .map(|r| {
                serde_json::json!({
                    "case": r.case.name,
                    "shape": r.case.shape,
                    "expect": r.case.expect.label(),
                    "verdict": r.verdict.as_str(),
                    "class": r.class.map(|c| c.as_str()),
                    "obligations": r.obligations,
                    "rounds": r.rounds,
                    "solver_ms": r.solver_ms,
                    "matched": r.matched,
                })
            })
            .collect();
        let doc = serde_json::json!({
            "matched": report.matched(),
            "cases": report.results.len(),
            "proved": report.proved(),
            "expected_proved": report.provable(),
            "solver_ms": report.results.iter().map(|r| r.solver_ms).sum::<u64>(),
            "results": rows,
        });
        std::fs::write(path, serde_json::to_vec_pretty(&doc)?)
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
    }
    if report.matched() == report.results.len() {
        Ok(())
    } else {
        anyhow::bail!(
            "{} case(s) did not match their declared expectation",
            report.results.len() - report.matched()
        )
    }
}

// ---------------------------------------------------------------- LLM proposer

/// The on-disk model proposer: one managed turn per proposal, role-routed.
///
/// It is *advisory*. Its output is parsed as annotation text, then checked like
/// any other proposal; a confident wrong answer costs a round and nothing else.
pub struct LlmProposer {
    router: polymorph_llm::RoleRouter,
    providers: Vec<polymorph_core::config::ProviderEntry>,
    state: tokio::sync::Mutex<polymorph_llm::FallbackState>,
    propose_role: polymorph_core::Role,
    refine_role: polymorph_core::Role,
    label: String,
    offline: bool,
}

#[async_trait]
impl Proposer for LlmProposer {
    fn label(&self) -> String {
        self.label.clone()
    }

    async fn propose(&self, ctx: &ProposalContext) -> Result<Proposal, ProposerError> {
        self.turn(self.propose_role, focus_prompt(ctx, None)).await
    }

    async fn refine(
        &self,
        ctx: &ProposalContext,
        feedback: &Feedback,
    ) -> Result<Proposal, ProposerError> {
        self.turn(self.refine_role, focus_prompt(ctx, Some(feedback)))
            .await
    }
}

impl LlmProposer {
    async fn turn(
        &self,
        role: polymorph_core::Role,
        brief: String,
    ) -> Result<Proposal, ProposerError> {
        let client = if self.offline {
            polymorph_llm::LlmClient::with_fresh_conversation()
                .with_offline_egress()
                .map_err(|e| ProposerError::Transport(e.to_string()))?
        } else {
            polymorph_llm::LlmClient::with_fresh_conversation()
        };
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut sink = String::new();
        let mut state = self.state.lock().await;
        let (outcome, model) = client
            .stream_chat_managed(
                &self.router,
                &self.providers,
                &mut state,
                role,
                None,
                SYSTEM,
                &brief,
                &cancel,
                &mut sink,
            )
            .await
            .map_err(|e| ProposerError::Transport(e.to_string()))?;
        // Provider-reported usage when the stream carried it; otherwise an
        // estimate, flagged as one all the way to the ledger.
        let (tokens, tokens_estimated) = match outcome.usage {
            Some(usage) => (usage.total(), false),
            None => (
                estimate_tokens(SYSTEM.len() + brief.len() + outcome.text.len()),
                true,
            ),
        };
        let annotations = parse_annotations(&outcome.text)?;
        Ok(Proposal {
            annotations,
            tokens,
            tokens_estimated,
            label: format!("llm:{model}"),
        })
    }
}

fn estimate_tokens(chars: usize) -> u64 {
    // Only for a provider that reported no usage: a 4-chars-per-token
    // estimate, recorded as an estimate, never as a measurement.
    u64::try_from(chars / 4).unwrap_or(u64::MAX)
}

const SYSTEM: &str = "\
You are the PROPOSER in a verifier-judged invariant synthesis loop. A deterministic SMT checker \
decides everything; your opinion is not part of the trust chain.

Reply with ONE JSON object and nothing else:
{\"invariants\": {\"<loop id>\": [\"<expression>\", ...]}, \"variants\": {\"<loop id>\": \"<expression>\"}}

Rules:
1. Expression language: integer literals, `+ - * / %`, `== != < <= > >=`, `&& || ! =>`, \
`(forall i: int :: <body>)`, `(exists i: int :: <body>)`, array reads `a[i]`, and the special \
name `result` in postconditions. Nothing else exists — no function calls, no ghost code, no \
helper lemmas.
2. `/` and `%` are SMT-LIB2 `div`/`mod` (Euclidean). They are NOT Rust's truncating operators.
3. Every name you use must be in scope at the loop head: parameters, values assigned before the \
loop, and locals declared before it. A variable first declared inside the loop body is NOT in scope.
4. An invariant must satisfy all three: true on entry, preserved by the body, strong enough with \
the negated guard to imply the postcondition.
5. Prefer a small conjunction of facts over one clever formula. A false conjunct is detected \
immediately and costs a round.
6. Numbers are mathematical integers (unbounded). Do not reason about overflow.";

fn focus_prompt(ctx: &ProposalContext, feedback: Option<&Feedback>) -> String {
    let mut s = String::new();
    s.push_str("# UNIT\n");
    s.push_str(&ctx.source);
    s.push_str("\n# LOOPS\n");
    for l in &ctx.loops {
        s.push_str(&format!(
            "-- {} in {}: while ({}) writes [{}]\n",
            l.id,
            l.function,
            l.guard,
            l.writes.join(", ")
        ));
        for inv in &l.invariants {
            s.push_str(&format!("   existing invariant: {inv}\n"));
        }
        if let Some(v) = &l.variant {
            s.push_str(&format!("   existing variant: {v}\n"));
        }
    }
    s.push_str(&format!(
        "\n# PROPERTY ({:?})\n{}\n",
        ctx.property.kind,
        ctx.property
            .expr
            .clone()
            .unwrap_or_else(|| "(the unit's own ensures)".into())
    ));
    if let Some(f) = feedback {
        s.push_str("\n# CHECKER FEEDBACK\n");
        s.push_str(&format!("class: {}\n", f.class.as_str()));
        s.push_str(&format!("{}\n", f.message));
        if !f.failed.is_empty() {
            s.push_str(&format!("failed obligations: {}\n", f.failed.join(", ")));
        }
        if !f.counterexamples.is_empty() {
            s.push_str(
                "validated counterexamples (a run of the code that falsifies the obligation):\n",
            );
            for ce in &f.counterexamples {
                s.push_str(&format!(
                    "  {}: {}{}\n",
                    ce.obligation,
                    ce.values
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                    if ce.witnessed {
                        " (real execution)"
                    } else {
                        " (model only; may be spurious)"
                    }
                ));
            }
        }
        for n in &f.notes {
            s.push_str(&format!("note: {n}\n"));
        }
        s.push_str(
            "\nRepair the annotations. If the class is `insufficient_invariant`, add a conjunct. \
             If `unsound_invariant`, the named conjunct is false: fix or drop it. Reply with the \
             full JSON object for every loop.\n",
        );
    } else {
        s.push_str("\nPropose invariants for every loop above.\n");
    }
    s
}

/// Parse the model's JSON reply into annotations. Fences and prose around the
/// object are tolerated; anything that is not the documented shape is a
/// proposer fault (retryable), never a verdict about the code.
pub fn parse_annotations(text: &str) -> Result<Vec<Annotation>, ProposerError> {
    let start = text.find('{');
    let end = text.rfind('}');
    let (Some(start), Some(end)) = (start, end) else {
        return Err(ProposerError::Malformed(
            "no JSON object in the reply".into(),
        ));
    };
    if end <= start {
        return Err(ProposerError::Malformed(
            "unbalanced JSON in the reply".into(),
        ));
    }
    let json = &text[start..=end];
    #[derive(serde::Deserialize)]
    struct Reply {
        #[serde(default)]
        invariants: std::collections::BTreeMap<String, Vec<String>>,
        #[serde(default)]
        variants: std::collections::BTreeMap<String, String>,
    }
    let reply: Reply = serde_json::from_str(json)
        .map_err(|e| ProposerError::Malformed(format!("reply is not the documented JSON: {e}")))?;
    let mut out = Vec::new();
    for (target, invs) in reply.invariants {
        for inv in invs {
            out.push(Annotation {
                target: target.clone(),
                kind: "invariant".into(),
                text: inv,
            });
        }
    }
    for (target, v) in reply.variants {
        out.push(Annotation {
            target,
            kind: "variant".into(),
            text: v,
        });
    }
    if out.is_empty() {
        return Err(ProposerError::Declined("the reply proposed nothing".into()));
    }
    Ok(out)
}

enum ProposerBuildResult {
    Ready(Arc<dyn Proposer>),
    NoProviders,
}

async fn build_llm_proposer(
    model: Option<String>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    offline: bool,
) -> anyhow::Result<ProposerBuildResult> {
    let paths = polymorph_core::config::ConfigPaths::default_for_cwd();
    build_llm_proposer_with_paths(&paths, model, overrides, trust_opts, offline).await
}

async fn build_llm_proposer_with_paths(
    paths: &polymorph_core::config::ConfigPaths,
    model: Option<String>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    offline: bool,
) -> anyhow::Result<ProposerBuildResult> {
    let (loaded, effective_offline) =
        crate::load_config_layered(paths, overrides, trust_opts, offline)?;
    let cfg = loaded.config;
    if cfg.providers.is_empty() {
        return Ok(ProposerBuildResult::NoProviders);
    }
    if effective_offline {
        for p in &cfg.providers {
            if p.base_url.trim().is_empty() {
                anyhow::bail!(
                    "offline mode denies provider {:?} without an explicit loopback base_url",
                    p.id
                );
            }
            polymorph_llm::validate_offline_url(&p.base_url).map_err(|reason| {
                anyhow::anyhow!("provider {:?} rejected in offline mode: {reason}", p.id)
            })?;
        }
    }
    let router = match &model {
        Some(m) => {
            let mut chains = std::collections::BTreeMap::new();
            chains.insert("plan".to_string(), vec![m.clone()]);
            chains.insert("review".to_string(), vec![m.clone()]);
            polymorph_llm::RoleRouter::new(chains)
        }
        None => polymorph_llm::RoleRouter::from_config(&cfg),
    };
    let label = format!(
        "llm:{}",
        router
            .chain(polymorph_core::Role::Plan)
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".into())
    );
    Ok(ProposerBuildResult::Ready(Arc::new(LlmProposer {
        router,
        providers: cfg.providers.clone(),
        state: tokio::sync::Mutex::new(polymorph_llm::FallbackState::default()),
        propose_role: polymorph_core::Role::Plan,
        refine_role: polymorph_core::Role::Review,
        label,
        offline: effective_offline,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, clap::Parser)]
    struct ProofCli {
        #[command(subcommand)]
        cmd: ProofCmd,
    }

    fn parse_run(extra: &[&str]) -> Result<(bool, Option<String>), clap::Error> {
        use clap::Parser;
        let mut argv = vec!["proof", "run", "--request", "r.json"];
        argv.extend_from_slice(extra);
        match ProofCli::try_parse_from(argv)?.cmd {
            ProofCmd::Run {
                use_model, model, ..
            } => Ok((use_model, model)),
            other => panic!("unexpected parse: {other:?}"),
        }
    }

    #[test]
    fn run_calls_no_model_unless_asked() {
        // No flag: the deterministic pool, whatever providers are configured.
        let (use_model, model) = parse_run(&[]).unwrap();
        assert!(!wants_model(use_model, model.as_deref()));
        let (use_model, model) = parse_run(&["--deterministic"]).unwrap();
        assert!(!wants_model(use_model, model.as_deref()));

        // Either opt-in turns the model on.
        let (use_model, model) = parse_run(&["--use-model"]).unwrap();
        assert!(wants_model(use_model, model.as_deref()));
        let (use_model, model) = parse_run(&["--model", "m"]).unwrap();
        assert!(wants_model(use_model, model.as_deref()));

        // Asking for both is a usage error, not a silent choice.
        assert!(parse_run(&["--deterministic", "--use-model"]).is_err());
        assert!(parse_run(&["--deterministic", "--model", "m"]).is_err());
    }

    #[test]
    fn malformed_solver_env_fails_loudly() {
        let timeout = Duration::from_secs(10);
        // Unset or blank falls back to default z3.
        assert_eq!(parse_solver_env(None, timeout).unwrap().command[0], "z3");
        assert_eq!(
            parse_solver_env(Some("   "), timeout).unwrap().command[0],
            "z3"
        );
        // Missing `{input}` placeholder must error loudly instead of falling back.
        let err = parse_solver_env(Some("cvc5 --lang smt2"), timeout).unwrap_err();
        assert!(
            err.to_string().contains("POLYMORPH_AIS_SOLVER"),
            "unexpected error: {err}"
        );
        // Unclosed quote must error loudly instead of falling back.
        let err = parse_solver_env(Some("\"unclosed {input}"), timeout).unwrap_err();
        assert!(
            err.to_string().contains("POLYMORPH_AIS_SOLVER"),
            "unexpected error: {err}"
        );
        // Valid custom command line succeeds.
        let ok = parse_solver_env(Some("cvc5 --lang smt2 {input}"), timeout).unwrap();
        assert_eq!(ok.command, vec!["cvc5", "--lang", "smt2", "{input}"]);
        // Empty command strings fail loudly via from_command_line and quoted empty override.
        assert!(SolverSpec::from_command_line("", timeout).is_err());
        let err = parse_solver_env(Some("\"\""), timeout).unwrap_err();
        assert!(
            err.to_string().contains("POLYMORPH_AIS_SOLVER"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn registered_backends_include_smtlib2_verus_and_cbmc() {
        let ids: Vec<&str> = BackendRegistry::all().iter().map(|d| d.id).collect();
        assert!(ids.contains(&"smtlib2"));
        assert!(ids.contains(&"verus"));
        assert!(ids.contains(&"cbmc"));
    }

    fn make_dummy_v1_doc() -> CertificateDoc {
        let cert = cert::Certificate::build(
            polymorph_ais::types::Property::default(),
            "f".into(),
            1,
            5,
            "sha256:00".into(),
            Vec::new(),
            Vec::new(),
            cert::BackendPin {
                name: "smtlib2".into(),
                version: "z3".into(),
                binary_digest: "sha256:11".into(),
                command: vec!["z3".into(), "{input}".into()],
            },
            &[],
            &std::collections::BTreeMap::new(),
            "",
            "polymorph proof recheck --cert c.json",
        )
        .unwrap();
        CertificateDoc::V1(cert)
    }

    fn make_dummy_v2_doc(mechanism: cert::DeductiveMechanism) -> CertificateDoc {
        let cert = cert::CertificateV2::build(
            TrustTier::FormalDeductive,
            mechanism,
            "rust".into(),
            polymorph_ais::types::Property::default(),
            "f".into(),
            1,
            5,
            "sha256:00".into(),
            Vec::new(),
            Vec::new(),
            cert::ToolchainPin {
                name: "verus".into(),
                version: "0.2026.01.01".into(),
                primary_binary_digest: "sha256:11".into(),
                components: Vec::new(),
                toolchain_id: None,
                command: vec!["verus".into()],
            },
            cert::CertificateGuards {
                vacuity_checked: true,
                consistency_checked: true,
                unwinding_assertions_discharged: None,
            },
            Vec::new(),
            "",
            "polymorph proof recheck --cert c.json",
            cert::ArtifactKind::RerunSpec,
            b"{}",
        )
        .unwrap();
        CertificateDoc::V2(cert)
    }

    #[test]
    fn recheck_cli_parses_allow_version_family_flag() {
        use clap::Parser;
        match ProofCli::try_parse_from([
            "proof",
            "recheck",
            "--cert",
            "c.json",
            "--allow-version-family",
        ])
        .unwrap()
        .cmd
        {
            ProofCmd::Recheck {
                allow_version_family,
                ..
            } => assert!(allow_version_family),
            other => panic!("unexpected parse: {other:?}"),
        }
    }

    #[test]
    fn allow_version_family_guard_enforced() {
        let v1 = make_dummy_v1_doc();
        let v2_native = make_dummy_v2_doc(cert::DeductiveMechanism::NativeDeductive);
        let v2_bounded = make_dummy_v2_doc(cert::DeductiveMechanism::BoundedUnwind);
        let v2_kernel = make_dummy_v2_doc(cert::DeductiveMechanism::ProofTermKernel);

        // Disabled flag is always allowed.
        assert!(validate_version_family(&v1, false, false).is_ok());
        assert!(validate_version_family(&v2_native, false, false).is_ok());

        // Without --differential on ais-cert-v1 or non-proof_term_kernel ais-cert-v2 -> rejected.
        assert!(validate_version_family(&v1, true, false).is_err());
        assert!(validate_version_family(&v2_native, true, false).is_err());
        assert!(validate_version_family(&v2_bounded, true, false).is_err());

        // Paired with --differential OR proof_term_kernel -> accepted by version-family guard.
        assert!(validate_version_family(&v1, true, true).is_ok());
        assert!(validate_version_family(&v2_native, true, true).is_ok());
        assert!(validate_version_family(&v2_kernel, true, false).is_ok());
    }

    #[test]
    fn write_bytes_atomic_creates_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested").join("deep").join("out.json");
        write_bytes_atomic(&target, br#"{"ok":true}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"ok":true}"#);
    }

    #[test]
    fn parses_a_documented_reply_and_tolerates_fences() {
        let text = "```json\n{\"invariants\":{\"loop1\":[\"i >= 0\",\"i <= n\"]},\"variants\":{\"loop1\":\"n - i\"}}\n```";
        let anns = parse_annotations(text).expect("parses");
        assert_eq!(anns.len(), 3);
        assert_eq!(anns[0].target, "loop1");
        assert_eq!(anns[2].kind, "variant");
    }

    #[test]
    fn prose_without_json_is_a_proposer_fault() {
        let err = parse_annotations("I think the invariant is i >= 0").unwrap_err();
        assert!(matches!(err, ProposerError::Malformed(_)));
    }

    #[test]
    fn wrong_shape_is_a_proposer_fault() {
        let err = parse_annotations("{\"invariants\": {\"loop1\": \"i >= 0\"}}").unwrap_err();
        assert!(matches!(err, ProposerError::Malformed(_)));
    }

    #[test]
    fn an_empty_proposal_is_a_decline() {
        let err = parse_annotations("{\"invariants\":{}}").unwrap_err();
        assert!(matches!(err, ProposerError::Declined(_)));
    }

    fn ledger_for(rounds: &[(u64, bool)]) -> Vec<serde_json::Value> {
        use polymorph_ais::types::{Cost, Round, Verdict};
        let rounds: Vec<Round> = rounds
            .iter()
            .enumerate()
            .map(|(i, (tokens, estimated))| Round {
                round: u32::try_from(i).unwrap(),
                proposer: "llm:test".into(),
                candidates: 1,
                obligations_checked: 1,
                obligations_discharged: 0,
                failed: Vec::new(),
                class: None,
                solver_ms: 5,
                tokens: *tokens,
                tokens_estimated: *estimated,
                annotations: Vec::new(),
            })
            .collect();
        let response = Response {
            verdict: Verdict::BudgetExhausted,
            inferred: false,
            annotations: Vec::new(),
            certificate: None,
            counterexamples: Vec::new(),
            cost: Cost {
                tokens: rounds.iter().map(|r| r.tokens).sum(),
                tokens_estimated: rounds.iter().any(|r| r.tokens_estimated),
                solver_ms: 10,
                wall_ms: 20,
            },
            rounds,
            provenance: Default::default(),
            failure: None,
        };
        let request: Request = serde_json::from_value(serde_json::json!({
            "source": {"language": "ais-core", "files": [{"path": "u.ais", "text": "fn f() -> int { return 0; }"}]},
            "property": {"kind": "postcondition"},
            "backend": {"name": "smtlib2"},
            "budget": {"max_rounds": 2, "solver_timeout_s": 5, "token_budget": 0, "total_wall_s": 60}
        }))
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.json");
        write_events(&path, &request, &response, None, TrustTier::FormalDeductive).unwrap();
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
    }

    #[test]
    fn measured_tokens_reach_the_ledger_unflagged() {
        // 150 = the provider's prompt + completion for the round.
        let events = ledger_for(&[(150, false)]);
        assert_eq!(events[0]["type"], "ais_round");
        assert_eq!(events[0]["tokens"], 150);
        assert_eq!(events[0]["tokens_estimated"], false);
        let finished = events.last().unwrap();
        assert_eq!(finished["type"], "ais_finished");
        assert_eq!(finished["trust_tier"], "formal_deductive");
        assert_eq!(finished["cost"]["tokens"], 150);
        assert_eq!(finished["cost"]["tokens_estimated"], false);
    }

    #[test]
    fn one_estimated_round_flags_the_whole_cost() {
        let events = ledger_for(&[(150, false), (40, true)]);
        assert_eq!(events[0]["tokens_estimated"], false);
        assert_eq!(events[1]["tokens_estimated"], true);
        let finished = events.last().unwrap();
        assert_eq!(finished["cost"]["tokens"], 190);
        assert_eq!(finished["cost"]["tokens_estimated"], true);
    }

    #[tokio::test]
    async fn build_llm_proposer_propagates_strict_config_offline_and_tls_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let user_cfg = tmp.path().join("user.toml");
        let proj_cfg = tmp.path().join("project.toml");
        let paths = polymorph_core::config::ConfigPaths {
            user_config: user_cfg.clone(),
            project_config: proj_cfg.clone(),
            user_policy: None,
            system_policy: None,
            trust_store: Some(tmp.path().join("trusted-repos.toml")),
            repo_root: Some(tmp.path().to_path_buf()),
        };
        let overrides = polymorph_core::config::CliOverrides::default();

        // 1. No providers configured -> benign NoProviders fallback.
        std::fs::write(&user_cfg, "").unwrap();
        std::fs::write(&proj_cfg, "").unwrap();
        let res = build_llm_proposer_with_paths(
            &paths,
            None,
            &overrides,
            &polymorph_core::config::TrustOptions::default(),
            false,
        )
        .await
        .expect("empty providers should return Ok(NoProviders)");
        assert!(matches!(res, ProposerBuildResult::NoProviders));

        // 2. --strict-config with untrusted project key -> CliExit::USAGE_OR_STRICT_CONFIG (exit 2).
        std::fs::write(&proj_cfg, "[agent]\nverify_cmds = [\"echo untrusted\"]\n").unwrap();
        let strict_opts = polymorph_core::config::TrustOptions {
            strict_config: true,
            ..Default::default()
        };
        let err = match build_llm_proposer_with_paths(&paths, None, &overrides, &strict_opts, false)
            .await
        {
            Ok(_) => panic!("strict-config violation must not fall back"),
            Err(e) => e,
        };
        let exit = err
            .downcast_ref::<crate::CliExit>()
            .expect("must map strict config error to CliExit");
        assert_eq!(exit.code, crate::CliExit::USAGE_OR_STRICT_CONFIG);

        // 3. --offline with non-loopback provider -> hard error.
        std::fs::write(&proj_cfg, "").unwrap();
        std::fs::write(
            &user_cfg,
            "[[providers]]\nid = \"cloud\"\nbase_url = \"https://api.example.invalid/v1\"\nmodels = [\"cloud::m\"]\n",
        )
        .unwrap();
        let err = match build_llm_proposer_with_paths(
            &paths,
            None,
            &overrides,
            &polymorph_core::config::TrustOptions::default(),
            true,
        )
        .await
        {
            Ok(_) => panic!("offline non-loopback provider must fail loudly"),
            Err(e) => e,
        };
        assert!(
            err.to_string().to_lowercase().contains("offline"),
            "unexpected offline error: {err}"
        );

        // 4. Cleartext non-loopback HTTP URL -> TLS validation hard error.
        std::fs::write(
            &user_cfg,
            "[[providers]]\nid = \"insecure\"\nbase_url = \"http://api.example.invalid/v1\"\nmodels = [\"insecure::m\"]\n",
        )
        .unwrap();
        let err = match build_llm_proposer_with_paths(
            &paths,
            None,
            &overrides,
            &polymorph_core::config::TrustOptions::default(),
            false,
        )
        .await
        {
            Ok(_) => panic!("cleartext non-loopback HTTP provider must fail TLS validation"),
            Err(e) => e,
        };
        let msg = err.to_string().to_lowercase();
        assert!(
            msg.contains("http") || msg.contains("https") || msg.contains("tls"),
            "unexpected TLS error: {err}"
        );
    }
}

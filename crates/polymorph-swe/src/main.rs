//! `polymorph` CLI — the substrate command surface.
//!
//! `polymorph` with no subcommand prints this surface and exits.
//!
//! polymorph mcp MCP stdio server (one `drive` tool)
//! polymorph exec <prompt> headless single-turn
//! polymorph proof <command> invariant synthesis, verdicts, certificates
//! polymorph review <command> reviewer loops and plan execution
//! polymorph sessions|config|... sessions, configuration, providers, models,
//! delegate, eval, update-catalog
//! polymorph clean reclaim old harness artifacts (logs, attempts, tool-output,
//!     session rows only with --force)

use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};

mod clean;
mod exports;
mod ledger;
mod onboard;
mod proof;
mod tracing_setup;
mod trust_rollback;

#[derive(Debug, Parser)]
#[command(
    name = "polymorph",
    version,
    about = "Execution substrate for AI coding harnesses"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Generate shell completions for the given shell and exit.
    #[arg(long, value_enum)]
    completions: Option<Shell>,

    /// Session database path (default:./.polymorph/sessions.db).
    #[arg(long, global = true)]
    db: Option<std::path::PathBuf>,

    /// Force `options.debug` on (highest config precedence: beats env/files). Absent = leave the
    /// merged file+env value untouched.
    #[arg(long, global = true, action = clap::ArgAction::SetTrue)]
    debug: bool,

    /// Trust `./.polymorph/config.toml` for this invocation (still bounded by
    /// user/system policies and conjunctive LayeredGate rules).
    #[arg(long = "trust-repo-config", global = true, action = clap::ArgAction::SetTrue)]
    trust_repo_config: bool,

    /// Ignore `./.polymorph/config.toml` for this invocation.
    #[arg(long = "no-project-config", global = true, action = clap::ArgAction::SetTrue)]
    no_project_config: bool,

    /// Treat any stripped untrusted key in `./.polymorph/config.toml` as fatal (exit 2).
    #[arg(long = "strict-config", global = true, action = clap::ArgAction::SetTrue)]
    strict_config: bool,

    /// Enforce offline / localhost-only network egress (`no_proxy`, no redirects,
    /// loopback-only endpoints, `update-catalog` and web tools disabled).
    #[arg(long, global = true, action = clap::ArgAction::SetTrue)]
    offline: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Headless single-turn: run one prompt, stream result, exit.
    Exec {
        /// The prompt to run.
        prompt: String,
        /// Override the model (default: head of the `default` role chain).
        #[arg(long)]
        model: Option<String>,
        /// Override the system prompt (default: Polymorph engineering brief).
        #[arg(long)]
        system: Option<String>,
        /// Path scope for chain pins (unpinned paths use the role chain).
        #[arg(long)]
        scope: Option<String>,
    },
    /// MCP stdio server: bounded drive, invariant-synthesis, and certificate-recheck tools for Claude Code, Codex, Cursor, or any MCP client.
    Mcp {
        /// Allowed repository root directory for `drive` (repeatable; defaults to cwd).
        #[arg(long = "allow-repo")]
        allow_repo: Vec<std::path::PathBuf>,
        /// Reject any `drive` request supplying `verify_cmds`.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        no_verify_cmds: bool,
    },
    /// Session management.
    Sessions {
        #[command(subcommand)]
        cmd: SessionsCmd,
    },
    /// Config management.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Provider management.
    Providers {
        #[command(subcommand)]
        cmd: ProvidersCmd,
    },
    /// Model catalog.
    Models {
        #[command(subcommand)]
        cmd: ModelsCmd,
    },
    /// Subagent fan-out demo.
    Delegate {
        #[command(subcommand)]
        cmd: DelegateCmd,
    },
    /// Reviewer-loop demos and verdict checks.
    Review {
        #[command(subcommand)]
        cmd: ReviewCmd,
    },
    /// Experimental. Proofs over `ais-core`/Z3, Rust/Verus, and C/CBMC: run a
    /// request to a verdict, re-check a certificate, or run the benchmark.
    /// Requires the corresponding backend toolchain (`z3`, `verus`, or `cbmc`);
    /// see docs/PROOF.md.
    Proof {
        #[command(subcommand)]
        cmd: proof::ProofCmd,
    },
    Eval {
        #[command(subcommand)]
        cmd: EvalCmd,
    },
    /// Manage hash-pinned trusted repositories (`~/.config/polymorph/trusted-repos.toml`).
    Trust {
        #[command(subcommand)]
        cmd: trust_rollback::TrustCmd,
    },
    /// Inspect, recover, or discard unrecovered `.polymorph/active-rollback/` journals.
    Rollback {
        #[command(subcommand)]
        cmd: trust_rollback::RollbackCmd,
    },
    /// Idempotent local-first setup for MCP clients, Ollama defaults, and language presets.
    Init(onboard::InitArgs),
    /// Read-only zero-token preflight diagnostics (`doctor-v1` with `--json`).
    Doctor(onboard::DoctorArgs),
    /// Verify append-only hash-chained `ledger-v1` JSONL files and optional DSSE attestations.
    Ledger {
        #[command(subcommand)]
        cmd: ledger::LedgerCmd,
    },
    /// Export offline single-file HTML execution traces from `--events-json` or `ledger.jsonl`.
    Trace {
        #[command(subcommand)]
        cmd: exports::TraceCmd,
    },
    /// Render a deterministic Markdown PR summary from `--events-json` or `ledger.jsonl`.
    Report(exports::ReportArgs),
    /// Refresh the models.dev capability catalog.
    UpdateCatalog {
        /// Override the registry URL (default: models.dev; tests use a mock).
        #[arg(long)]
        url: Option<String>,
    },
    /// Reclaim local harness artifacts older than a cutoff: `.polymorph` logs,
    /// attempts and tool-output by default; `--all` adds session rows (still
    /// gated on `--force`).
    Clean {
        /// Root whose `.polymorph` state is cleaned (default: `.`).
        #[arg(long, default_value = ".")]
        root: std::path::PathBuf,
        /// Delete entries older than N days (0 = everything older than now;
        /// the newest log is always spared).
        #[arg(long, default_value_t = 7)]
        older_than_days: u64,
        /// Report what would be removed without deleting anything.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        dry_run: bool,
        /// Clean `.polymorph/logs`.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        logs: bool,
        /// Clean `.polymorph/attempts`.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        attempts: bool,
        /// Clean `.polymorph/tool-output`.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        tool_output: bool,
        /// Delete session rows older than the cutoff (requires `--force`).
        #[arg(long, action = clap::ArgAction::SetTrue)]
        sessions: bool,
        /// Consent for `--sessions` — the only class that needs it.
        #[arg(long, action = clap::ArgAction::SetTrue)]
        force: bool,
        /// Select every class (sessions still require `--force`).
        #[arg(long, action = clap::ArgAction::SetTrue)]
        all: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SessionsCmd {
    List,
    Create { title: String },
    Switch { id: String },
    Delete { id: String },
}

#[derive(Debug, Subcommand)]
enum ConfigCmd {
    Show,
    Set { key: String, value: String },
}

#[derive(Debug, Subcommand)]
enum ProvidersCmd {
    List,
    Add { name: String },
}

#[derive(Debug, Subcommand)]
enum ModelsCmd {
    List,
}

#[derive(Debug, Subcommand)]
enum DelegateCmd {
    /// Fan out N echo children on one task, await all, print typed results.
    /// No LLM: proves the bus lifecycle (spawn/steer/stop/fan-out/worktrees).
    /// With `--repo`, children work in real git worktrees (else in-place temp).
    Run {
        /// How many children (1–8).
        #[arg(long, default_value_t = 2)]
        children: u32,
        /// The brief every child receives (clean context: ONLY this).
        #[arg(long)]
        task: String,
        /// Role for budget routing (default: `default`; smol|tiny run smol).
        #[arg(long)]
        role: Option<String>,
        /// Git repo for worktree-isolated children (refused when not a repo).
        #[arg(long)]
        repo: Option<std::path::PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ReviewCmd {
    /// Run the reviewer loop over scripted reviewer/executor doubles. No LLM: proves verdict +
    /// convergence + mode wiring.
    Demo {
        /// Loop mode: plan (critique a plan) or act (critique an artifact).
        #[arg(long, default_value = "plan")]
        mode: String,
        /// Scripted behavior: pass | fail-once | never | survivor.
        #[arg(long, default_value = "fail-once")]
        script: String,
    },
    /// Parse + validate a verdict JSON file (exit 1 names the fault).
    Check {
        /// Path to the verdict JSON file.
        path: std::path::PathBuf,
    },
    /// Run the live reviewer loop over LLM turns (needs key). Both modes live:
    /// plan critiques a plan document, act critiques an artifact.
    /// Reviewer + fixer are Bus children; executor rewrites TEXT in memory
    /// (no tool calls yet; the artifact file is read-only input, never
    /// written back).
    Run {
        #[command(flatten)]
        args: Box<ReviewRunArgs>,
    },
    /// Drive a goal to a verdict with machine-readable events (needs key).
    /// `run` + `--events-json`: goal-as-text in, `DriveEvent` vec JSON out
    /// (the machine seam), human board on stdout. DAG pre-pass and merge-back
    /// are not implemented.
    Drive {
        #[command(flatten)]
        args: Box<ReviewRunArgs>,
        /// Write the DriveEvent vec JSON here (drive machine seam).
        #[arg(long)]
        events_json: Option<std::path::PathBuf>,
    },
    /// Run the SAME seeded case through two live reviewer arms and compare. Arm A reviews on
    /// `--review-model-a`, arm B on `--review-model-b`; both fixers share the mode executor chain
    /// text-only (no `--tools`: the reviewer is the isolated variable, and spend stays bounded).
    /// Needs key, like `run`.
    EvalAb {
        #[command(flatten)]
        args: Box<ReviewEvalAbArgs>,
    },
    /// Run the admitted agent-bench corpus task-by-task through the live loop and/or single-shot
    /// arms and score hidden tests. Each task runs in a pid-scoped temp copy (InPlace-on-copies —
    /// no merge-back exists yet, so worktree fixes would evaporate before scoring). Needs key, like
    /// `run`.
    Bench {
        #[command(flatten)]
        args: Box<ReviewBenchArgs>,
    },
    /// Re-score recorded bench outcomes offline and gate the board. File or
    /// dir (dir = sorted `*.bench.json`); red gate bails non-zero (CI
    /// must fail the build, not print red). No key.
    BenchCheck {
        /// Recording file or dir of `*.bench.json` recordings.
        #[arg(long)]
        path: std::path::PathBuf,
        /// Minimum resolve rate to hold the gate green (default 1.0).
        #[arg(long, default_value_t = 1.0)]
        min_rate: f64,
    },
    /// Show a PLAN.md file as a task board (parse + validate; exit 1 names the fault with its
    /// line). Offline, no key. With `--session`, the board shows the session's saved plan graph
    /// falling back to the file when the session holds no plan.
    PlanShow {
        /// Path to the PLAN.md file (read-only; always parsed for the title).
        #[arg(long)]
        plan: std::path::PathBuf,
        /// Session id whose saved plan graph replaces the file graph.
        #[arg(long)]
        session: Option<String>,
    },
    /// Drive a PLAN.md file through per-task reviewer loops with executor write-back. Text-only
    /// plan fixer; needs key, like `run`. Never overwrites the input (`--out` required for the
    /// updated PLAN.md); `--checkpoint` JSON resumes/saves run state (opt-in). Exits 0 only when
    /// every task passes; exits 1 on failure, escalation, write-back error, or blocked tasks
    /// unless `--allow-partial-exit-zero` is passed.
    PlanDrive {
        #[command(flatten)]
        args: Box<ReviewPlanArgs>,
    },
}

/// `review run` flags (flattened into the `Run` variant, boxed: the variant
/// outgrew clippy's `large_enum_variant` budget as flags accumulated, and
/// only indirection shrinks a variant — nesting alone never does).
#[derive(Debug, Args)]
struct ReviewRunArgs {
    /// Goal the reviewer holds the artifact to.
    #[arg(long, required_unless_present = "drive_spec_file")]
    goal: Option<String>,
    /// Path to the artifact file under review (read-only; its path is
    /// shared with the reviewer so findings name real files). Required
    /// unless `--artifact-files`, `--diff`, or `--drive-spec-file` is given;
    /// with either set flag, it is the first member of the artifact set.
    #[arg(long, required_unless_present_any = ["artifact_files", "diff", "drive_spec_file"])]
    artifact_file: Option<std::path::PathBuf>,
    /// Multi-file artifact set, repeatable: a path, or a glob (`*?[{`; matched against workdir-
    /// relative paths, gitignore-aware, re-expanded every round) graded together with `--artifact-
    /// file` and `--diff` files under one ARTIFACT FILES UNDER REVIEW section, each with a path
    /// header and line numbers. A glob matching nothing refuses the run. With `--repo`, read from
    /// the drive's worktree.
    #[arg(long = "artifact-files", value_name = "PATH|GLOB")]
    artifact_files: Vec<String>,
    /// Worktree-diff review: grade every file the workdir changed vs a git base (default HEAD) —
    /// modified, added, deleted, untracked-not-ignored — re-read after each fix turn, so files the
    /// fixer touches join the set. Small files in full, large ones as a diff vs the base. Needs git
    /// and a work tree; with `--repo`, the drive's worktree, and the default base is the drive's
    /// start commit.
    #[arg(
        long,
        value_name = "BASE",
        num_args = 0..=1,
        default_missing_value = "HEAD"
    )]
    diff: Option<String>,
    /// Acceptance criteria text (may be empty).
    #[arg(long, default_value = "")]
    criteria: String,
    /// Loop mode: act (artifact) or plan (plan document, PLAN.md convention).
    #[arg(long, default_value = "act")]
    mode: String,
    /// Path scope for chain pins (unpinned paths use the role chain).
    #[arg(long)]
    scope: Option<String>,
    /// Git repo to drive in isolation (refused when not a repo): the whole
    /// drive runs in ONE detached worktree of its HEAD, removed when the
    /// drive ends (passed or not); the repo's own tree and index are never
    /// written. Artifact paths are repo-relative.
    #[arg(long = "worktree-repo", alias = "repo")]
    repo: Option<std::path::PathBuf>,
    /// Read drive parameters from a JSON spec file (avoids argv exposure and
    /// leading-hyphen parsing errors on goal, criteria, verify commands, and diff base).
    #[arg(long = "drive-spec-file")]
    pub drive_spec_file: Option<std::path::PathBuf>,
    /// Review-pack file (default: muse-spark-1.3 review pack, read-only).
    #[arg(long, default_value = "prompts/muse/muse-spark-1.3/review.md")]
    review_pack: std::path::PathBuf,
    /// Executor-pack file for act mode (default: glm-5.3 act pack).
    /// Ignored in plan mode (see --plan-pack).
    #[arg(long, default_value = "prompts/glm/glm-5.3/act.md")]
    exec_pack: std::path::PathBuf,
    /// Executor-pack file for plan mode (default: glm-5.3 plan pack).
    /// Ignored in act mode (see --exec-pack).
    #[arg(long, default_value = "prompts/glm/glm-5.3/plan.md")]
    plan_pack: std::path::PathBuf,
    /// Max reviewer→executor rounds (spend guard; surviving-strike
    /// threshold stays at the LoopConfig default of 3). A harness-seeded
    /// CREATE round 1 (see `--no-create-seed`) counts as a round.
    #[arg(long, default_value_t = 3)]
    max_rounds: u32,
    /// Let the fixer wield tools (read/grep/glob/write/edit/bash) through
    /// the registry, Gate-enforced. Off by default: text-only fixing stays.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    tools: bool,
    /// Max model→tools→results feed rounds per fix turn (spend guard for
    /// `--tools`; reviewer→executor rounds stay capped by `--max-rounds`).
    /// Up to `[agent] max_bonus_tool_rounds` (default 3) verification
    /// rounds follow while each round still mutates or verifies.
    #[arg(long, default_value_t = 30)]
    max_tool_rounds: u32,
    /// Opt-in LSP error gate: a passing verdict becomes a fail while the last fix turn left error-
    /// severity LSP diagnostics on files it mutated. Also enabled by `[agent] lsp_error_gate =
    /// true`. Off by default: diagnostics stay evidence + warn-only.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    lsp_error_gate: bool,
    /// Experimental opt-in proof gate: after every fix turn, run the proof
    /// request in this JSON file (format in docs/PROOF.md; source paths
    /// resolve against the workdir) and veto a
    /// pass unless every obligation discharges. The highest deterministic gate:
    /// proof > tests > LSP > review. Supports `ais-core`/Z3, Rust/Verus, and
    /// C/CBMC backends.
    #[arg(long)]
    proof_request: Option<std::path::PathBuf>,
    /// Read-only reviewer tools: the reviewer may `read`/ `grep`/`glob` the drive's workdir (plus
    /// `lsp_hover`/`lsp_definition` /`lsp_references` when `[[lsp_servers]]` are configured) for up
    /// to `[agent] reviewer_tool_rounds` (default 4) tool rounds, then answers with the usual JSON
    /// verdict. Harness allowlist (never write/edit/ bash/MCP, whatever `[permissions]` allow; its
    /// deny list still applies). A finding on a file neither in the brief nor inspected is dropped.
    /// Also enabled by `[agent] reviewer_tools = true`. With `--repo`, the drive's worktree. Off by
    /// default: the reviewer stays one text turn.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    reviewer_tools: bool,
    /// Harness verify command, repeatable: after every fix turn the harness runs each in order in
    /// the drive's workdir (stopping at the first failure) via the platform shell, BEFORE the
    /// reviewer. Results reach the reviewer as evidence; a nonzero exit, timeout or spawn failure
    /// turns a passing verdict into a fail fed back to the fixer. Operator-trusted: NOT checked by
    /// the fixer's tool Gate. Replaces `[agent] verify_cmds` when given.
    #[arg(long = "verify-cmd", value_name = "CMD")]
    verify_cmd: Vec<String>,
    /// Per-command timeout for the verify gate in seconds (default:
    /// `[agent] verify_timeout_secs`, 600). Expiry kills the process tree.
    #[arg(long, value_name = "SECS")]
    verify_timeout_secs: Option<u64>,
    /// Ask the reviewer in round 1 of a CREATE job too. By default, when the artifact file is
    /// missing and no content was given, the harness answers round 1 with the creation finding the
    /// reviewer is prescribed to emit (no reviewer call; the round still counts toward `--max-
    /// rounds`) and the fixer starts at once. An artifact set seeds only when every member is a
    /// missing declared path and the diff (if any) is empty. Also off with `[agent] create_seed =
    /// false`.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    no_create_seed: bool,
    /// What a non-passing in-place run does with the files the fixer's `write`/`edit` calls
    /// changed: `rollback` restores each to its pre-drive bytes (deleting files and empty dirs the
    /// drive created) unless someone changed it after the drive's last write (a reported conflict,
    /// left as-is), archiving the drive's versions under `.polymorph/attempts/`; also on Ctrl-C.
    /// `keep` leaves the tree as the drive left it. Default: `[agent] drive_on_fail` (rollback) for
    /// `drive`, keep for `run`. Files a fixer `bash` command changed are rolled back only where
    /// change detection saw it and git proves the original; the rest are reported (`NOT RESTORABLE`
    /// / `LEFT BEHIND` via git status).
    #[arg(long = "on-fail", value_name = "MODE", value_parser = ["rollback", "keep"])]
    on_fail: Option<String>,
    /// Edit tool format override for fixer turns (`auto`, `hashline`, or `str_replace`).
    #[arg(long = "edit-format", value_parser = parse_edit_format)]
    pub edit_format: Option<polymorph_core::config::EditFormat>,
    /// Protect test files and verify-command targets during fixer turns.
    #[arg(long = "protect-tests", action = clap::ArgAction::SetTrue)]
    pub protect_tests: bool,
    /// Opt-in override allowing fixer edits to harness/protected metadata paths.
    #[arg(long = "allow-harness-edits", action = clap::ArgAction::SetTrue)]
    pub allow_harness_edits: bool,
    /// Opt-in override allowing fixer edits to `.gitignore`.
    #[arg(long = "allow-gitignore-edit", action = clap::ArgAction::SetTrue)]
    pub allow_gitignore_edit: bool,
    /// Write an atomic `receipt-v1` JSON completion receipt here.
    #[arg(long = "receipt-out")]
    pub receipt_out: Option<std::path::PathBuf>,
    /// Append canonical hash-chained `ledger-v1` JSONL records here
    /// (falls back to trusted `[agent] ledger_path` when omitted).
    #[arg(long = "ledger")]
    pub ledger: Option<std::path::PathBuf>,
    /// Write a SARIF 2.1.0 report of findings, LSP errors, and proof vetoes here.
    #[arg(long = "sarif-out")]
    pub sarif_out: Option<std::path::PathBuf>,
    /// Write a DSSE v1 / in-toto Statement v1 attestation envelope here.
    #[arg(long = "attest-out")]
    pub attest_out: Option<std::path::PathBuf>,
    /// Optional Ed25519 signing key file for `--attest-out`
    /// (PKCS#8 PEM or 32-byte raw/hex/base64; falls back to `POLYMORPH_LEDGER_SIGNING_KEY`
    /// when non-empty).
    #[arg(long = "signing-key")]
    pub signing_key: Option<std::path::PathBuf>,
    /// Disable all verify commands, including `[agent] verify_cmds` from config.
    #[arg(long = "no-verify-cmds", action = clap::ArgAction::SetTrue)]
    pub no_verify_cmds: bool,
    /// Internal flag set when a parent process already holds the repository drive lock.
    #[arg(long = "lock-held-by-parent", action = clap::ArgAction::SetTrue, hide = true)]
    pub lock_held_by_parent: bool,
}

/// `review eval-ab` flags.
#[derive(Debug, Args)]
struct ReviewEvalAbArgs {
    /// Goal both arms hold the artifact to.
    #[arg(long)]
    goal: String,
    /// Path to the artifact file under review (read-only; shared with both
    /// reviewers so findings name real files).
    #[arg(long)]
    artifact_file: std::path::PathBuf,
    /// Acceptance criteria text (may be empty).
    #[arg(long, default_value = "")]
    criteria: String,
    /// Loop mode for both arms: act (artifact) or plan (plan document).
    #[arg(long, default_value = "act")]
    mode: String,
    /// Path scope for chain pins (both arms; unpinned paths use chains).
    #[arg(long)]
    scope: Option<String>,
    /// Review-pack file (default: muse-spark-1.3 review pack, read-only).
    #[arg(long, default_value = "prompts/muse/muse-spark-1.3/review.md")]
    review_pack: std::path::PathBuf,
    /// Executor-pack file for act mode (default: glm-5.3 act pack).
    /// Ignored in plan mode (see --plan-pack).
    #[arg(long, default_value = "prompts/glm/glm-5.3/act.md")]
    exec_pack: std::path::PathBuf,
    /// Executor-pack file for plan mode (default: glm-5.3 plan pack).
    /// Ignored in act mode (see --exec-pack).
    #[arg(long, default_value = "prompts/glm/glm-5.3/plan.md")]
    plan_pack: std::path::PathBuf,
    /// Reviewer model for arm A.
    #[arg(long)]
    review_model_a: String,
    /// Reviewer model for arm B (same resolution as --review-model-a).
    #[arg(long)]
    review_model_b: String,
    /// Max reviewer→executor rounds PER ARM (spend guard: worst case is
    /// 2 arms × max_rounds rounds × 2 turns; default 2 bounds a probe to
    /// 8 turns. Surviving-strike threshold stays at the LoopConfig
    /// default of 3).
    #[arg(long, default_value_t = 2)]
    max_rounds: u32,
}

/// `review bench` flags.
#[derive(Debug, Args)]
struct ReviewPlanArgs {
    /// PLAN.md input file (read-only; never overwritten — see --out).
    /// Always parsed: the title comes from the file even on resume
    /// (checkpoint precedent — the file is the human artifact).
    #[arg(long)]
    plan: std::path::PathBuf,
    /// Where to write the updated PLAN.md (REQUIRED: the input is never
    /// overwritten by default).
    #[arg(long)]
    out: std::path::PathBuf,
    /// Checkpoint JSON path (opt-in): resume from it when it exists, save
    /// the end state there when the drive completes.
    #[arg(long)]
    checkpoint: Option<std::path::PathBuf>,
    /// Session id for plan persistence: resume the graph from the session store when no checkpoint
    /// file applies, and save the end state there when the drive completes. Checkpoint files keep
    /// working.
    #[arg(long)]
    session: Option<String>,
    /// Max reviewer→executor rounds per task (spend guard).
    #[arg(long, default_value_t = 2)]
    max_rounds: u32,
    /// Review-pack file (default: muse-spark-1.3 review pack, read-only).
    #[arg(long, default_value = "prompts/muse/muse-spark-1.3/review.md")]
    review_pack: std::path::PathBuf,
    /// Executor-pack file for plan mode (default: glm-5.3 plan pack).
    #[arg(long, default_value = "prompts/glm/glm-5.3/plan.md")]
    plan_pack: std::path::PathBuf,
    /// Write the DriveEvent JSON array here atomically (creates parent dirs).
    #[arg(long)]
    events_json: Option<std::path::PathBuf>,
    /// Append canonical hash-chained `ledger-v1` JSONL records here
    /// (falls back to trusted `[agent] ledger_path` when omitted).
    #[arg(long)]
    ledger: Option<std::path::PathBuf>,
    /// Return exit code 0 even if some DAG tasks failed or stayed blocked.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    allow_partial_exit_zero: bool,
}

/// `review bench` flags.
#[derive(Debug, Args)]
struct ReviewBenchArgs {
    /// Corpus TOML (default: the admitted fixture set; read-only input).
    #[arg(
        long,
        default_value = "crates/polymorph-review/tests/agent_bench/agent_bench_corpus.toml"
    )]
    corpus: std::path::PathBuf,
    /// Record dir (REQUIRED: a bench run that leaves no replayable artifact
    /// failed its purpose): one `*.bench.json` per task × arm. Created when
    /// missing.
    #[arg(long)]
    record: std::path::PathBuf,
    /// Score only this task id (bounded runs: probes without full spend).
    #[arg(long)]
    only: Option<String>,
    /// Arms to run: `loop` (reviewer loop, tools on) | `single` (one Act
    /// turn, tools on — tools held constant so the delta prices REVIEW) |
    /// `both` (default).
    #[arg(long, default_value = "both")]
    arm: String,
    /// Max reviewer→executor rounds per loop case (spend guard).
    #[arg(long, default_value_t = 2)]
    max_rounds: u32,
    /// Max model→tools→results feeds per fix turn / single turn.
    #[arg(long, default_value_t = 2)]
    max_tool_rounds: u32,
    /// Minimum resolve rate to hold the gate green (default 1.0).
    #[arg(long, default_value_t = 1.0)]
    min_rate: f64,
    /// Review-pack file (default: muse-spark-1.3 review pack, read-only).
    #[arg(long, default_value = "prompts/muse/muse-spark-1.3/review.md")]
    review_pack: std::path::PathBuf,
    /// Executor-pack file (default: glm-5.3 act pack, read-only).
    #[arg(long, default_value = "prompts/glm/glm-5.3/act.md")]
    exec_pack: std::path::PathBuf,
    /// Tool profile: `scoped-v1` (manifest-scoped writes, cargo-only shell)
    /// | `scoped-v1-bash` (same writes, bare-bash shell — discriminator for
    /// shell-phrasing vs systematic tool failure). Stamped on records.
    #[arg(long, default_value = "scoped-v1")]
    tool_profile: String,
    /// Tools-off axis: run the SINGLE arm with no tools (text-only control — prices tooling with
    /// review held constant). Requires `--arm single` (loop never sees this flag); records stamp
    /// `{profile}+single-notools` so boards stay attributable.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    single_no_tools: bool,
    /// Loop-worktree mode: run the LOOP fixer in per-turn kept Branch worktrees merged back into
    /// the case repo (prices isolation with tools held constant). Requires a loop arm (`--arm loop`
    /// or `both`); records stamp `{profile}+loop-worktree` so boards stay attributable. Default off
    /// (InPlace loop — boards comparable).
    #[arg(long, action = clap::ArgAction::SetTrue)]
    loop_worktree: bool,
    /// Preamble ablation: `full` | `minimal` (fence-ban-only — prices the example + op-shape
    /// lines). Records stamp `{profile}+preamble-min` so boards stay attributable.
    #[arg(long, default_value = "full")]
    preamble: String,
}

/// `eval` subcommands. `run` is the only live one (needs key); `check` replays `--record` JSONs
/// offline (CI gate, no key).
#[derive(Debug, Subcommand)]
enum EvalCmd {
    /// Run one live model turn against an expected end state and score it. Single attempt on
    /// `--model` (exec-override precedent: qualified + injected, no fallback — fallback would blur
    /// attribution). One case per invocation; batching is 's sweep (later).
    Run {
        #[command(flatten)]
        args: Box<EvalRunArgs>,
    },
    /// Re-score recorded model outputs offline and gate the board.
    /// File or dir (dir = sorted `*.eval.json`); red gate bails non-zero
    /// (`review check` precedent — CI must fail the build, not print red).
    Check {
        #[command(flatten)]
        args: Box<EvalCheckArgs>,
    },
    /// Sweep the edit corpus live: one model turn per scorable task,
    /// one v2 `*.eval.json` per case for `eval check` to gate. Single
    /// attempt per case on `--model` (no fallback — attribution over
    /// robustness). Rejection tasks skip NAMED (byte-compare cannot score
    /// rejection). Needs provider auth like `exec`.
    Sweep {
        #[command(flatten)]
        args: Box<EvalSweepArgs>,
    },
}

/// `eval run` flags.
#[derive(Debug, Args)]
struct EvalRunArgs {
    /// Natural-language change request (hand-written per sampled task).
    #[arg(long)]
    instruction: String,
    /// Path to the initial file (read-only input; scored copy runs isolated).
    #[arg(long)]
    input: std::path::PathBuf,
    /// Path to the expected end-state file (byte-exact comparison).
    #[arg(long)]
    expected: std::path::PathBuf,
    /// Subject model (REQUIRED: eval must name its subject; no chain default). Bare names qualify
    /// through claiming entries.
    #[arg(long)]
    model: String,
    /// System-pack file (default: glm-5.3 edit pack, read-only).
    #[arg(long, default_value = "prompts/glm/glm-5.3/edit.md")]
    system_pack: std::path::PathBuf,
    /// Eval format arm (default `hashline`): `str-replace` scores the baseline rival through its
    /// own pack + scorer. The default `--system-pack` follows this flag unless overridden
    /// explicitly (see `resolve_system_pack`).
    #[arg(long, default_value = "hashline")]
    format: String,
    /// Optional record dir: writes one JSON recording (case + output +
    /// outcome) for CI replay. Created when missing.
    #[arg(long)]
    record: Option<std::path::PathBuf>,
}

/// `eval check` flags.
#[derive(Debug, Args)]
struct EvalCheckArgs {
    /// Recording file or dir of `*.eval.json` recordings (read-only inputs;
    /// every case scores in its own tempdir, auto-removed).
    #[arg(long)]
    path: std::path::PathBuf,
    /// Minimum pass rate to hold the gate green (default 1.0: the
    /// edit-corpus 100% precedent — one regression goes red, never hides
    /// inside a percentage).
    #[arg(long, default_value_t = 1.0)]
    min_rate: f64,
}

/// `eval sweep` flags.
#[derive(Debug, Args)]
struct EvalSweepArgs {
    /// Corpus TOML (default: the committed edit-corpus fixture; read-only input).
    #[arg(
        long,
        default_value = "crates/polymorph-tools/tests/edit_corpus/edit_corpus.toml"
    )]
    corpus: std::path::PathBuf,
    /// Subject model (REQUIRED: eval must name its subject; no chain default). Bare names qualify
    /// through claiming entries.
    #[arg(long)]
    model: String,
    /// Record dir (REQUIRED: a sweep that leaves no CI artifact failed its
    /// purpose): one `*.eval.json` per scored case. Created when missing.
    #[arg(long)]
    record: std::path::PathBuf,
    /// System-pack file (default: glm-5.3 edit pack, read-only).
    #[arg(long, default_value = "prompts/glm/glm-5.3/edit.md")]
    system_pack: std::path::PathBuf,
    /// Eval format arm (default `hashline`): `str-replace` sweeps the
    /// baseline rival (own pack default, untagged prompts, str scorer +
    /// named skips for deletion/rename shapes). Records stamp it;
    /// `eval check` dispatches per record.
    #[arg(long, default_value = "hashline")]
    format: String,
    /// Score only this task id (bounded runs: proofs without full spend).
    #[arg(long)]
    only: Option<String>,
    /// Max attempts per case (default 2: one retry; 1 reproduces the
    /// single-shot behavior). Retries keep the same model with fault
    /// feedback (no fallback — attribution preserved); the board scores
    /// final attempts, first-attempt board prints separately (pass@k).
    #[arg(long, default_value_t = 2)]
    max_attempts: u32,
    /// Repeat the whole matrix N times. Run N records into `<record>/run-N/` (each replayable by
    /// `check` as-is); per-task pass rates + pooled board print at the end.
    #[arg(long, default_value_t = 1)]
    runs: u32,
    /// Minimum pass rate to hold the gate green (default 1.0).
    #[arg(long, default_value_t = 1.0)]
    min_rate: f64,
}

/// Typed non-zero CLI exit code carried through `anyhow::Error` and
/// downcast at the top boundary in [`main`]. Using typed error returns instead
/// of `std::process::exit` ensures async runtime shutdown, log-guard flushing,
/// and RAII rollback guards always run.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub(crate) struct CliExit {
    pub code: u8,
    pub message: String,
}

impl CliExit {
    /// CLI usage error (clap) or `--strict-config` untrusted-key violation.
    pub const USAGE_OR_STRICT_CONFIG: u8 = 2;
    /// Cross-process `<repo>/.polymorph/drive.lock` busy.
    pub const DRIVE_LOCK_BUSY: u8 = 3;
    /// Unrecovered `.polymorph/active-rollback/` crash journal present.
    pub const ROLLBACK_JOURNAL_PRESENT: u8 = 4;
    /// User-interrupted execution (`Ctrl-C`).
    pub const INTERRUPTED: u8 = 130;

    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Map the top-level CLI result into a raw exit code byte, printing any
/// diagnostic once. Separated from [`main`] so exit-code routing is directly
/// unit-tested without spawning subprocesses (`std::process::ExitCode` does
/// not implement `PartialEq`).
fn resolve_exit_code(result: anyhow::Result<()>) -> u8 {
    match result {
        Ok(()) => 0,
        Err(err) => {
            if let Some(cli_exit) = err.downcast_ref::<CliExit>() {
                if !cli_exit.message.is_empty() {
                    eprintln!("{}", cli_exit.message);
                }
                return cli_exit.code;
            }
            if let Some(cfg_err) = err.downcast_ref::<polymorph_core::config::ConfigError>() {
                if matches!(
                    cfg_err,
                    polymorph_core::config::ConfigError::StrictConfigViolation { .. }
                ) {
                    eprintln!("Error: {cfg_err}");
                    return CliExit::USAGE_OR_STRICT_CONFIG;
                }
            }
            if let Some(clap_err) = err.downcast_ref::<clap::Error>() {
                let _ = clap_err.print();
                return u8::try_from(clap_err.exit_code())
                    .unwrap_or(CliExit::USAGE_OR_STRICT_CONFIG);
            }
            eprintln!("Error: {err:?}");
            1
        }
    }
}

fn resolve_exit(result: anyhow::Result<()>) -> std::process::ExitCode {
    std::process::ExitCode::from(resolve_exit_code(result))
}

/// Explicit runtime instead of `#[tokio::main]`, for a bounded shutdown.
/// Dropping a runtime waits for every blocking task, and on Windows Tokio
/// reads child pipes on blocking threads: one stranded grandchild holding a
/// pipe (a wrapper-launched LSP server) kept `review drive` alive for an hour
/// after it printed its verdict. `async_main` still returns normally, so log
/// guards and async destructors run first; only work still stuck after that
/// is abandoned after [`SHUTDOWN_GRACE`].
fn main() -> std::process::ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Error: failed to initialize async runtime: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async_main());
    runtime.shutdown_timeout(SHUTDOWN_GRACE);
    resolve_exit(result)
}

const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

async fn async_main() -> anyhow::Result<()> {
    let cli = Cli::try_parse()?;

    if let Some(shell) = cli.completions {
        let mut cmd = Cli::command();
        generate(shell, &mut cmd, "polymorph", &mut std::io::stdout());
        return Ok(());
    }

    // Split logging: non-CLI callers omit the stderr layer so background crate warnings stay off
    // their output. CLI modes print ANSI on stderr for humans; JSON rolling file logs keep
    // forensics.
    let (subscriber, _log_guards) =
        tracing_setup::build_subscriber(&tracing_setup::default_log_dir(), cli.command.is_some())?;
    tracing::subscriber::set_global_default(subscriber)?;

    // Hoisted before the by-value `cli.command` match: afterwards `cli` is partially moved, so
    // whole-`cli` borrows must not appear in the arms.
    let overrides = cli_overrides(&cli);
    let trust_opts = trust_options(&cli);
    let offline = cli.offline;
    match cli.command {
        None => {
            // Substrate CLI: no interactive surface. Bare invocation prints
            // the command surface and exits cleanly.
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
            Ok(())
        }
        Some(Commands::Exec {
            prompt,
            model,
            system,
            scope,
        }) => {
            run_exec(
                prompt,
                model,
                system,
                scope,
                overrides,
                &trust_opts,
                offline,
            )
            .await
        }
        Some(Commands::Mcp {
            allow_repo,
            no_verify_cmds,
        }) => {
            let allowed_repos = if allow_repo.is_empty() {
                vec![std::env::current_dir()?]
            } else {
                allow_repo
            };
            let cfg = polymorph_mcp::McpServerConfig {
                allowed_repos,
                no_verify_cmds,
                offline: cli.offline,
                trust_repo_config: cli.trust_repo_config,
                no_project_config: cli.no_project_config,
                strict_config: cli.strict_config,
            };
            polymorph_mcp::serve_stdio_with_config(cfg).await
        }
        Some(Commands::Sessions { cmd }) => {
            let db = cli.db.clone().unwrap_or_else(default_db_path);
            run_sessions(cmd, &db).await
        }
        Some(Commands::Config { cmd }) => {
            let paths = polymorph_core::config::ConfigPaths::default_for_cwd();
            run_config(cmd, &paths, &overrides, &trust_opts, offline)
        }
        Some(Commands::Providers { cmd }) => {
            let (loaded, _) = load_cwd_config_layered(&overrides, &trust_opts, offline)?;
            run_providers(cmd, &loaded.config)
        }
        Some(Commands::Models { cmd }) => run_models(cmd),
        Some(Commands::Delegate { cmd }) => run_delegate(cmd).await,
        Some(Commands::Review { cmd }) => {
            let db = cli.db.clone().unwrap_or_else(default_db_path);
            run_review(cmd, &overrides, &trust_opts, offline, &db).await
        }
        Some(Commands::Proof { cmd }) => {
            proof::run_with_context(cmd, &overrides, &trust_opts, offline).await
        }
        Some(Commands::Eval { cmd }) => run_eval(cmd, &overrides, &trust_opts, offline).await,
        Some(Commands::Trust { cmd }) => trust_rollback::run_trust(cmd),
        Some(Commands::Rollback { cmd }) => trust_rollback::run_rollback(cmd),
        Some(Commands::Init(args)) => onboard::run_init(args, offline).await,
        Some(Commands::Doctor(args)) => onboard::run_doctor(args, &trust_opts, offline).await,
        Some(Commands::Ledger { cmd }) => ledger::run_ledger(cmd),
        Some(Commands::Trace { cmd }) => exports::run_trace(cmd),
        Some(Commands::Report(args)) => exports::run_report(args),
        Some(Commands::UpdateCatalog { url }) => {
            run_update_catalog(url.as_deref(), &overrides, &trust_opts, offline).await
        }
        Some(Commands::Clean {
            root,
            older_than_days,
            dry_run,
            logs,
            attempts,
            tool_output,
            sessions,
            force,
            all,
        }) => {
            // Sessions DB: the global `--db` wins, else ROOT/.polymorph/sessions.db
            // (ROOT-scoped, not CWD-scoped — cleaning a --root elsewhere must not
            // touch this directory's sessions).
            clean::run(
                clean::CleanArgs {
                    root,
                    older_than_days,
                    dry_run,
                    logs,
                    attempts,
                    tool_output,
                    sessions,
                    force,
                    all,
                },
                cli.db.as_deref(),
            )
            .await
        }
    }
}

/// CLI-layer overrides from global flags: only `Some` fields win.
fn cli_overrides(cli: &Cli) -> polymorph_core::config::CliOverrides {
    polymorph_core::config::CliOverrides {
        debug: cli.debug.then_some(true),
    }
}

/// Trust boundary flags hoisted from global `Cli` options.
fn trust_options(cli: &Cli) -> polymorph_core::config::TrustOptions {
    polymorph_core::config::TrustOptions {
        trust_repo_config: cli.trust_repo_config,
        no_project_config: cli.no_project_config,
        strict_config: cli.strict_config,
    }
}

/// Load layered config with trust/policy enforcement, strict-config exit mapping,
/// HTTPS/loopback provider validation, and offline loopback validation.
fn load_config_layered(
    paths: &polymorph_core::config::ConfigPaths,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<(polymorph_core::config::LoadedConfig, bool)> {
    let loaded = match polymorph_core::config::load_layered(paths, overrides, trust_opts) {
        Ok(cfg) => cfg,
        Err(err) => {
            if matches!(
                err.downcast_ref::<polymorph_core::config::ConfigError>(),
                Some(polymorph_core::config::ConfigError::StrictConfigViolation { .. })
            ) {
                return Err(CliExit::new(CliExit::USAGE_OR_STRICT_CONFIG, err.to_string()).into());
            }
            return Err(err);
        }
    };
    polymorph_core::config::validate_provider_urls(
        &loaded.config.providers,
        loaded.config.policy.allow_insecure_http,
    )?;
    let effective_offline = cli_offline
        || loaded.config.policy.network_egress
            == polymorph_core::config::NetworkEgress::LocalhostOnly;
    if effective_offline {
        for provider in &loaded.config.providers {
            let trimmed = provider.base_url.trim();
            if trimmed.is_empty() {
                continue;
            }
            polymorph_llm::validate_offline_url(trimmed).map_err(|reason| {
                anyhow::anyhow!(
                    "provider {:?} rejected in offline mode: {reason}",
                    provider.id
                )
            })?;
        }
    }
    Ok((loaded, effective_offline))
}

fn load_cwd_config_layered(
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<(polymorph_core::config::LoadedConfig, bool)> {
    let paths = polymorph_core::config::ConfigPaths::default_for_cwd();
    load_config_layered(&paths, overrides, trust_opts, cli_offline)
}

fn new_llm_client(offline: bool) -> anyhow::Result<polymorph_llm::LlmClient> {
    if offline {
        polymorph_llm::LlmClient::with_fresh_conversation().with_offline_egress()
    } else {
        Ok(polymorph_llm::LlmClient::with_fresh_conversation())
    }
}

/// Default session DB: `./.polymorph/sessions.db`.
fn default_db_path() -> std::path::PathBuf {
    std::path::PathBuf::from(".polymorph").join("sessions.db")
}

/// `sessions`: list / switch / delete against the real store. Output is human-table on stdout;
/// errors name the missing id.
async fn run_sessions(cmd: SessionsCmd, db: &std::path::Path) -> anyhow::Result<()> {
    use polymorph_core::sessions::Store;
    let store = Store::open(db).await.map_err(|e| {
        // DB errors must never leak key material — StoreError holds none,
        // but state the invariant where the boundary is crossed.
        anyhow::anyhow!("cannot open session DB {}: {e}", db.display())
    })?;
    match cmd {
        SessionsCmd::List => {
            let sessions = store.list_sessions().await?;
            let current = store.current_session().await?.unwrap_or_default();
            if sessions.is_empty() {
                println!("no sessions");
            }
            for s in sessions {
                let mark = if s.id == current { "*" } else { " " };
                println!("{mark} {}  {}  (updated {})", s.id, s.title, s.updated_at);
            }
            Ok(())
        }
        SessionsCmd::Create { title } => {
            // Creation only: switch explicitly.
            let session = store.create_session(&title).await?;
            println!("created {}  {}", session.id, session.title);
            Ok(())
        }
        SessionsCmd::Switch { id } => {
            store.switch_session(&id).await?;
            println!("switched to {id}");
            Ok(())
        }
        SessionsCmd::Delete { id } => {
            store.delete_session(&id).await?;
            println!("deleted {id}");
            Ok(())
        }
    }
}

/// `config`: show the merged config / set one agent-editable key. Pure helpers (`render_config`,
/// `apply_config_set`) take explicit paths so tests run against tempdirs; this wrapper supplies
/// default paths.
fn run_config(
    cmd: ConfigCmd,
    paths: &polymorph_core::config::ConfigPaths,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    match cmd {
        ConfigCmd::Show => {
            let (loaded, _) = load_config_layered(paths, overrides, trust_opts, cli_offline)?;
            print!("{}", format_config_show(&loaded)?);
            Ok(())
        }
        ConfigCmd::Set { key, value } => {
            let msg = apply_config_set(&paths.user_config, &paths.project_config, &key, &value)?;
            println!("{msg}");
            Ok(())
        }
    }
}

/// Render the merged (user < project < env < CLI) config as TOML.
#[cfg(test)]
fn render_config(
    user_path: &std::path::Path,
    project_path: &std::path::Path,
    overrides: &polymorph_core::config::CliOverrides,
) -> anyhow::Result<String> {
    let cfg = polymorph_core::config::load_with_cli(user_path, project_path, overrides)?;
    toml::to_string(&cfg).map_err(|e| anyhow::anyhow!("cannot render config: {e}"))
}

/// Keys the agent may edit via `config set`. `providers.*` and `pins` need file edits (multi-field
/// shapes — refused here with this help rather than half-written).
const CONFIG_SET_HELP: &str = "supported keys: options.debug (true|false), \
    roles.<role> (comma-separated models; role = default|smol|slow|plan|act|review|commit|vision|task|advisor|tiny), \
    permissions.allow / permissions.deny (comma-separated; empty clears). \
    providers.* and pins need file edits.";

/// Pure TOML edit: apply one `key = value` to `existing_toml`. Rewrites the file's TOML (comments
/// are NOT preserved — documented: the agent path optimizes for machine-roundtrip, humans keep
/// comments by editing the file directly).
fn apply_set(existing_toml: &str, key: &str, value: &str) -> anyhow::Result<String> {
    let mut doc: toml::Value = if existing_toml.trim().is_empty() {
        toml::Value::Table(Default::default())
    } else {
        toml::from_str(existing_toml)
            .map_err(|e| anyhow::anyhow!("existing config is not valid TOML: {e}"))?
    };
    let table = doc
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("config root must be a table"))?;
    let mut parts = key.split('.');
    let (section, name) = match (parts.next(), parts.next(), parts.next()) {
        (Some(s), Some(n), None) => (s, n),
        _ => anyhow::bail!("bad key {key:?}. {CONFIG_SET_HELP}"),
    };
    let new_value: toml::Value = match (section, name) {
        ("options", "debug") => match value {
            "true" => toml::Value::Boolean(true),
            "false" => toml::Value::Boolean(false),
            _ => anyhow::bail!("options.debug must be true|false, got {value:?}"),
        },
        ("roles", role) => {
            if polymorph_core::Role::parse(role).is_none() {
                anyhow::bail!("unknown role {role:?}. {CONFIG_SET_HELP}");
            }
            let items: Vec<toml::Value> = value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| toml::Value::String(s.to_string()))
                .collect();
            if items.is_empty() {
                anyhow::bail!("roles.{role} must be given at least one model");
            }
            toml::Value::Array(items)
        }
        ("permissions", "allow" | "deny") => toml::Value::Array(
            value
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| toml::Value::String(s.to_string()))
                .collect(),
        ),
        _ => anyhow::bail!("unsupported key {key:?}. {CONFIG_SET_HELP}"),
    };
    let section_table = table
        .entry(section.to_string())
        .or_insert(toml::Value::Table(Default::default()));
    let section_table = section_table.as_table_mut().ok_or_else(|| {
        anyhow::anyhow!("config section [{section}] exists but is not a table — fix by hand")
    })?;
    section_table.insert(name.to_string(), new_value);
    toml::to_string(&doc).map_err(|e| anyhow::anyhow!("cannot serialize config: {e}"))
}

/// Apply one `config set` to the project file (created with parents when
/// missing), then re-read through the real loader as the live-reload proof
/// (the re-read error names the file; a set that cannot be read back fails).
fn apply_config_set(
    _user_path: &std::path::Path,
    project_path: &std::path::Path,
    key: &str,
    value: &str,
) -> anyhow::Result<String> {
    let existing = if project_path.exists() {
        std::fs::read_to_string(project_path)
            .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", project_path.display()))?
    } else {
        String::new()
    };
    let updated = apply_set(&existing, key, value)?;
    if let Some(parent) = project_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    }
    std::fs::write(project_path, updated)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", project_path.display()))?;
    // Reload check: the written config file must parse back cleanly.
    let missing = std::path::Path::new("/nonexistent-polymorph-user-config.toml");
    polymorph_core::config::load(missing, project_path).map_err(|e| {
        anyhow::anyhow!(
            "wrote {} but it fails to reload: {e}",
            project_path.display()
        )
    })?;
    Ok(format!(
        "set {key} (project config: {})",
        project_path.display()
    ))
}

/// `providers`: list what is configured. Names and key SOURCE names only — key VALUES never appear
/// here (grep-guard companion: this function holds no secret, only field names).
fn run_providers(
    cmd: ProvidersCmd,
    cfg: &polymorph_core::config::PolymorphConfig,
) -> anyhow::Result<()> {
    match cmd {
        ProvidersCmd::List => {
            print!("{}", render_providers(cfg));
            Ok(())
        }
        ProvidersCmd::Add { name } => anyhow::bail!(
            "`providers add {name}` is not guided: provider entries are \
            multi-field ([[providers]] id/base_url/models/key sources) and a skeleton \
            would misroute. Add the entry to the project config file by hand, or set \
            chains/keys via `config set` (roles.<role>, never key values)."
        ),
    }
}

fn render_providers(cfg: &polymorph_core::config::PolymorphConfig) -> String {
    if cfg.providers.is_empty() {
        return "no providers configured (ambient env only)\n".to_string();
    }
    let mut out = String::new();
    for p in &cfg.providers {
        let mut sources = Vec::new();
        if p.api_key_cmd.is_some() {
            sources.push("cmd".to_string());
        }
        for env in p.api_key_envs.iter().chain(p.api_key_env.iter()) {
            sources.push(format!("env:{env}"));
        }
        if sources.is_empty() {
            sources.push("none".to_string());
        }
        out.push_str(&format!(
            "{}  {}  models:[{}]  key:{}\n",
            p.id,
            p.base_url,
            p.models.join(","),
            sources.join(",")
        ));
    }
    out
}

/// `models`: list the catalog (fallback ∪ cache). `update-catalog` refreshes.
fn run_models(cmd: ModelsCmd) -> anyhow::Result<()> {
    match cmd {
        ModelsCmd::List => {
            print!("{}", render_models(Some(&catalog_cache_path()))?);
            Ok(())
        }
    }
}

fn render_models(cache: Option<&std::path::Path>) -> anyhow::Result<String> {
    let cat = polymorph_llm::catalog::Catalog::load(cache)?;
    let mut out = String::new();
    for (id, info) in cat.iter() {
        out.push_str(&format!(
            "{}  {}  {}\n",
            id,
            info.provider.as_deref().unwrap_or("?"),
            info.context
                .map(|c| c.to_string())
                .as_deref()
                .unwrap_or("?")
        ));
    }
    Ok(out)
}

/// Cache file: `<user-config-dir>/models.dev.json` (next to config.toml).
fn catalog_cache_path() -> std::path::PathBuf {
    let (user_file, _) = polymorph_core::config::default_paths();
    user_file
        .parent()
        .map(|d| d.join("models.dev.json"))
        .unwrap_or_else(|| std::path::PathBuf::from("models.dev.json"))
}

/// `update-catalog`: fetch models.dev → write cache. Network failure names the URL; an unrecognized
/// shape refuses to clobber.
async fn run_update_catalog(
    url: Option<&str>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    if cli_offline {
        anyhow::bail!("offline mode denies update-catalog network fetch");
    }
    let (loaded, effective_offline) = load_cwd_config_layered(overrides, trust_opts, false)?;
    let url = url.unwrap_or(polymorph_llm::catalog::MODELS_DEV_URL);
    if effective_offline
        || loaded.config.policy.network_egress
            == polymorph_core::config::NetworkEgress::LocalhostOnly
    {
        anyhow::bail!(
            "offline mode (policy.network_egress = localhost_only) denies update-catalog network fetch from {url}"
        );
    }
    let dest = catalog_cache_path();
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    }
    let n = polymorph_llm::catalog::update_catalog_with_mode(url, &dest, effective_offline).await?;
    println!("catalog: {n} models cached at {}", dest.display());
    Ok(())
}

/// `delegate run`: fan-out demo over echo runners. One process, one bus, no LLM, no daemon: N
/// children run 2 echo turns each, outcomes print as typed results. With `--repo`, each child gets
/// a REAL detached git worktree under a pid-scoped temp parent (auto-removed).
async fn run_delegate(cmd: DelegateCmd) -> anyhow::Result<()> {
    use polymorph_delegate::{Bus, EchoRunner, SpawnSpec, WorkdirSpec, WorktreeMode};
    use std::sync::Arc;
    match cmd {
        DelegateCmd::Run {
            children,
            task,
            role,
            repo,
        } => {
            if children == 0 || children > 8 {
                anyhow::bail!("--children must be 1–8 (got {children})");
            }
            let role = match role.as_deref() {
                None => polymorph_core::Role::Default,
                Some(name) => polymorph_core::Role::parse(name).ok_or_else(|| {
                    anyhow::anyhow!("unknown role {name:?} (see `config set` help for names)")
                })?,
            };
            // Worktree parent lives until fan-out completes (guards the trees).
            let wt_parent =
                std::env::temp_dir().join(format!("polymorph-delegate-{}", std::process::id()));
            let mut specs = Vec::new();
            for _ in 0..children {
                let workdir = match &repo {
                    None => WorkdirSpec::InPlace(std::env::temp_dir()),
                    Some(repo) => {
                        if !polymorph_delegate::worktree::is_git_repo(repo).await {
                            anyhow::bail!("--repo {} is not a git repo", repo.display());
                        }
                        std::fs::create_dir_all(&wt_parent).map_err(|e| {
                            anyhow::anyhow!("cannot create {}: {e}", wt_parent.display())
                        })?;
                        WorkdirSpec::Worktree {
                            repo: repo.clone(),
                            parent: wt_parent.clone(),
                            mode: WorktreeMode::Detached,
                        }
                    }
                };
                let mut spec = SpawnSpec::new(role, &task, workdir);
                spec.tools = vec!["read".into(), "grep".into()];
                specs.push(spec);
            }
            let bus = Bus::flat();
            let runner: Arc<dyn polymorph_delegate::TurnRunner> =
                Arc::new(EchoRunner::new(2, "demo turn complete"));
            let outcomes = bus.fan_out(specs, runner, None).await?;
            for (id, out) in &outcomes {
                println!(
                    "{id}  {:?}  turns={} tools={} wall={:.2}s  {}  {}",
                    out.result.status,
                    out.turns_used,
                    out.tool_calls,
                    out.wall_secs,
                    out.result.summary,
                    out.result.data
                );
            }
            let _ = std::fs::remove_dir(&wt_parent); // empty after auto-remove; ignore.
            Ok(())
        }
    }
}

/// `review demo|check|run`. Scripted demo + verdict-file checker + the live ACT-mode loop over Bus-
/// backed LLM children.
async fn run_review(
    cmd: ReviewCmd,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    offline: bool,
    db: &std::path::Path,
) -> anyhow::Result<()> {
    use polymorph_core::{Finding, LoopConfig, Severity, Verdict, VerdictKind};
    use polymorph_review::{
        run_loop, Executor, ExecutorInput, LoopMode, Outcome, Reviewer, ReviewerError,
        ReviewerInput,
    };

    struct DemoReviewer {
        script: String,
        seen: std::sync::atomic::AtomicU32,
    }
    #[async_trait::async_trait]
    impl Reviewer for DemoReviewer {
        async fn review(&self, _input: ReviewerInput) -> Result<Verdict, ReviewerError> {
            use std::sync::atomic::Ordering;
            let n = self.seen.fetch_add(1, Ordering::Relaxed);
            let fail = |issue: String| Verdict {
                verdict: VerdictKind::Fail,
                findings: vec![Finding {
                    severity: Severity::P1,
                    file: "demo.rs".into(),
                    line: Some(1),
                    issue,
                    proposed_fix: "apply the demo fix".into(),
                }],
                confidence: 0.8,
            };
            let pass = Verdict {
                verdict: VerdictKind::Pass,
                findings: vec![],
                confidence: 0.9,
            };
            match self.script.as_str() {
                "pass" => Ok(pass),
                "fail-once" => Ok(if n == 0 {
                    fail("demo bug".into())
                } else {
                    pass
                }),
                "never" => Ok(fail(format!("demo bug round {}", n + 1))),
                "survivor" => Ok(fail("stubborn demo bug".into())),
                _ => Err(ReviewerError::Invalid("unreachable".into())),
            }
        }
    }
    struct DemoExecutor;
    #[async_trait::async_trait]
    impl Executor for DemoExecutor {
        async fn execute(&self, input: ExecutorInput) -> anyhow::Result<String> {
            Ok(format!("{} [fix applied]", input.artifact))
        }
    }

    match cmd {
        ReviewCmd::Demo { mode, script } => {
            let mode = LoopMode::parse(&mode)
                .ok_or_else(|| anyhow::anyhow!("unknown mode {mode:?} (plan|act)"))?;
            if !matches!(script.as_str(), "pass" | "fail-once" | "never" | "survivor") {
                anyhow::bail!("unknown script {script:?} (pass|fail-once|never|survivor)");
            }
            let reviewer = DemoReviewer {
                script,
                seen: std::sync::atomic::AtomicU32::new(0),
            };
            let report = run_loop(
                &LoopConfig::default(),
                "demo goal",
                "demo criteria",
                "demo artifact v1",
                mode,
                &reviewer,
                &DemoExecutor,
            )
            .await;
            for r in &report.rounds_log {
                println!("round {}: {:?} findings={}", r.round, r.verdict, r.findings);
                for issue in &r.issues {
                    println!("  - {issue}");
                }
            }
            match &report.outcome {
                Outcome::Passed { rounds } => println!(
                    "PASSED in {rounds} round{}",
                    if *rounds == 1 { "" } else { "s" }
                ),
                Outcome::Escalated { reason, rounds } => {
                    println!("ESCALATED after {rounds} rounds: {reason:?}")
                }
            }
            Ok(())
        }
        ReviewCmd::Check { path } => {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
            match polymorph_review::parse_verdict(&text) {
                Ok(v) => {
                    println!(
                        "valid: {:?} findings={} confidence={}",
                        v.verdict,
                        v.findings.len(),
                        v.confidence
                    );
                    for f in &v.findings {
                        println!(
                            "  {:?} {}:{} {}",
                            f.severity,
                            f.file,
                            f.line.map(|l| l.to_string()).unwrap_or_else(|| "-".into()),
                            f.issue
                        );
                    }
                    Ok(())
                }
                Err(e) => anyhow::bail!("invalid verdict: {e}"),
            }
        }
        ReviewCmd::Run { args } => run_review_live(args, overrides, trust_opts, offline).await,
        ReviewCmd::Drive { args, events_json } => {
            run_review_drive_with_context(args, events_json, overrides, trust_opts, offline, None)
                .await
        }
        ReviewCmd::EvalAb { args } => {
            let ReviewEvalAbArgs {
                goal,
                artifact_file,
                criteria,
                mode,
                scope,
                review_pack,
                exec_pack,
                plan_pack,
                review_model_a,
                review_model_b,
                max_rounds,
            } = *args;
            run_review_eval_ab(
                goal,
                artifact_file,
                criteria,
                mode,
                scope,
                review_pack,
                exec_pack,
                plan_pack,
                review_model_a,
                review_model_b,
                max_rounds,
                overrides,
                trust_opts,
                offline,
            )
            .await
        }
        ReviewCmd::Bench { args } => {
            let ReviewBenchArgs {
                corpus,
                record,
                only,
                arm,
                max_rounds,
                max_tool_rounds,
                min_rate,
                review_pack,
                exec_pack,
                tool_profile,
                single_no_tools,
                loop_worktree,
                preamble,
            } = *args;
            run_bench_live(
                corpus,
                record,
                only,
                arm,
                max_rounds,
                max_tool_rounds,
                min_rate,
                review_pack,
                exec_pack,
                tool_profile,
                single_no_tools,
                loop_worktree,
                preamble,
                overrides,
                trust_opts,
                offline,
            )
            .await
        }
        ReviewCmd::BenchCheck { path, min_rate } => run_bench_check(path, min_rate),
        ReviewCmd::PlanShow { plan, session } => run_plan_show(plan, db, session.as_deref()).await,
        ReviewCmd::PlanDrive { args } => {
            let ReviewPlanArgs {
                plan,
                out,
                checkpoint,
                session,
                max_rounds,
                review_pack,
                plan_pack,
                events_json,
                ledger,
                allow_partial_exit_zero,
            } = *args;
            run_plan_drive(
                plan,
                out,
                checkpoint,
                session,
                max_rounds,
                review_pack,
                plan_pack,
                events_json,
                ledger,
                allow_partial_exit_zero,
                db,
                overrides,
                trust_opts,
                offline,
            )
            .await
        }
    }
}

/// `review bench`: live resolve-rate runner. Drives each admitted corpus task through the selected
/// arms in pid-scoped temp copies and scores the hidden suite after every case. Loop arm mirrors
/// `run_review_live` construction (Bus stack, tools on, act mode); single arm is one Act spawn with
/// the same fixer and tools (tools held constant — the delta prices REVIEW). Spend guards: `--max-
/// rounds` per loop case, `--max-tool-rounds` per fix/single turn. Red gate bails non-zero below
/// `--min-rate`.
#[allow(clippy::too_many_arguments)]
async fn run_bench_live(
    corpus: std::path::PathBuf,
    record: std::path::PathBuf,
    only: Option<String>,
    arm: String,
    max_rounds: u32,
    max_tool_rounds: u32,
    min_rate: f64,
    review_pack: std::path::PathBuf,
    exec_pack: std::path::PathBuf,
    tool_profile: String,
    single_no_tools: bool,
    loop_worktree: bool,
    preamble: String,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    use polymorph_review::{
        AgenticFixRunner, BenchArm, BusExecutor, BusReviewer, LlmTarget, ReviewTurnRunner,
    };
    use std::sync::Arc;
    // Fail-fast (creates nothing): unknown arm/profile, unreadable corpus,
    // unknown --only all bail before any spend or record dir. The tools-off
    // flag needs the single arm (loop never sees it — a loop-only run with
    // the flag is a caller error, loud here instead of a confounded board).
    let arms = polymorph_review::parse_bench_arms(&arm)?;
    if single_no_tools && !arms.contains(&BenchArm::Single) {
        anyhow::bail!("--single-no-tools needs `--arm single` (got `--arm {arm}`)");
    }
    if loop_worktree && !arms.contains(&BenchArm::Loop) {
        anyhow::bail!("--loop-worktree needs `--arm loop` or `both` (got `--arm {arm}`)");
    }
    // Preamble ablation: unknown values bail pre-spend like the profile rule above.
    let minimal_preamble = polymorph_review::parse_preamble(&preamble)?;
    let shell_rule = polymorph_review::profile_shell_rule(&tool_profile)?;
    let corpus_text = std::fs::read_to_string(&corpus)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", corpus.display()))?;
    let manifest = polymorph_review::load_corpus(&corpus_text)?;
    let mut tasks: Vec<&polymorph_review::Task> = manifest.task.iter().collect();
    if let Some(id) = &only {
        tasks.retain(|t| &t.id == id);
        if tasks.is_empty() {
            anyhow::bail!("unknown task {id:?} (corpus holds {})", manifest.task.len());
        }
    }
    let review_system = polymorph_review::load_pack(&review_pack)?;
    let exec_system = polymorph_review::load_pack(&exec_pack)?;
    let (loaded_cfg, effective_offline) =
        load_cwd_config_layered(overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config;
    let fixer_client = new_llm_client(effective_offline)?;
    let reviewer_client = new_llm_client(effective_offline)?;
    let router = polymorph_llm::RoleRouter::from_config(&cfg);
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(polymorph_llm::FallbackState::new(
        std::time::Duration::from_secs(300),
    )));
    let bus = std::sync::Arc::new(polymorph_delegate::Bus::flat());
    // MCP deliberately NOT wired here: the bench measures the fixed built-in tool floor — apparatus changes
    // would void every prior board. bounding stays off: bench boards keep the unbounded tool
    // results.
    let registry = {
        let mut r = polymorph_tools::registry::v1_registry();
        r.set_output_spill(polymorph_tools::output::SpillConfig::off());
        Arc::new(r)
    };
    // Bench-owned Gate (plan-§1): per-task fixture-scoped rules built from the manifest — operator
    // config is READ for its denies only, never written. The default-profile run is the
    // documented baseline.
    let operator_denies = cfg.permissions.deny.clone();
    let tool_names: Vec<String> = registry.names().iter().map(|s| s.to_string()).collect();
    // Tools-off axis: loop-invariant single-arm tool list (empty under the flag) — the loop arm
    // always keeps the full list.
    let single_tools = polymorph_review::single_tool_list(single_no_tools, &tool_names);
    std::fs::create_dir_all(&record)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", record.display()))?;
    // Pid- + sequence-scoped work parent; one subdir per task, removed with the parent on EVERY
    // exit via the guard below.
    static BENCH_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = BENCH_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let parent = std::env::temp_dir().join(format!("polymorph-bench-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&parent)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    struct RemoveOnDrop(std::path::PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = RemoveOnDrop(parent.clone());
    let mk_fixer = |gate: polymorph_tools::Gate, tools: Vec<String>| {
        let mut fixer = AgenticFixRunner::live_with_preamble(
            fixer_client.clone(),
            LlmTarget::Managed {
                router: router.clone(),
                providers: cfg.providers.clone(),
                state: state.clone(),
                role: polymorph_core::Role::Act,
                scope: None,
            },
            exec_system.clone(),
            registry.clone(),
            gate.clone(),
            tools,
            max_tool_rounds,
            polymorph_review::select_preamble(minimal_preamble),
        );
        // Apparatus stability: the bench keeps 's single verification bonus.
        fixer.max_bonus_tool_rounds = 1;
        fixer.history = polymorph_review::ToolHistoryBudget::off();
        Arc::new(fixer)
    };
    // Turns rule (stated, honest): loop arm turns = 2 × loop rounds
    // (review + fix per round); single arm = 1 turn. Tool calls count
    // separately from the outcome ledger.
    let mut resolved: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
    let mut ran: std::collections::BTreeMap<&str, u32> = std::collections::BTreeMap::new();
    for task in &tasks {
        for bench_arm in &arms {
            let dir = parent.join(format!("{}-{}", task.id, bench_arm.as_str()));
            std::fs::create_dir_all(&dir)
                .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
            // The single/tools-on arm materializes a repo and works a merged Branch worktree
            // (merge-back live); loop + tools-off arms stay on plain copies (comparability + no
            // tools to merge). `--loop-worktree` graduates the loop arm the same way (repo + per-
            // turn kept Branch merges); default off keeps boards comparable.
            let single_worktree = matches!(bench_arm, BenchArm::Single) && !single_no_tools;
            let loop_repo = matches!(bench_arm, BenchArm::Loop) && loop_worktree;
            if single_worktree || loop_repo {
                polymorph_review::materialize_repo(&dir, &task.files)?;
            } else {
                polymorph_review::write_files(&dir, &task.files)?;
            }
            // Per-task scoped Gate: manifest paths only, profiled shell,
            // operator denies kept (bench_gate_shell is pure + unit-tested).
            let (allow, deny) =
                polymorph_review::bench_gate_shell(task, &operator_denies, shell_rule);
            let task_gate = polymorph_tools::Gate::new(allow, deny);
            // Admission re-verified at run time: a passing start means the
            // fixture rotted — quarantine with a named skip, never score.
            let (pre_out, pre_ok) =
                polymorph_review::cargo_test(&dir, polymorph_review::CARGO_DEADLINE);
            if pre_ok {
                println!(
                    "skip {} [{}]: fixture already green (quarantined)",
                    task.id,
                    bench_arm.as_str()
                );
                continue;
            }
            // The fixer finds the repo through the artifact text
            // (ARTIFACT-PATH): goal + criteria carry the goal,
            // the REPO DIR block carries the path into every brief.
            let goal = format!(
                "{}\n\nRepository copy at {}. Make `cargo test` pass there without touching the tests.\nUse RELATIVE paths exactly as listed (e.g. src/main.rs) for every tool call — never absolute paths; the workdir is already the repo copy.",
                task.instruction,
                dir.display()
            );
            let artifact = format!(
                "REPO DIR:\n{}\n\nFAILING OUTPUT:\n{}",
                dir.display(),
                pre_out
                    .lines()
                    .rev()
                    .take(80)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let (verdict_words, turns, tool_calls, issues) = match bench_arm {
                BenchArm::Loop => {
                    let reviewer = BusReviewer {
                        bus: bus.clone(),
                        runner: Arc::new(ReviewTurnRunner {
                            client: reviewer_client.clone(),
                            target: LlmTarget::Managed {
                                router: router.clone(),
                                providers: cfg.providers.clone(),
                                state: state.clone(),
                                role: polymorph_core::Role::Review,
                                scope: None,
                            },
                            system: review_system.clone(),
                            pinned: Default::default(),
                        }),
                        workdir: polymorph_delegate::WorkdirSpec::InPlace(dir.clone()),
                        artifact_path: None,
                    };
                    let outcomes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
                    let executor = BusExecutor {
                        bus: bus.clone(),
                        runner: mk_fixer(task_gate.clone(), tool_names.clone()),
                        workdir: polymorph_delegate::WorkdirSpec::InPlace(dir.clone()),
                        tools: tool_names.clone(),
                        tool_outcomes: outcomes.clone(),
                        // Opt-in per-turn Branch merges (repo is a `materialize_repo` repo exactly
                        // when `loop_repo`; reviewer stays InPlace — only fix turns merge).
                        merge: if loop_repo {
                            Some(polymorph_review::LoopMergeConfig {
                                repo: dir.clone(),
                                parent: parent.clone(),
                                message: format!("polymorph bench {}.loop", task.id),
                            })
                        } else {
                            None
                        },
                        // Bench boards must not move under the loop change (apparatus stability) —
                        // stays None.
                        artifact_path: None,
                        peripherals: None,
                        artifact_set: None,
                    };
                    let loop_cfg = polymorph_core::LoopConfig {
                        max_iterations: max_rounds,
                        ..Default::default()
                    };
                    let report = polymorph_review::run_loop(
                        &loop_cfg,
                        &goal,
                        "cargo test: all tests pass",
                        &artifact,
                        polymorph_review::LoopMode::Act,
                        &reviewer,
                        &executor,
                    )
                    .await;
                    let words = match &report.outcome {
                        polymorph_review::Outcome::Passed { rounds } => format!("Passed-{rounds}"),
                        polymorph_review::Outcome::Escalated { reason, rounds } => {
                            format!("Escalated-{reason:?}-{rounds}")
                        }
                    };
                    let flat_issues: Vec<String> = report
                        .rounds_log
                        .iter()
                        .flat_map(|r| r.issues.clone())
                        .collect();
                    let n_tools = outcomes.lock().map(|l| l.len() as u32).unwrap_or(0);
                    (
                        words,
                        2 * report.rounds_log.len() as u32,
                        n_tools,
                        flat_issues,
                    )
                }
                BenchArm::Single => {
                    // Tools-on single works a kept Branch worktree (merged before scoring); tools-
                    // off stays InPlace.
                    let workdir = if single_worktree {
                        polymorph_delegate::WorkdirSpec::Worktree {
                            repo: dir.clone(),
                            parent: parent.clone(),
                            mode: polymorph_delegate::worktree::WorktreeMode::Branch(None),
                        }
                    } else {
                        polymorph_delegate::WorkdirSpec::InPlace(dir.clone())
                    };
                    let mut spec = polymorph_delegate::SpawnSpec::new(
                        polymorph_core::Role::Act,
                        goal.clone(),
                        workdir,
                    );
                    spec.tools = single_tools.clone();
                    spec.keep_worktree = single_worktree;
                    let handle = bus
                        .spawn(
                            spec,
                            mk_fixer(task_gate.clone(), single_tools.clone()),
                            None,
                        )
                        .await?;
                    let outcome = handle.join().await;
                    match &outcome.result.status {
                        polymorph_delegate::FinishStatus::Completed => {}
                        polymorph_delegate::FinishStatus::Stopped { reason } => {
                            println!(
                                "note {} [single]: child stopped ({reason:?}) — scoring anyway",
                                task.id
                            );
                        }
                        polymorph_delegate::FinishStatus::Failed { error } => {
                            println!(
                                "note {} [single]: child failed ({error}) — scoring anyway",
                                task.id
                            );
                        }
                    }
                    // Merge-back: a kept tree merges into the case repo BEFORE scoring (single
                    // child → conflict impossible; any merge trouble scores the tree as-is, loudly,
                    // like stopped/failed children above).
                    if single_worktree {
                        match outcome.kept {
                            Some(kept) => {
                                let branch = kept.branch().unwrap_or("?").to_string();
                                match polymorph_delegate::worktree::merge_back(
                                    kept,
                                    &format!("polymorph bench {}.single", task.id),
                                )
                                .await
                                {
                                    Ok(report) => println!(
                                        "note {} [single]: merged {} {}",
                                        task.id,
                                        report.branch,
                                        report.commit.chars().take(8).collect::<String>()
                                    ),
                                    Err(e) => println!(
                                        "note {} [single]: merge-back {branch} troubled ({e}) — scoring anyway",
                                        task.id
                                    ),
                                }
                            }
                            None => println!(
                                "note {} [single]: no kept worktree — scoring anyway",
                                task.id
                            ),
                        }
                    }
                    // Turns rule: the bus counts model turns per child
                    // (turns_used) — the single arm is one spawn by
                    // construction; tool calls come from the ledger.
                    (
                        "Single-shot".to_string(),
                        outcome.turns_used,
                        outcome.tool_calls as u32,
                        Vec::new(),
                    )
                }
            };
            let (ok, summary) = polymorph_review::score_dir(&dir);
            let agreement = match bench_arm {
                BenchArm::Loop => (verdict_words.starts_with("Passed")) == ok,
                BenchArm::Single => true, // no verdict to agree with.
            };
            let names: Vec<String> = task.files.keys().cloned().collect();
            let files = polymorph_review::snapshot_files(&dir, &names)?;
            let record_out = polymorph_review::BenchRecord {
                task: task.id.clone(),
                arm: bench_arm.as_str().to_string(),
                profile: {
                    // Runner/axis stamps compose, then the preamble suffix rides outermost — all
                    // replay-opaque.
                    let base = match bench_arm {
                        // Worktree-merged singles stamp the runner; tools-off singles keep the axis
                        // stamp; loop worktrees stamp theirs; plain loop keeps the base.
                        BenchArm::Single if single_no_tools => {
                            polymorph_review::single_record_profile(&tool_profile, true)
                        }
                        BenchArm::Single => {
                            polymorph_review::worktree_record_profile(&tool_profile)
                        }
                        BenchArm::Loop if loop_worktree => {
                            polymorph_review::loop_worktree_record_profile(&tool_profile)
                        }
                        _ => tool_profile.clone(),
                    };
                    polymorph_review::preamble_record_suffix(&base, minimal_preamble)
                },
                resolved: ok,
                turns,
                tool_calls,
                verdict: verdict_words,
                agreement,
                issues,
                files,
            };
            polymorph_review::write_record(&record, &record_out)?;
            *ran.entry(bench_arm.as_str()).or_insert(0) += 1;
            if ok {
                *resolved.entry(bench_arm.as_str()).or_insert(0) += 1;
            }
            println!(
                "{} [{}]: {} (turns={turns} tools={tool_calls} agreement={agreement} :: {summary})",
                task.id,
                bench_arm.as_str(),
                if ok { "Resolved" } else { "Unresolved" },
            );
        }
    }
    // Board + delta + strict gate (variance must hurt).
    // Profile stamped on every line: boards attribute to the selected profile.
    println!("profile: {tool_profile}");
    let mut reds: Vec<String> = Vec::new();
    for bench_arm in &arms {
        let r = resolved.get(bench_arm.as_str()).copied().unwrap_or(0);
        let n = ran.get(bench_arm.as_str()).copied().unwrap_or(0);
        let rate = if n == 0 { 0.0 } else { r as f64 / n as f64 };
        println!(
            "arm {}: {r}/{n} resolved ({:.0}%)",
            bench_arm.as_str(),
            rate * 100.0
        );
        if rate < min_rate {
            reds.push(bench_arm.as_str().to_string());
        }
    }
    if arms.len() == 2 {
        let l = resolved.get("loop").copied().unwrap_or(0) as i64;
        let s = resolved.get("single").copied().unwrap_or(0) as i64;
        println!("delta (loop-single): {:+}", l - s);
    }
    if !reds.is_empty() {
        anyhow::bail!(
            "bench gate red below --min-rate {min_rate}: {}",
            reds.join(", ")
        );
    }
    Ok(())
}

/// `review bench-check`: offline replay of `*.bench.json` records.
/// Materializes recorded files per record, re-runs the hidden
/// suite, and requires the same resolved bit; mismatches and corrupt files
/// are hard errors naming the file. Red gate bails non-zero.
fn run_bench_check(path: std::path::PathBuf, min_rate: f64) -> anyhow::Result<()> {
    let mut files: Vec<std::path::PathBuf> = if path.is_dir() {
        let found: Vec<std::path::PathBuf> = std::fs::read_dir(&path)
            .map_err(|e| anyhow::anyhow!("cannot list {}: {e}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".bench.json"))
            })
            .collect();
        found
    } else if path.is_file() {
        vec![path]
    } else {
        anyhow::bail!("cannot read {}: no such file or directory", path.display());
    };
    files.sort();
    if files.is_empty() {
        anyhow::bail!("bench check: no records (empty board fails)");
    }
    static BENCH_CHECK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = BENCH_CHECK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let parent = std::env::temp_dir().join(format!(
        "polymorph-bench-check-{}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&parent)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    struct RemoveOnDrop(std::path::PathBuf);
    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = RemoveOnDrop(parent.clone());
    let mut resolved = 0u32;
    for file in &files {
        let record = polymorph_review::load_record(file)?;
        let stem = file
            .file_stem()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "case".to_string());
        let dir = parent.join(stem);
        std::fs::create_dir_all(&dir)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
        // check_record replays OR hard-errors naming the task (never a
        // silent score) — the `?` below is the gate machinery.
        let replayed = polymorph_review::check_record(&record, &dir)?;
        if replayed {
            resolved += 1;
        }
        println!(
            "{} [{}]: {} (replayed)",
            record.task,
            record.arm,
            if replayed { "Resolved" } else { "Unresolved" }
        );
    }
    let n = files.len() as u32;
    let rate = resolved as f64 / n as f64;
    println!(
        "bench check: {resolved}/{n} resolved ({:.0}%)",
        rate * 100.0
    );
    if rate < min_rate {
        anyhow::bail!("bench gate red below --min-rate {min_rate}: {resolved}/{n}");
    }
    Ok(())
}

/// `review plan show`: parse + validate a PLAN.md file and print the board. Offline, no key. Parse
/// faults exit 1 naming the line (the fault text already does). Plan source for
/// show/drive: checkpoint wins when present (resume), else the session store when `--session` names
/// a session with a saved plan, else the PLAN.md file. The title ALWAYS comes from the file
/// (checkpoint precedent — the file is the human artifact, the store holds run state). Corrupt
/// state is a hard error; a live session with no saved plan falls back to the file (absence is data
/// — same as an absent checkpoint file). Ghost sessions: hard error when `init_session` is false
/// (read-only `plan-show`); created titled with the plan title when true (`plan-drive` init-on-
/// first-use — checkpoint-file precedent: an absent slot means fresh, saved at the end; there is no
/// other CLI path that creates sessions).
#[derive(Debug, PartialEq)]
enum PlanSource {
    Checkpoint,
    Session,
    File,
}

async fn resolve_plan_graph(
    db: &std::path::Path,
    plan: &std::path::Path,
    checkpoint: Option<&std::path::Path>,
    session: Option<&str>,
    init_session: bool,
) -> anyhow::Result<(String, polymorph_tasks::TaskGraph, PlanSource)> {
    let text = std::fs::read_to_string(plan)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", plan.display()))?;
    let (title, file_graph) = polymorph_tasks::plan::parse(&text)?;
    if let Some(path) = checkpoint {
        if path.exists() {
            let graph = polymorph_tasks::TaskGraph::load_json(path)?;
            println!("resumed from {}", path.display());
            return Ok((title, graph, PlanSource::Checkpoint));
        }
    }
    if let Some(sid) = session {
        let store = polymorph_core::sessions::Store::open(db)
            .await
            .map_err(|e| anyhow::anyhow!("cannot open session DB {}: {e}", db.display()))?;
        match store.load_plan(sid).await {
            Ok(Some(graph)) => {
                println!("resumed plan from session {sid}");
                return Ok((title, graph, PlanSource::Session));
            }
            Ok(None) => {}
            Err(polymorph_core::sessions::StoreError::NoSession(_)) if init_session => {
                store.create_session_with_id(sid, &title).await?;
                println!("created session {sid}");
            }
            Err(e) => return Err(anyhow::anyhow!("{e}")),
        }
    }
    Ok((title, file_graph, PlanSource::File))
}

async fn run_plan_show(
    plan: std::path::PathBuf,
    db: &std::path::Path,
    session: Option<&str>,
) -> anyhow::Result<()> {
    let (title, graph, _) = resolve_plan_graph(db, &plan, None, session, false).await?;
    println!("# Plan: {title}");
    for task in graph.ordered() {
        let deps = if task.deps.is_empty() {
            "none".to_string()
        } else {
            task.deps.join(", ")
        };
        println!("- [{}] {:?} (deps: {})", task.id, task.status, deps);
    }
    let ready: Vec<&str> = graph.ready().iter().map(|t| t.id.as_str()).collect();
    println!(
        "{} tasks, {} ready: {}",
        graph.len(),
        ready.len(),
        if ready.is_empty() {
            "—".to_string()
        } else {
            ready.join(", ")
        }
    );
    Ok(())
}

/// `review plan drive`: drive a PLAN.md file through per-task reviewer loops with executor write-
/// back. Text-only plan fixer (tools orthogonal — bounded first drive); InPlace cwd workdir (no
/// files touched: the PLAN.md itself is only read, `--out` written). Checkpoint resumes when it
/// exists (opt-in file, never implicit). Needs key, like `run`. Exit 0 on a completed drive (the
/// report judges, run precedent — not a CI gate). Spend guard: `--max-rounds` per task.
#[allow(clippy::too_many_arguments)]
async fn run_plan_drive(
    plan: std::path::PathBuf,
    out: std::path::PathBuf,
    checkpoint: Option<std::path::PathBuf>,
    session: Option<String>,
    max_rounds: u32,
    review_pack: std::path::PathBuf,
    plan_pack: std::path::PathBuf,
    events_json: Option<std::path::PathBuf>,
    ledger_path_arg: Option<std::path::PathBuf>,
    allow_partial_exit_zero: bool,
    db: &std::path::Path,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    use polymorph_review::{BusReviewer, FixTurnRunner, LlmTarget, ReviewTurnRunner};
    use std::sync::Arc;
    // Source graph: checkpoint > session store > PLAN.md file. Every boundary validates — corrupt
    // state is a hard error naming the fault, never a partial drive.
    let (title, graph, _) =
        resolve_plan_graph(db, &plan, checkpoint.as_deref(), session.as_deref(), true).await?;
    let cwd = std::env::current_dir()?;
    let (loaded_cfg, effective_offline) =
        load_cwd_config_layered(overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config.clone();
    let (review_system, review_prov) = polymorph_review::load_pack_with_trust(
        &review_pack,
        loaded_cfg.trust,
        Some(&cwd),
        review_pack.as_path() != std::path::Path::new(DEFAULT_REVIEW_PACK),
    )?;
    let (exec_system, plan_prov) = polymorph_review::load_pack_with_trust(
        &plan_pack,
        loaded_cfg.trust,
        Some(&cwd),
        plan_pack.as_path() != std::path::Path::new(DEFAULT_PLAN_PACK),
    )?;
    let router = polymorph_llm::RoleRouter::from_config(&cfg);
    let role_pricing = resolve_role_pricing(&cfg, &router, polymorph_core::Role::Plan);
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(polymorph_llm::FallbackState::new(
        std::time::Duration::from_secs(300),
    )));
    let bus = std::sync::Arc::new(polymorph_delegate::Bus::flat());
    let workdir = polymorph_delegate::WorkdirSpec::InPlace(cwd.clone());
    let review_client = new_llm_client(effective_offline)?;
    let plan_client = new_llm_client(effective_offline)?;
    let run_id = uuid::Uuid::new_v4().to_string();
    let effective_ledger_path = ledger_path_arg.or_else(|| cfg.agent.ledger_path.clone());
    let mut ledger_writer = match effective_ledger_path.as_deref() {
        Some(path) => {
            let mut writer = ledger::LedgerWriter::open(path, &run_id)?;
            let mut models = std::collections::BTreeMap::new();
            if let Some(m) = router
                .chain(polymorph_core::Role::Review)
                .into_iter()
                .next()
            {
                models.insert("review".to_string(), m);
            }
            if let Some(m) = router.chain(polymorph_core::Role::Plan).into_iter().next() {
                models.insert("plan".to_string(), m);
            }
            let header = build_run_header(
                &cwd,
                &loaded_cfg,
                effective_offline,
                "text",
                models,
                vec![
                    ledger::PackProvenance {
                        role: "review".to_string(),
                        pack: review_pack.display().to_string(),
                        source: review_prov.source,
                        sha256: review_prov.sha256,
                    },
                    ledger::PackProvenance {
                        role: "plan".to_string(),
                        pack: plan_pack.display().to_string(),
                        source: plan_prov.source,
                        sha256: plan_prov.sha256,
                    },
                ],
                &serde_json::json!({
                    "cmd": "review plan-drive",
                    "plan": plan.display().to_string(),
                    "out": out.display().to_string(),
                    "max_rounds": max_rounds,
                    "allow_partial_exit_zero": allow_partial_exit_zero,
                }),
            );
            writer.append_run_header(&header)?;
            Some(writer)
        }
        None => None,
    };
    let reviewer = BusReviewer {
        bus: bus.clone(),
        runner: Arc::new(ReviewTurnRunner {
            client: review_client,
            target: LlmTarget::Managed {
                router: router.clone(),
                providers: cfg.providers.clone(),
                state: state.clone(),
                role: polymorph_core::Role::Review,
                scope: None,
            },
            system: review_system,
            pinned: Default::default(),
        }),
        workdir: workdir.clone(),
        artifact_path: Some(plan.clone()),
    };
    let executor = polymorph_review::BusExecutor {
        bus,
        runner: Arc::new(FixTurnRunner {
            client: plan_client,
            target: LlmTarget::Managed {
                router,
                providers: cfg.providers.clone(),
                state,
                role: polymorph_core::Role::Plan,
                scope: None,
            },
            system: exec_system,
            pinned: Default::default(),
        }),
        workdir,
        tools: Vec::new(),
        tool_outcomes: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        merge: None,
        // Plan-drive owns file state via write-back machinery — stays None.
        artifact_path: None,
        peripherals: None,
        artifact_set: None,
    };
    let loop_cfg = polymorph_core::LoopConfig {
        max_iterations: max_rounds,
        ..Default::default()
    };
    let rep =
        polymorph_review::drive_plan_with_writeback(&loop_cfg, &title, graph, &reviewer, &executor)
            .await?;
    for task in &rep.tasks {
        // Words derive from the FINAL status (a write-back refusal flips
        // Passed→Failed after the loop — the loop verdict alone would lie).
        let status = rep
            .graph
            .get(&task.id)
            .map(|t| t.status)
            .unwrap_or(polymorph_tasks::TaskStatus::Failed);
        println!(
            "{}: {}",
            task.id,
            polymorph_review::task_words(status, &task.report.outcome)
        );
        if let Some(err) = &task.writeback_error {
            println!("  write-back refused (old text kept): {err}");
        }
    }
    if !rep.merge_sequence.is_empty() {
        println!("merge order: {}", rep.merge_sequence.join(" -> "));
    }
    if !rep.unfinished.is_empty() {
        println!("unfinished: {}", rep.unfinished.join(", "));
    }
    let mut events = polymorph_review::plan_drive_events(&title, &rep);
    let mut total_usage: Option<polymorph_core::TokenUsage> = None;
    let mut by_role: std::collections::BTreeMap<String, polymorph_core::TokenUsage> =
        std::collections::BTreeMap::new();
    for t in &rep.tasks {
        if let Some(u) = t.report.usage {
            total_usage = Some(total_usage.map_or(u, |acc| acc.saturating_add(u)));
        }
        for (role, u) in &t.report.by_role {
            by_role
                .entry(role.clone())
                .and_modify(|acc| acc.saturating_add_assign(*u))
                .or_insert(*u);
        }
    }
    let (cost_micros, cost_display, resolved_source) =
        apply_plan_drive_budget_cost(&mut events, &by_role, total_usage, &role_pricing);
    if let Some(path) = &events_json {
        ledger::write_events_json_atomic(path, &events)?;
    }
    let all_ok = rep.all_succeeded();
    if let Some(writer) = ledger_writer.as_mut() {
        for ev in &events {
            writer.append_drive_event(ev)?;
        }
        writer.append_terminal(&ledger::TerminalLedgerInfo {
            verdict: if all_ok {
                "passed".to_string()
            } else {
                "halted".to_string()
            },
            reason: (!all_ok).then(|| {
                if rep.unfinished.is_empty() {
                    "one or more tasks failed".to_string()
                } else {
                    format!("unfinished tasks: {}", rep.unfinished.join(", "))
                }
            }),
            artifacts: vec![],
            usage: total_usage,
            estimated_cost_micros: cost_micros,
            estimated_cost_usd_display: cost_display,
            cost_source: resolved_source,
            rollback_executed: false,
            rollback_outcome: None,
        })?;
    }
    // The input is never overwritten: the updated PLAN.md goes to --out,
    // the run state to --checkpoint when given and to the session store
    // when --session names one (all explicit, all opt-in).
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    }
    std::fs::write(&out, polymorph_tasks::plan::render(&title, &rep.graph))
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", out.display()))?;
    println!("wrote {}", out.display());
    if let Some(path) = &checkpoint {
        rep.graph.save_json(path)?;
        println!("checkpoint {}", path.display());
    }
    if let Some(sid) = &session {
        let store = polymorph_core::sessions::Store::open(db)
            .await
            .map_err(|e| anyhow::anyhow!("cannot open session DB {}: {e}", db.display()))?;
        store.save_plan(sid, &rep.graph).await?;
        println!("saved plan to session {sid}");
    }
    if !all_ok && !allow_partial_exit_zero {
        anyhow::bail!(
            "plan-drive incomplete: unfinished=[{}]",
            rep.unfinished.join(", ")
        );
    }
    Ok(())
}

/// `review run`: live plan/act loop. Bus-backed LLM reviewer + fixer children over the managed
/// role chains; needs provider auth (the same ambient/injected keys as `exec`). Reviewer always
/// rides Review and stays tool-free; the fixer rides Act in act mode, Plan in plan mode (`--plan-
/// pack` system), wielding registry tools only behind `--tools` (text-only fixing stays the
/// default). One process, one bus, one shared fallback state (cooldowns persist across rounds).
/// `--scope` selects chain pins; `--repo` runs the whole drive in one detached git worktree of the
/// repo (removed at drive end; the operator's tree is never written). Spend
/// guards: `--max-rounds` caps LLM rounds (each round = 1 review turn + ≤1 fix turn); `--max-tool-
/// rounds` caps model→tools→results feeds per fix turn. Live-loop parts shared by `run` and
/// `drive`.
struct LiveLoopParts {
    reviewer: polymorph_review::HarnessGateReviewer<polymorph_review::BusReviewer>,
    executor: polymorph_review::BusExecutor,
    loop_cfg: polymorph_core::LoopConfig,
    goal: String,
    criteria: String,
    artifact: String,
    mode: polymorph_review::LoopMode,
    wt_parent: std::path::PathBuf,
    /// Round-1 CREATE/START seed: `Some` replaces the round-1 reviewer call with the harness-
    /// authored finding.
    seed: Option<polymorph_review::RoundSeed>,
    /// Restore ledger of a rollback run: `Some` only for in-place `--tools` runs whose `--on-fail`
    /// resolves to rollback.
    restore: Option<std::sync::Arc<polymorph_review::RestoreLedger>>,
    /// The tool reviewer: `Some` only with reviewer tools on; its per-call reports annotate the
    /// board and `--events-json`.
    review_tools: Option<std::sync::Arc<polymorph_review::ToolReviewTurnRunner>>,
    /// The `--repo` drive worktree: `Some` for the whole drive, removed by
    /// [`Self::finish`] (or its own drop on every other exit).
    drive_tree: Option<polymorph_delegate::DriveWorktree>,
    /// The proof gate: `Some` only with `--proof-request`; its last summary is
    /// emitted as a `proof` event.
    proof: Option<std::sync::Arc<polymorph_review::ProofGate>>,
    /// LSP error gate: `Some` when `--lsp-error-gate` or `[agent] lsp_error_gate` is armed.
    lsp_gate: Option<std::sync::Arc<polymorph_review::HarnessGate>>,
    /// Resolved pricing and provenance for `DriveEvent::Budget`.
    pricing: Option<polymorph_core::ModelPricing>,
    cost_source: Option<polymorph_core::CostSource>,
    /// Per-role pricing so dual-model drives sum microdollars accurately.
    role_pricing: RolePricing,
    /// Unique run identifier shared by `ledger-v1`, `receipt-v1`, and attestations.
    run_id: String,
    /// Effective working directory root (cwd or detached `--worktree-repo`).
    workdir_path: std::path::PathBuf,
    /// Pre-drive SHA-256 digests keyed by normalized relative/display path.
    pre_digests: std::collections::BTreeMap<String, Option<String>>,
    /// Resolved ledger JSONL path (CLI `--ledger` or trusted `[agent] ledger_path`).
    ledger_path: Option<std::path::PathBuf>,
    /// Optional `receipt-v1` output path.
    receipt_out: Option<std::path::PathBuf>,
    /// Optional SARIF 2.1.0 output path.
    sarif_out: Option<std::path::PathBuf>,
    /// Optional DSSE v1 / in-toto Statement v1 output path.
    attest_out: Option<std::path::PathBuf>,
    /// Optional Ed25519 signing key path for `--attest-out`.
    signing_key: Option<std::path::PathBuf>,
    /// Run header recorded before the loop begins (when `ledger_path` is set).
    run_header: ledger::RunHeaderInfo,
    /// Effective verify commands passed to `VerifyGateRunner`.
    verify_cmds: Vec<String>,
    /// Configured model identifiers recorded in `receipt-v1`.
    models_used: Vec<String>,
    /// SHA-256 of the run goal (`sha256:<hex>`).
    goal_sha256: String,
}

enum DriveRunOutcome {
    Completed {
        report: Box<polymorph_review::LoopReport>,
        rollback: Option<polymorph_review::RollbackReport>,
    },
    Interrupted {
        rollback: Option<polymorph_review::RollbackReport>,
    },
}

impl LiveLoopParts {
    /// End of a drive: remove the `--repo` drive tree (a failed removal
    /// warns; the result was already reported), then the worktree parent.
    fn finish(&mut self) {
        if let Some(tree) = self.drive_tree.take() {
            let path = tree.path().display().to_string();
            match tree.close() {
                Ok(()) => tracing::info!(path = path.as_str(), "--repo drive worktree removed"),
                Err(e) => tracing::warn!(
                    path = path.as_str(),
                    "--repo drive worktree removal failed: {e:#}"
                ),
            }
        }
        scrub_worktree_parent(&self.wt_parent);
    }
    /// The tool reviewer's per-call reports so far.
    fn review_reports(&self) -> Vec<polymorph_review::ReviewToolReport> {
        self.review_tools
            .as_ref()
            .map(|r| r.reports())
            .unwrap_or_default()
    }

    /// The one loop call `run` and `drive` share.
    async fn run(&self) -> polymorph_review::LoopReport {
        polymorph_review::run_loop_seeded(
            &self.loop_cfg,
            &self.goal,
            &self.criteria,
            &self.artifact,
            self.mode,
            &self.reviewer,
            &self.executor,
            self.seed.clone(),
        )
        .await
    }

    /// [`Self::run`] under the rollback guard and cooperative cancellation.
    /// A pass keeps every edit; escalation, panic, cancellation, or drop rolls
    /// back in-place edits and removes any detached `--worktree-repo` tree.
    async fn run_guarded_cancellable(
        &self,
        cli: bool,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> DriveRunOutcome {
        let Some(ledger) = &self.restore else {
            if cli {
                tokio::select! {
                    report = self.run() => {
                        return DriveRunOutcome::Completed { report: Box::new(report), rollback: None };
                    }
                    () = cancel.cancelled() => {
                        println!("INTERRUPTED (Ctrl-C)");
                        return DriveRunOutcome::Interrupted { rollback: None };
                    }
                    Ok(()) = tokio::signal::ctrl_c() => {
                        cancel.cancel();
                        println!("INTERRUPTED (Ctrl-C)");
                        return DriveRunOutcome::Interrupted { rollback: None };
                    }
                }
            }
            tokio::select! {
                report = self.run() => {
                    return DriveRunOutcome::Completed { report: Box::new(report), rollback: None };
                }
                () = cancel.cancelled() => {
                    return DriveRunOutcome::Interrupted { rollback: None };
                }
            }
        };
        let guard = polymorph_review::RollbackGuard::new(ledger.clone());
        let guard = if cli { guard } else { guard.quiet() };
        let report = if cli {
            tokio::select! {
                report = self.run() => report,
                () = cancel.cancelled() => {
                    let rollback = guard.rollback();
                    println!("INTERRUPTED (Ctrl-C)");
                    for line in rollback.summary_lines() {
                        println!("{line}");
                    }
                    return DriveRunOutcome::Interrupted { rollback: Some(rollback) };
                }
                // `Ok` only: a handler that failed to install disables the
                // branch instead of reading as an interrupt.
                Ok(()) = tokio::signal::ctrl_c() => {
                    cancel.cancel();
                    let rollback = guard.rollback();
                    println!("INTERRUPTED (Ctrl-C)");
                    for line in rollback.summary_lines() {
                        println!("{line}");
                    }
                    return DriveRunOutcome::Interrupted { rollback: Some(rollback) };
                }
            }
        } else {
            tokio::select! {
                report = self.run() => report,
                () = cancel.cancelled() => {
                    let rollback = guard.rollback();
                    return DriveRunOutcome::Interrupted { rollback: Some(rollback) };
                }
            }
        };
        match report.outcome {
            polymorph_review::Outcome::Passed { .. } => {
                guard.commit();
                DriveRunOutcome::Completed {
                    report: Box::new(report),
                    rollback: None,
                }
            }
            polymorph_review::Outcome::Escalated { .. } => {
                let rollback = guard.rollback();
                DriveRunOutcome::Completed {
                    report: Box::new(report),
                    rollback: Some(rollback),
                }
            }
        }
    }
}

/// Every other exit (an error after `prepare_live_loop`, Ctrl-C, a panic,
/// a dropped drive) still removes the `--repo` drive tree and the
/// emptied parent; after [`LiveLoopParts::finish`] it is a no-op.
impl Drop for LiveLoopParts {
    fn drop(&mut self) {
        self.finish();
    }
}

/// `[agent]` output bounding of a registry's `bash` tool.
fn output_spill(
    agent: &polymorph_core::config::AgentConfig,
) -> polymorph_tools::output::SpillConfig {
    polymorph_tools::output::SpillConfig {
        inline_bytes: agent.tool_output_inline_bytes,
        keep_files: agent.tool_output_keep_files,
    }
}

/// `[agent]` tool-history budget of a fixer.
fn tool_history(
    agent: &polymorph_core::config::AgentConfig,
) -> polymorph_review::ToolHistoryBudget {
    polymorph_review::ToolHistoryBudget {
        budget_bytes: agent.tool_history_budget_bytes,
        keep_rounds: agent.tool_history_keep_rounds,
    }
}

/// Which command builds the loop: drives default to `[agent] drive_on_fail` and hide their own
/// `--events-json` ledger from fixer scans; `review run` keeps a failed attempt unless `--on-fail`
/// asks.
#[derive(Debug, Default, Clone, Copy)]
struct LoopEntry<'a> {
    drive: bool,
    events_json: Option<&'a std::path::Path>,
}

/// `--on-fail` > (drives: `[agent] drive_on_fail`) > keep. The config
/// value is free text, so a typo refuses the run pre-spend.
fn resolve_on_fail(
    flag: Option<&str>,
    drive: bool,
    configured: &str,
) -> anyhow::Result<polymorph_review::OnFail> {
    let value = match flag {
        Some(v) => v,
        None if drive => configured,
        None => "keep",
    };
    polymorph_review::OnFail::parse(value).ok_or_else(|| {
        anyhow::anyhow!("[agent] drive_on_fail must be \"rollback\" or \"keep\" (got {value:?})")
    })
}

fn parse_edit_format(raw: &str) -> Result<polymorph_core::config::EditFormat, String> {
    match raw.trim() {
        "auto" => Ok(polymorph_core::config::EditFormat::Auto),
        "hashline" => Ok(polymorph_core::config::EditFormat::Hashline),
        "str_replace" => Ok(polymorph_core::config::EditFormat::StrReplace),
        other => Err(format!(
            "edit format must be \"auto\", \"hashline\", or \"str_replace\" (got {other:?})"
        )),
    }
}

fn apply_drive_spec_file(args: &mut ReviewRunArgs) -> anyhow::Result<()> {
    let Some(spec_path) = args.drive_spec_file.clone() else {
        return Ok(());
    };
    let raw = std::fs::read_to_string(&spec_path).map_err(|e| {
        anyhow::anyhow!("cannot read --drive-spec-file {}: {e}", spec_path.display())
    })?;
    let spec: polymorph_mcp::DriveSpecFile = serde_json::from_str(&raw).map_err(|e| {
        anyhow::anyhow!(
            "--drive-spec-file {} is not valid JSON: {e}",
            spec_path.display()
        )
    })?;

    args.goal = Some(spec.goal);
    if spec.artifact_files.len() == 1 && spec.diff_base.is_none() {
        args.artifact_file = Some(std::path::PathBuf::from(&spec.artifact_files[0]));
        args.artifact_files.clear();
    } else {
        args.artifact_file = None;
        args.artifact_files = spec.artifact_files;
    }
    args.diff = spec.diff_base;
    args.criteria = spec.criteria.unwrap_or_default();
    args.verify_cmd = spec.verify_cmds;
    args.mode = spec.mode;
    args.max_rounds = spec.max_rounds;
    if let Some(v) = spec.lsp_error_gate {
        args.lsp_error_gate = v;
    }
    if let Some(v) = spec.reviewer_tools {
        args.reviewer_tools = v;
    }
    args.proof_request = spec.proof_request.map(std::path::PathBuf::from);
    if let Some(fmt) = spec.edit_format {
        args.edit_format = Some(parse_edit_format(&fmt).map_err(|e| anyhow::anyhow!("{e}"))?);
    }
    if let Some(v) = spec.protect_tests {
        args.protect_tests = v;
    }
    if spec.isolated_worktree && args.repo.is_none() {
        args.repo = Some(std::env::current_dir()?);
    }
    if spec.no_verify_cmds {
        args.no_verify_cmds = true;
        args.verify_cmd.clear();
    }
    Ok(())
}

/// Resolve effective verify commands, allowing `--no-verify-cmds` to suppress
/// both CLI flags and config-defined `[agent] verify_cmds`.
fn resolve_verify_cmds(
    no_verify_cmds: bool,
    flag_cmds: &[String],
    cfg_cmds: &[String],
) -> Vec<String> {
    if no_verify_cmds {
        Vec::new()
    } else if flag_cmds.is_empty() {
        cfg_cmds.to_vec()
    } else {
        flag_cmds.to_vec()
    }
}

/// Return `true` when `model` resolves to a local Ollama adapter or a keyless
/// loopback provider endpoint.
fn is_local_backend(model: &str, providers: &[polymorph_core::config::ProviderEntry]) -> bool {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return false;
    }
    let provider_prefix = trimmed.split_once("::").map(|(p, _)| p.trim());
    if provider_prefix.is_some_and(|p| p.eq_ignore_ascii_case("ollama")) {
        return true;
    }
    let entry = polymorph_llm::find_provider_for_model(providers, trimmed).or_else(|| {
        let prefix = provider_prefix?;
        providers.iter().find(|p| p.id.eq_ignore_ascii_case(prefix))
    });
    if let Some(entry) = entry {
        if entry.id.eq_ignore_ascii_case("ollama") {
            return true;
        }
        let has_key = entry
            .api_key_env
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || entry.api_key_envs.iter().any(|s| !s.trim().is_empty())
            || entry
                .api_key_cmd
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !has_key && !entry.base_url.trim().is_empty() {
            if let Ok(url) = reqwest::Url::parse(entry.base_url.trim()) {
                if polymorph_core::config::is_loopback_url(&url) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_ais_path(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ais"))
}

fn is_harness_rel_path(rel: &std::path::Path) -> bool {
    rel == std::path::Path::new(polymorph_delegate::WORKTREE_MARKER)
        || rel
            .components()
            .any(|c| c.as_os_str() == polymorph_tools::fs::HARNESS_DIR)
}

/// Extract member paths from the manifest lines of a rendered diff-mode
/// `ArtifactSet`.
fn manifest_paths_from_rendered_set(rendered_text: &str) -> Vec<std::path::PathBuf> {
    let mut paths = Vec::new();
    for line in rendered_text.lines().skip(1) {
        if let Some(rest) = line.strip_prefix("- ") {
            if let Some((path_part, _status)) = rest.rsplit_once(": ") {
                let p = path_part.trim();
                if !p.is_empty() {
                    paths.push(std::path::PathBuf::from(p));
                }
            }
        } else {
            break;
        }
    }
    paths
}

/// List non-`.ais` tracked files inside `workdir_root` using `git_safe` with
/// untrusted repository posture.
fn tracked_non_ais_files(workdir_root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let out = polymorph_core::git_safe::run_git_std(
        Some(workdir_root),
        &["ls-files", "-z"],
        false,
        &polymorph_core::env_scrub::EnvScrubPolicy::default(),
        std::time::Duration::from_secs(10),
        polymorph_core::proc_tree::OutputLimit::default(),
    );
    let Ok(output) = out else {
        return Vec::new();
    };
    if !output.status.is_some_and(|s| s.success()) {
        return Vec::new();
    }
    output
        .stdout
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let s = String::from_utf8_lossy(entry);
            let p = std::path::PathBuf::from(s.as_ref());
            if is_harness_rel_path(&p) || is_ais_path(&p) {
                None
            } else {
                Some(p)
            }
        })
        .collect()
}

/// Resolve the target artifact file list used by `ProofGate` to compute an
/// honest trust tier (ensuring companion `.ais` models over non-`.ais` globs
/// or `--diff` targets report `modelled` rather than `formal_deductive`).
fn resolve_proof_target_artifacts(
    workdir_root: &std::path::Path,
    artifact_file: Option<&std::path::Path>,
    artifact_set: Option<&polymorph_review::ArtifactSet>,
    rendered_text: Option<&str>,
) -> Vec<std::path::PathBuf> {
    let mut targets: Vec<std::path::PathBuf> = Vec::new();
    if let Some(p) = artifact_file {
        targets.push(p.to_path_buf());
    }
    if let Some(set) = artifact_set {
        for raw in &set.declared {
            let has_glob = raw.contains(['*', '?', '[', '{']);
            if has_glob && !workdir_root.join(raw).exists() {
                if let Ok(hits) = polymorph_tools::fs::glob_relative(raw, workdir_root) {
                    for hit in hits {
                        targets.push(std::path::PathBuf::from(hit));
                    }
                }
                if !raw.to_ascii_lowercase().ends_with(".ais") {
                    targets.push(std::path::PathBuf::from(raw));
                }
            } else {
                targets.push(std::path::PathBuf::from(raw));
            }
        }
        if set.diff_base.is_some() {
            if let Some(text) = rendered_text {
                targets.extend(manifest_paths_from_rendered_set(text));
            }
            let has_non_ais = targets.iter().any(|p| !is_ais_path(p));
            if !has_non_ais {
                targets.extend(tracked_non_ais_files(workdir_root));
            }
        }
    }
    targets
}

/// Build reviewer + executor + loop config from `ReviewRunArgs` (the
/// wiring half of the old `run_review_live`; the run/print half stays
/// with the callers).
const DEFAULT_REVIEW_PACK: &str = "prompts/muse/muse-spark-1.3/review.md";
const DEFAULT_EXEC_PACK: &str = "prompts/glm/glm-5.3/act.md";
const DEFAULT_PLAN_PACK: &str = "prompts/glm/glm-5.3/plan.md";

#[derive(Debug, Clone, Default)]
struct RolePricing {
    exec: Option<(polymorph_core::ModelPricing, polymorph_core::CostSource)>,
    review: Option<(polymorph_core::ModelPricing, polymorph_core::CostSource)>,
    advisor: Option<(polymorph_core::ModelPricing, polymorph_core::CostSource)>,
}

impl RolePricing {
    fn single_fallback(
        &self,
    ) -> (
        Option<polymorph_core::ModelPricing>,
        Option<polymorph_core::CostSource>,
    ) {
        match (&self.exec, &self.review) {
            (Some((ep, es)), Some((rp, rs))) if ep == rp && es == rs => (Some(*ep), Some(*es)),
            (Some((ep, es)), None) => (Some(*ep), Some(*es)),
            (None, Some((rp, rs))) => (Some(*rp), Some(*rs)),
            (None, None) => (None, None),
            _ => (None, Some(polymorph_core::CostSource::Unpriced)),
        }
    }
}

fn resolve_role_pricing_with_catalog(
    catalog: &polymorph_llm::catalog::Catalog,
    providers: &[polymorph_core::config::ProviderEntry],
    router: &polymorph_llm::RoleRouter,
    exec_role: polymorph_core::Role,
) -> RolePricing {
    let lookup = |role: polymorph_core::Role| {
        let model = router.chain(role).into_iter().next().unwrap_or_default();
        (!model.is_empty())
            .then(|| polymorph_llm::catalog::resolve_pricing(catalog, providers, &model))
    };
    RolePricing {
        exec: lookup(exec_role),
        review: lookup(polymorph_core::Role::Review),
        advisor: lookup(polymorph_core::Role::Advisor),
    }
}

fn resolve_role_pricing(
    cfg: &polymorph_core::config::PolymorphConfig,
    router: &polymorph_llm::RoleRouter,
    exec_role: polymorph_core::Role,
) -> RolePricing {
    let Ok(catalog) = polymorph_llm::catalog::Catalog::load(Some(&catalog_cache_path()))
        .or_else(|_| polymorph_llm::catalog::Catalog::load(None))
    else {
        return RolePricing::default();
    };
    resolve_role_pricing_with_catalog(&catalog, &cfg.providers, router, exec_role)
}

fn resolve_role_usage_cost(
    by_role: &std::collections::BTreeMap<String, polymorph_core::TokenUsage>,
    total_usage: Option<polymorph_core::TokenUsage>,
    role_pricing: &RolePricing,
    fallback_pricing: Option<&polymorph_core::ModelPricing>,
    fallback_source: Option<polymorph_core::CostSource>,
) -> (
    Option<u64>,
    Option<String>,
    Option<polymorph_core::CostSource>,
) {
    if by_role.is_empty() || total_usage.is_none() {
        return resolve_usage_cost(total_usage, fallback_pricing, fallback_source);
    }
    let mut total_micros: u64 = 0;
    let mut saw_any = false;
    let mut saw_catalog = false;
    let mut saw_override = false;
    let mut saw_local = false;

    for (role_key, usage) in by_role {
        if usage.total() == 0 {
            continue;
        }
        let resolved = match role_key.as_str() {
            "review" => role_pricing.review.as_ref(),
            "fix" | "act" | "plan" => role_pricing.exec.as_ref(),
            "advisor" => role_pricing.advisor.as_ref(),
            _ => None,
        };
        let Some((pricing, source)) = resolved else {
            return (None, None, Some(polymorph_core::CostSource::Unpriced));
        };
        saw_any = true;
        match source {
            polymorph_core::CostSource::LocalZero => {
                saw_local = true;
            }
            polymorph_core::CostSource::Unpriced => {
                return (None, None, Some(polymorph_core::CostSource::Unpriced));
            }
            polymorph_core::CostSource::Catalog => {
                let Some(m) = pricing.estimate_cost_micros(usage) else {
                    return (None, None, Some(polymorph_core::CostSource::Unpriced));
                };
                total_micros = total_micros.saturating_add(m);
                saw_catalog = true;
            }
            polymorph_core::CostSource::ProviderOverride => {
                let Some(m) = pricing.estimate_cost_micros(usage) else {
                    return (None, None, Some(polymorph_core::CostSource::Unpriced));
                };
                total_micros = total_micros.saturating_add(m);
                saw_override = true;
            }
        }
    }

    if !saw_any {
        return resolve_usage_cost(total_usage, fallback_pricing, fallback_source);
    }
    let source = if saw_override {
        polymorph_core::CostSource::ProviderOverride
    } else if saw_catalog {
        polymorph_core::CostSource::Catalog
    } else if saw_local {
        polymorph_core::CostSource::LocalZero
    } else {
        polymorph_core::CostSource::Unpriced
    };
    (
        Some(total_micros),
        Some(polymorph_core::format_usd_display(total_micros)),
        Some(source),
    )
}

fn apply_plan_drive_budget_cost(
    events: &mut [polymorph_drive::DriveEvent],
    by_role: &std::collections::BTreeMap<String, polymorph_core::TokenUsage>,
    total_usage: Option<polymorph_core::TokenUsage>,
    role_pricing: &RolePricing,
) -> (
    Option<u64>,
    Option<String>,
    Option<polymorph_core::CostSource>,
) {
    let (fallback_pricing, fallback_source) = role_pricing.single_fallback();
    let (cost_micros, cost_display, resolved_source) = resolve_role_usage_cost(
        by_role,
        total_usage,
        role_pricing,
        fallback_pricing.as_ref(),
        fallback_source,
    );
    for ev in events {
        if let polymorph_drive::DriveEvent::Budget {
            estimated_cost_micros,
            estimated_cost_usd_display,
            cost_source: ev_source,
            ..
        } = ev
        {
            *estimated_cost_micros = cost_micros;
            *estimated_cost_usd_display = cost_display.clone();
            *ev_source = resolved_source;
        }
    }
    (cost_micros, cost_display, resolved_source)
}

fn format_config_show(loaded: &polymorph_core::config::LoadedConfig) -> anyhow::Result<String> {
    let rendered = toml::to_string(&loaded.config)
        .map_err(|e| anyhow::anyhow!("cannot render config: {e}"))?;
    let stripped = if loaded.stripped_keys.is_empty() {
        "none".to_string()
    } else {
        loaded.stripped_keys.join(", ")
    };
    let policy_digest = loaded.policy_digest.as_deref().unwrap_or("none");
    Ok(format!(
        "# trust = {:?}\n# config_sha256 = {}\n# stripped_keys = {stripped}\n# policy_digest = {policy_digest}\n{rendered}",
        loaded.trust, loaded.config_sha256
    ))
}

fn resolve_usage_cost(
    usage: Option<polymorph_core::TokenUsage>,
    pricing: Option<&polymorph_core::ModelPricing>,
    cost_source: Option<polymorph_core::CostSource>,
) -> (
    Option<u64>,
    Option<String>,
    Option<polymorph_core::CostSource>,
) {
    match cost_source {
        Some(polymorph_core::CostSource::LocalZero) => (
            Some(0),
            Some(polymorph_core::format_usd_display(0)),
            Some(polymorph_core::CostSource::LocalZero),
        ),
        Some(polymorph_core::CostSource::Unpriced) => {
            (None, None, Some(polymorph_core::CostSource::Unpriced))
        }
        _ => match (usage, pricing) {
            (Some(u), Some(p)) => match p.estimate_cost_micros(&u) {
                Some(micros) => (
                    Some(micros),
                    Some(polymorph_core::format_usd_display(micros)),
                    cost_source.or(Some(polymorph_core::CostSource::Catalog)),
                ),
                None => (None, None, Some(polymorph_core::CostSource::Unpriced)),
            },
            _ => (None, None, cost_source),
        },
    }
}

fn hash_file_opt(path: &std::path::Path) -> Option<String> {
    polymorph_core::config::hash_file_sha256(path).ok()
}

fn normalize_artifact_key(workdir_root: &std::path::Path, path: &std::path::Path) -> String {
    let rel = path.strip_prefix(workdir_root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn collect_artifact_digests(
    workdir_root: &std::path::Path,
    paths: &[std::path::PathBuf],
) -> std::collections::BTreeMap<String, Option<String>> {
    let mut out = std::collections::BTreeMap::new();
    for path in paths {
        let abs = if path.is_absolute() {
            path.clone()
        } else {
            workdir_root.join(path)
        };
        let key = normalize_artifact_key(workdir_root, &abs);
        out.entry(key).or_insert_with(|| hash_file_opt(&abs));
    }
    out
}

fn build_artifact_pairs(
    workdir_root: &std::path::Path,
    pre: &std::collections::BTreeMap<String, Option<String>>,
    extra_paths: &[std::path::PathBuf],
) -> Vec<ledger::ArtifactDigest> {
    let mut keys: std::collections::BTreeSet<String> = pre.keys().cloned().collect();
    for p in extra_paths {
        let abs = if p.is_absolute() {
            p.clone()
        } else {
            workdir_root.join(p)
        };
        keys.insert(normalize_artifact_key(workdir_root, &abs));
    }
    keys.into_iter()
        .map(|key| {
            let abs = if std::path::Path::new(&key).is_absolute() {
                std::path::PathBuf::from(&key)
            } else {
                workdir_root.join(&key)
            };
            ledger::ArtifactDigest {
                pre_sha256: pre.get(&key).cloned().flatten(),
                post_sha256: hash_file_opt(&abs),
                path: key,
            }
        })
        .collect()
}

fn read_git_head_and_dirty(workdir_root: &std::path::Path, repo_trusted: bool) -> (String, String) {
    let env_policy = polymorph_core::env_scrub::EnvScrubPolicy::default();
    let timeout = std::time::Duration::from_secs(5);
    let limit = polymorph_core::proc_tree::OutputLimit::default();
    let head = polymorph_core::git_safe::run_git_std(
        Some(workdir_root),
        &["rev-parse", "HEAD"],
        repo_trusted,
        &env_policy,
        timeout,
        limit,
    )
    .ok()
    .filter(|o| o.status.is_some_and(|s| s.success()))
    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    .filter(|s| !s.is_empty())
    .unwrap_or_else(|| "none".to_string());
    let dirty = polymorph_core::git_safe::run_git_std(
        Some(workdir_root),
        &["status", "--porcelain"],
        repo_trusted,
        &env_policy,
        timeout,
        limit,
    )
    .ok()
    .filter(|o| o.status.is_some_and(|s| s.success()))
    .map(|o| polymorph_core::config::sha256_prefixed(&o.stdout))
    .unwrap_or_else(|| polymorph_core::config::sha256_prefixed(b""));
    (head, dirty)
}

fn current_binary_sha256() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|exe| polymorph_core::config::hash_file_sha256(&exe).ok())
        .unwrap_or_else(|| polymorph_core::config::sha256_prefixed(b"unknown"))
}

fn build_run_header(
    workdir_root: &std::path::Path,
    loaded_cfg: &polymorph_core::config::LoadedConfig,
    offline: bool,
    edit_format: &str,
    models: std::collections::BTreeMap<String, String>,
    pack_provenance: Vec<ledger::PackProvenance>,
    cli_flags_summary: &serde_json::Value,
) -> ledger::RunHeaderInfo {
    let config_trusted = matches!(
        loaded_cfg.trust,
        polymorph_core::config::ProjectConfigTrust::TrustedByRecord
            | polymorph_core::config::ProjectConfigTrust::TrustedByCliFlag
    );
    let (git_head_sha, git_dirty_digest) = read_git_head_and_dirty(workdir_root, config_trusted);
    let cli_flags_sha256 =
        polymorph_core::config::sha256_prefixed(&ledger::canonical_json_bytes(cli_flags_summary));
    ledger::RunHeaderInfo {
        polymorph_version: env!("CARGO_PKG_VERSION").to_string(),
        binary_sha256: current_binary_sha256(),
        git_head_sha,
        git_dirty_digest,
        config_sha256: loaded_cfg.config_sha256.clone(),
        config_trusted,
        policy_digest: loaded_cfg.policy_digest.clone().unwrap_or_default(),
        cli_flags_sha256,
        pack_provenance,
        offline,
        edit_format: edit_format.to_string(),
        models,
    }
}

fn edit_format_label(fmt: polymorph_core::config::EditFormat) -> &'static str {
    match fmt {
        polymorph_core::config::EditFormat::Auto => "auto",
        polymorph_core::config::EditFormat::Hashline => "hashline",
        polymorph_core::config::EditFormat::StrReplace => "str_replace",
    }
}

fn resolve_output_abs(path: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

#[cfg(test)]
async fn prepare_live_loop(
    args: &ReviewRunArgs,
    overrides: &polymorph_core::config::CliOverrides,
    entry: LoopEntry<'_>,
) -> anyhow::Result<LiveLoopParts> {
    prepare_live_loop_with_context(
        args,
        overrides,
        &polymorph_core::config::TrustOptions::default(),
        false,
        entry,
    )
    .await
}

async fn prepare_live_loop_with_context(
    args: &ReviewRunArgs,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
    entry: LoopEntry<'_>,
) -> anyhow::Result<LiveLoopParts> {
    let paths = polymorph_core::config::ConfigPaths::default_for_cwd();
    prepare_live_loop_with_config_paths(args, overrides, trust_opts, cli_offline, entry, &paths)
        .await
}

async fn prepare_live_loop_with_config_paths(
    args: &ReviewRunArgs,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
    entry: LoopEntry<'_>,
    config_paths: &polymorph_core::config::ConfigPaths,
) -> anyhow::Result<LiveLoopParts> {
    use polymorph_review::{
        AgenticFixRunner, BusExecutor, BusReviewer, FixTurnRunner, LlmTarget, ReviewTurnRunner,
    };
    use std::sync::Arc;
    let ReviewRunArgs {
        goal,
        artifact_file,
        artifact_files,
        diff,
        criteria,
        mode,
        scope,
        repo,
        drive_spec_file: _,
        review_pack,
        exec_pack,
        plan_pack,
        max_rounds,
        tools,
        max_tool_rounds,
        lsp_error_gate,
        proof_request,
        reviewer_tools,
        verify_cmd,
        verify_timeout_secs,
        no_create_seed,
        on_fail,
        edit_format,
        protect_tests,
        allow_harness_edits,
        allow_gitignore_edit,
        receipt_out,
        ledger: ledger_arg,
        sarif_out,
        attest_out,
        signing_key,
        no_verify_cmds,
        lock_held_by_parent: _,
    } = args;
    let goal = goal
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--goal or --drive-spec-file is required"))?;
    let mode = polymorph_review::LoopMode::parse(mode)
        .ok_or_else(|| anyhow::anyhow!("unknown mode {mode:?} (plan|act)"))?;
    // `--artifact-files` / `--diff` grade a set (with `--artifact-file` as its first member);
    // neither = the single-file path below, byte for byte.
    let artifact_set = live_artifact_set(artifact_file.as_deref(), artifact_files, diff.as_deref());
    // Single-file mode: clap guarantees the path (required unless a set
    // flag is present). Set mode reads the set once the workdir is known.
    let artifact_file = match (&artifact_set, artifact_file) {
        (None, Some(path)) => Some(path),
        (None, None) => anyhow::bail!("--artifact-file, --artifact-files or --diff is required"),
        (Some(_), _) => None,
    };
    // `--repo`: ONE detached worktree for the whole drive (every fix turn,
    // verify command and reviewer works in it), so the set, peripheral
    // files, reviewer tools, spill files and the CREATE check all read the
    // fixer's live edits, while the operator's tree and index are never
    // written. Removed when the drive ends (`LiveLoopParts::finish`), or by
    // the guard's drop on any error, panic or cancel. Paths re-spell
    // repo-relative; the `--diff` default base pins to the start commit.
    let wt_parent = std::env::temp_dir().join(format!("polymorph-review-{}", std::process::id()));
    let drive_tree = match repo {
        None => None,
        Some(repo) => Some(open_drive_tree(repo, &wt_parent).await?),
    };
    let (artifact_file, artifact_set, rebased_proof_request) = match &drive_tree {
        None => (artifact_file.cloned(), artifact_set, proof_request.clone()),
        Some(tree) => {
            rebase_on_drive_tree(tree, artifact_file, artifact_set, proof_request.as_ref())?
        }
    };
    // Every child works in place: the cwd, or the `--repo` drive tree.
    let workdir_path = match &drive_tree {
        Some(tree) => tree.path().to_path_buf(),
        None => std::env::current_dir()?,
    };
    let workdir_root = workdir_path.as_path();
    let workdir = polymorph_delegate::WorkdirSpec::InPlace(workdir_path.clone());

    // Confine all operator-supplied artifact and proof-request paths within
    // `workdir_root` before reading any file from disk or invoking git.
    let contained_artifact_file = match &artifact_file {
        None => None,
        Some(path) => Some(
            polymorph_core::path_guard::contain_within(workdir_root, path)
                .map_err(|e| anyhow::anyhow!("--artifact-file {} rejected: {e}", path.display()))?,
        ),
    };
    if let Some(set) = &artifact_set {
        let has_leading_artifact_file = args.artifact_file.is_some();
        for (i, entry) in set.declared.iter().enumerate() {
            let label = if has_leading_artifact_file && i == 0 {
                "--artifact-file".to_string()
            } else {
                let idx = i - usize::from(has_leading_artifact_file);
                format!("--artifact-files[{idx}]")
            };
            polymorph_mcp::validate_artifact_entry(workdir_root, entry)
                .map_err(|e| anyhow::anyhow!("{label} {e}"))?;
        }
    }
    let contained_proof_request = match &rebased_proof_request {
        None => None,
        Some(path) => Some(
            polymorph_core::path_guard::contain_within(workdir_root, path)
                .map_err(|e| anyhow::anyhow!("--proof-request {} rejected: {e}", path.display()))?,
        ),
    };

    let artifact = match &contained_artifact_file {
        None => String::new(),
        Some(full) => match std::fs::read_to_string(full.as_path()) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => anyhow::bail!("cannot read {}: {e}", full.display()),
        },
    };
    let (loaded_cfg, effective_offline) =
        load_config_layered(config_paths, overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config.clone();
    let router = polymorph_llm::RoleRouter::from_config(&cfg);
    let role_pricing = resolve_role_pricing(&cfg, &router, mode.executor_role());
    let (pricing, cost_source) = role_pricing.single_fallback();
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(polymorph_llm::FallbackState::new(
        std::time::Duration::from_secs(300),
    )));
    let bus = std::sync::Arc::new(polymorph_delegate::Bus::flat());
    let (review_system, review_prov) = polymorph_review::load_pack_with_trust(
        review_pack,
        loaded_cfg.trust,
        Some(workdir_root),
        review_pack.as_path() != std::path::Path::new(DEFAULT_REVIEW_PACK),
    )?;
    // Executor system is mode-routed: act rewrites artifacts, plan rewrites
    // plan documents (PLAN.md convention — G owns the artifact, F owns loop).
    let (exec_pack_path, default_exec_pack) = match mode {
        polymorph_review::LoopMode::Act => (exec_pack, DEFAULT_EXEC_PACK),
        polymorph_review::LoopMode::Plan => (plan_pack, DEFAULT_PLAN_PACK),
    };
    let (exec_system, exec_prov) = polymorph_review::load_pack_with_trust(
        exec_pack_path,
        loaded_cfg.trust,
        Some(workdir_root),
        exec_pack_path.as_path() != std::path::Path::new(default_exec_pack),
    )?;
    // LSP error gate: flag or `[agent]` toggle, fixer-side record + reviewer-side veto. Only
    // `--tools` fixers consult LSP, so without it the gate would never fire — say so instead of
    // arming it.
    let lsp_gate = if *lsp_error_gate || cfg.agent.lsp_error_gate {
        if *tools {
            Some(Arc::new(polymorph_review::HarnessGate::default()))
        } else {
            tracing::warn!("lsp error gate needs --tools (text-only fixers record no LSP); off");
            None
        }
    } else {
        None
    };
    // The set's first rendering is the round-1 artifact; git and glob faults refuse the run here,
    // before any spend. Rendered ahead of ProofGate so target_artifacts reflects expanded globs
    // and `--diff` discoveries honestly.
    let (artifact, set_seed, rendered_set_text) = match (&artifact_set, &workdir) {
        (Some(set), polymorph_delegate::WorkdirSpec::InPlace(dir)) => {
            let rendered = set.render(dir)?;
            if let Some(g) = rendered.empty_globs.first() {
                anyhow::bail!(
                    "--artifact-files glob {g:?} matched no file under {}",
                    dir.display()
                );
            }
            if !*tools && *max_rounds > 1 {
                tracing::warn!(
                    "artifact set review grades files on disk; a text-only fixer (no --tools) cannot change them"
                );
            }
            let text = rendered.text.clone();
            (text.clone(), rendered.create_seed(), Some(text))
        }
        _ => (artifact, None, None),
    };
    // Proof gate (AIS): the highest deterministic gate. Arming it without a
    // runnable checker is worse than not arming it, so resolution happens here,
    // before any spend, and fails the drive naming the fault.
    let mut proof_gate: Option<Arc<polymorph_review::ProofGate>> = None;
    let mut proof_gate_seed: Option<Arc<polymorph_review::HarnessGate>> = None;
    if let (Some(raw_path), Some(contained_path)) = (proof_request, &contained_proof_request) {
        let text = std::fs::read_to_string(contained_path)
            .map_err(|e| anyhow::anyhow!("--proof-request {}: {e}", raw_path.display()))?;
        let request: polymorph_ais::types::Request = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "--proof-request {} is not AIS JSON: {e}",
                raw_path.display()
            )
        })?;
        request
            .validate()
            .map_err(|e| anyhow::anyhow!("--proof-request: {e}"))?;
        let desc = polymorph_ais::backend::BackendRegistry::resolve(
            &request.source.language,
            &request.backend.name,
        )
        .map_err(|e| anyhow::anyhow!("proof gate cannot arm: {e}"))?;
        let timeout = std::time::Duration::from_secs(request.budget.solver_timeout_s.max(1));
        let solver_override = proof::solver_override_from_env(timeout)?;
        let target_artifacts = resolve_proof_target_artifacts(
            workdir_root,
            artifact_file.as_deref(),
            artifact_set.as_ref(),
            rendered_set_text.as_deref(),
        );
        // Unproved until proven: a round-1 PASS with no proof run must not stand.
        let seed = vec![polymorph_core::Finding {
            severity: polymorph_core::Severity::P1,
            file: format!("proof-gate:{}", desc.id),
            line: None,
            issue: "Proof gate (harness-observed): no proof evidence this drive: the declared unit has not been checked yet; a passing verdict requires a discharged obligation set"
                .to_string(),
            proposed_fix: "The fix turn runs the proof gate automatically; re-submit once it has."
                .into(),
        }];
        proof_gate_seed = Some(Arc::new(polymorph_review::HarnessGate::with_seed(seed)));
        proof_gate = Some(Arc::new(
            polymorph_review::ProofGate::from_request(request, solver_override, 6)
                .with_target_artifacts(target_artifacts)
                .with_diff_mode(diff.is_some()),
        ));
    }

    // Verify-command gate: `--no-verify-cmds` suppresses both CLI flags and
    // `[agent] verify_cmds`. Otherwise a non-empty flag list replaces config.
    // Blank commands and a zero timeout bail pre-spend (`cmd /C ""` would
    // "pass" while verifying nothing).
    let verify_cmds = resolve_verify_cmds(*no_verify_cmds, verify_cmd, &cfg.agent.verify_cmds);
    if let Some(i) = verify_cmds.iter().position(|c| c.trim().is_empty()) {
        anyhow::bail!("verify command #{} is empty", i + 1);
    }
    let verify_timeout = verify_timeout_secs.unwrap_or(cfg.agent.verify_timeout_secs);
    if verify_timeout == 0 {
        anyhow::bail!("verify timeout must be at least 1 second");
    }
    // The gate starts seeded with the missing-evidence veto while the
    // declared commands have never run, so a round-1 PASS cannot stand
    // without verification ever executing; the first fix turn clears it.
    let verify_gate = (!verify_cmds.is_empty()).then(|| {
        Arc::new(polymorph_review::HarnessGate::with_unrun_verify(
            &verify_cmds,
        ))
    });
    // Reviewer tools: flag or `[agent]` toggle.
    let reviewer_tools = *reviewer_tools || cfg.agent.reviewer_tools;
    if reviewer_tools && cfg.agent.reviewer_tool_rounds == 0 {
        anyhow::bail!("[agent] reviewer_tool_rounds must be at least 1");
    }
    let opted_out = *no_create_seed || !cfg.agent.create_seed;
    let seed = match &artifact_file {
        Some(path) => live_create_seed(opted_out, &workdir, path, &artifact),
        // Set CREATE rule: every member a missing declared path, no diff.
        None => set_seed.filter(|_| !opted_out),
    };
    // Rollback ledger: only where a failed drive can leave edits behind — the operator's tree and a
    // fixer with file tools (text-only fixers never write; a `--repo` drive tree is discarded
    // whole, so the operator's tree has nothing to roll back).
    let on_fail_mode = resolve_on_fail(on_fail.as_deref(), entry.drive, &cfg.agent.drive_on_fail)?;
    let restore = match (&workdir, on_fail_mode, *tools && drive_tree.is_none()) {
        (
            polymorph_delegate::WorkdirSpec::InPlace(dir),
            polymorph_review::OnFail::Rollback,
            true,
        ) => Some(Arc::new(
            polymorph_review::RestoreLedger::new(dir.clone())
                .with_command_change_cap(cfg.agent.command_change_max_files),
        )),
        (_, polymorph_review::OnFail::Rollback, _) if on_fail.is_some() => {
            tracing::warn!(
                "--on-fail rollback is a no-op here: only in-place --tools runs edit the tree (--repo never writes it)"
            );
            None
        }
        _ => None,
    };
    // Tool scope for `--tools`: lean 6-tool floor for local Ollama/loopback
    // backends unless `local_extra_tools` is enabled; full built-in tool floor
    // for cloud models, Gate-enforced per call. Text-only (default) records an
    // empty scope, as before. MCP servers: enrolled from config when `--tools`
    // is on — fail-soft per server, names join the model allowlist, the
    // unchanged Gate still enforces every call.
    let exec_model = router
        .chain(mode.executor_role())
        .into_iter()
        .next()
        .unwrap_or_default();
    let is_local = is_local_backend(&exec_model, &cfg.providers);
    let mut registry =
        polymorph_tools::registry::v1_registry_for(is_local, cfg.agent.local_extra_tools);
    registry.set_output_spill(output_spill(&cfg.agent));
    let requested_edit_format = edit_format.unwrap_or(cfg.agent.edit_format);
    let resolved_edit_format = polymorph_review::configure_registry_edit_format(
        &mut registry,
        requested_edit_format,
        &exec_model,
        &cfg.providers,
    );
    if let Some(ledger) = restore.as_ref() {
        ledger.attach_to_registry(&mut registry);
    }
    tracing::debug!(
        is_local,
        local_extra_tools = cfg.agent.local_extra_tools,
        ?requested_edit_format,
        ?resolved_edit_format,
        model = %exec_model,
        "configured fixer tool registry and edit format"
    );
    let mut tool_names: Vec<String> = registry.names();
    let mut lsp_languages: Vec<String> = Vec::new();
    if *tools {
        tool_names
            .extend(polymorph_tools::mcp::wire_mcp_servers(&mut registry, &cfg.mcp_servers).await);
        // LSP servers: enrolled from `[[lsp_servers]]` when `--tools` is on — fail-soft per entry
        // (warn + continue), lazy spawn on first write. Bench stays unwired (apparatus stability,
        // the MCP-stated reason).
        lsp_languages = polymorph_tools::lsp::wire_lsp_servers(&registry, &cfg.lsp_servers).await;
        // DAP adapters: enrolled from config when `--tools` is on — fail-soft per entry (warn +
        // continue), DAP tool names are already in the built-in tool floor so only specs enroll here. Bench
        // deliberately stays unwired (apparatus stability). The unchanged Gate still enforces every `dap_<op>:<program>` call.
        let _enrolled = polymorph_tools::dap::wire_dap_adapters(&registry, &cfg.dap_adapters).await;
        // RenderDoc binary: single enroll from `[renderdoc]`, fail-soft (warn past a bad path); the
        // `rdoc_capture` name rides the built-in tool floor already. Bench stays unwired.
        let _rdoc = polymorph_tools::renderdoc::wire_renderdoc(&registry, &cfg.renderdoc.cmd).await;
        // Web backend: enroll `[web]` only when online; offline mode disables web tools fail-closed.
        if effective_offline {
            tracing::debug!("offline mode: web_search/web_extract disabled");
            tool_names.retain(|n| n != "web_search" && n != "web_extract");
        } else {
            let _web = polymorph_tools::web::wire_web(&registry, &cfg.web).await;
        }
    } else if reviewer_tools {
        // A tool reviewer's `lsp_*` lookups need the servers even when the fixer is text-only
        // (which never consults them).
        lsp_languages = polymorph_tools::lsp::wire_lsp_servers(&registry, &cfg.lsp_servers).await;
    }
    // Script hooks: bad `[[hooks]]` config bails pre-spend (fail-closed — a typo'd hook never
    // silently degrades to ambient).
    registry
        .apply_script_hooks(&cfg.hooks)
        .map_err(|e| anyhow::anyhow!("invalid [[hooks]] config: {e:#}"))?;
    // Resolve ledger path (CLI `--ledger` overrides trusted `[agent] ledger_path`).
    let effective_ledger_path = ledger_arg.clone().or_else(|| cfg.agent.ledger_path.clone());
    // Active output files never surface in fixer `grep`/`glob` and are non-overridably protected
    // from fixer mutation unless `--allow-harness-edits` is explicitly set.
    let mut active_output_paths: Vec<std::path::PathBuf> = Vec::new();
    for out_path in [
        entry.events_json,
        effective_ledger_path.as_deref(),
        receipt_out.as_deref(),
        sarif_out.as_deref(),
        attest_out.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        let abs = resolve_output_abs(out_path)?;
        registry.hide_from_scans(abs.clone());
        active_output_paths.push(abs);
    }
    let protected_paths = Arc::new(
        polymorph_core::path_guard::ProtectedPaths::compile(
            workdir_root,
            &polymorph_core::path_guard::ProtectedPathsOptions {
                allow_harness_edits: *allow_harness_edits,
                allow_gitignore_edit: *allow_gitignore_edit,
                protect_tests: *protect_tests,
                extra_globs: cfg.agent.protect_paths.clone(),
                active_output_paths,
                case_insensitive: None,
            },
        )
        .map_err(|e| anyhow::anyhow!("invalid protected paths configuration: {e}"))?,
    );
    registry.set_protected_paths((*protected_paths).clone());
    let protected_gate = Arc::new(polymorph_review::HarnessGate::default());
    // The drive tree's marker file is harness state, never project content.
    if let Some(tree) = &drive_tree {
        registry.hide_from_scans(tree.path().join(polymorph_delegate::WORKTREE_MARKER));
    }
    let registry = std::sync::Arc::new(registry);
    // Reviewer: opt-in read-only tool loop over the shared registry (same LSP pool, spill policy,
    // hooks and scan hiding); off = the single text turn, byte-identical.
    let review_client = new_llm_client(effective_offline)?;
    let review_target = LlmTarget::Managed {
        router: router.clone(),
        providers: cfg.providers.clone(),
        state: state.clone(),
        role: polymorph_core::Role::Review,
        scope: scope.clone(),
    };
    let (review_runner, review_tools): (Arc<dyn polymorph_delegate::TurnRunner>, _) =
        if reviewer_tools {
            let runner = std::sync::Arc::new(polymorph_review::ToolReviewTurnRunner::live(
                review_client,
                review_target,
                review_system,
                registry.clone(),
                &cfg.permissions,
                !lsp_languages.is_empty(),
                cfg.agent.reviewer_tool_rounds,
                tool_history(&cfg.agent),
            ));
            (runner.clone(), Some(runner))
        } else {
            let runner = std::sync::Arc::new(ReviewTurnRunner {
                client: review_client,
                target: review_target,
                system: review_system,
                pinned: Default::default(),
            });
            (runner, None)
        };
    let reviewer = polymorph_review::HarnessGateReviewer {
        inner: BusReviewer {
            bus: bus.clone(),
            runner: review_runner,
            workdir: workdir.clone(),
            // Set mode: no single path (the set text names every file).
            artifact_path: artifact_file.clone(),
        },
        // Verify first: its output is post-turn ground truth, while LSP
        // snapshots date from each file's last write.
        gates: verify_gate
            .iter()
            .chain(lsp_gate.iter())
            .chain(proof_gate_seed.iter())
            .chain(std::iter::once(&protected_gate))
            .cloned()
            .collect(),
    };
    let mut layered_gate =
        polymorph_tools::gate::LayeredGate::from_layers(&loaded_cfg.permission_layers);
    if effective_offline {
        let mut layers = layered_gate.layers().to_vec();
        layers.push(polymorph_tools::Gate::new(
            Vec::new(),
            vec!["web_search".into(), "web_extract".into()],
        ));
        layered_gate = polymorph_tools::gate::LayeredGate::new(layers);
    }
    let gate = layered_gate.into_gate();
    let fixer_client = new_llm_client(effective_offline)?;
    let runner: Arc<dyn polymorph_delegate::TurnRunner> = if *tools {
        let mut fixer = AgenticFixRunner::live(
            fixer_client,
            LlmTarget::Managed {
                router: router.clone(),
                providers: cfg.providers.clone(),
                state: state.clone(),
                role: mode.executor_role(),
                scope: scope.clone(),
            },
            exec_system,
            registry,
            gate,
            tool_names.clone(),
            *max_tool_rounds,
        );
        fixer.max_bonus_tool_rounds = cfg.agent.max_bonus_tool_rounds;
        fixer.history = tool_history(&cfg.agent);
        fixer.command_changes = cfg.agent.command_change_max_files;
        fixer.restore = restore.clone();
        // S advisor: project toggle (`[advisor] enabled`); off = pre-S behavior exactly (bench
        // ablation below unwired).
        if cfg.advisor.enabled {
            let advisor_client = new_llm_client(effective_offline)?;
            fixer.advisor = Some(polymorph_review::AdvisorRunner::managed_with_client(
                advisor_client,
                router.clone(),
                cfg.providers.clone(),
                state.clone(),
            ));
        }
        let fixer_runner: Arc<dyn polymorph_delegate::TurnRunner> = match lsp_gate.as_ref() {
            Some(gate) => Arc::new(polymorph_review::LspGateRunner {
                inner: Arc::new(fixer),
                gate: gate.clone(),
            }),
            None => Arc::new(fixer),
        };
        Arc::new(polymorph_review::ProtectedPathGateRunner {
            inner: fixer_runner,
            gate: protected_gate,
            protected: protected_paths,
        })
    } else {
        Arc::new(FixTurnRunner {
            client: fixer_client,
            target: LlmTarget::Managed {
                router: router.clone(),
                providers: cfg.providers.clone(),
                state,
                // Mode-routed: Plan in plan mode.
                role: mode.executor_role(),
                scope: scope.clone(),
            },
            system: exec_system,
            pinned: Default::default(),
        })
    };
    // Outermost decorator: the verify commands run after the whole fix
    // turn (and its LSP record), before the reviewer sees the result.
    let verify_cmds_for_receipt = verify_cmds.clone();
    let runner: Arc<dyn polymorph_delegate::TurnRunner> = match verify_gate {
        Some(gate) => Arc::new(polymorph_review::VerifyGateRunner {
            inner: runner,
            gate,
            cmds: verify_cmds,
            timeout: std::time::Duration::from_secs(verify_timeout),
        }),
        None => runner,
    };
    // After each whole turn (verify commands included), adopt the tracked files' state, so command-
    // made edits roll back too.
    let runner: Arc<dyn polymorph_delegate::TurnRunner> = match &restore {
        Some(ledger) => Arc::new(polymorph_review::RestoreRefreshRunner {
            inner: runner,
            ledger: ledger.clone(),
        }),
        None => runner,
    };
    // Proof gate decorator: runs AIS over the declared unit after the whole fix
    // turn and records the veto the reviewer must honour.
    let runner: Arc<dyn polymorph_delegate::TurnRunner> = match (&proof_gate, &proof_gate_seed) {
        (Some(proof), Some(gate)) => Arc::new(polymorph_review::ProofGateRunner {
            inner: runner,
            gate: gate.clone(),
            proof: proof.clone(),
        }),
        _ => runner,
    };
    let executor = BusExecutor {
        bus,
        runner,
        workdir,
        tools: if *tools { tool_names } else { Vec::new() },
        tool_outcomes: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        merge: None,
        // Empty-text fallback: the file always exists here (read at fn start), so grading file work
        // on blank child text is honest in every mode; non-empty text keeps exact behavior.
        artifact_path: artifact_file.clone(),
        // The reviewer grades every file the fixer mutated, not only the artifact file.
        peripherals: Some(Default::default()),
        // `Some` grades the whole set from disk each round.
        artifact_set: artifact_set.clone(),
    };
    let mut artifact_paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(af) = &artifact_file {
        artifact_paths.push(af.clone());
    }
    if let Some(set) = &artifact_set {
        if let Ok(rendered) = set.render(workdir_root) {
            for entry in rendered.ids() {
                artifact_paths.push(std::path::PathBuf::from(entry));
            }
        }
    }
    let pre_digests = collect_artifact_digests(workdir_root, &artifact_paths);
    let mut header_models = std::collections::BTreeMap::new();
    let mut models_used = Vec::new();
    if let Some(m) = router
        .chain(polymorph_core::Role::Review)
        .into_iter()
        .next()
    {
        header_models.insert("review".to_string(), m.clone());
        models_used.push(m);
    }
    if let Some(m) = router.chain(mode.executor_role()).into_iter().next() {
        let role_key = match mode {
            polymorph_review::LoopMode::Act => "act",
            polymorph_review::LoopMode::Plan => "plan",
        };
        header_models.insert(role_key.to_string(), m.clone());
        if !models_used.contains(&m) {
            models_used.push(m);
        }
    }
    let resolved_edit_fmt_label = edit_format_label(resolved_edit_format);
    let goal_sha256 = polymorph_core::config::sha256_prefixed(goal.as_bytes());
    let run_id = uuid::Uuid::new_v4().to_string();
    let run_header = build_run_header(
        workdir_root,
        &loaded_cfg,
        effective_offline,
        resolved_edit_fmt_label,
        header_models,
        vec![
            ledger::PackProvenance {
                role: "review".to_string(),
                pack: review_pack.display().to_string(),
                source: review_prov.source,
                sha256: review_prov.sha256,
            },
            ledger::PackProvenance {
                role: match mode {
                    polymorph_review::LoopMode::Act => "act",
                    polymorph_review::LoopMode::Plan => "plan",
                }
                .to_string(),
                pack: exec_pack_path.display().to_string(),
                source: exec_prov.source,
                sha256: exec_prov.sha256,
            },
        ],
        &serde_json::json!({
            "cmd": if entry.drive { "review drive" } else { "review run" },
            "goal_sha256": goal_sha256,
            "mode": mode_label(mode),
            "max_rounds": max_rounds,
            "tools": tools,
            "max_tool_rounds": max_tool_rounds,
            "edit_format": resolved_edit_fmt_label,
            "protect_tests": protect_tests,
            "allow_harness_edits": allow_harness_edits,
            "allow_gitignore_edit": allow_gitignore_edit,
            "verify_cmds": verify_cmds_for_receipt,
            "offline": effective_offline,
        }),
    );
    let loop_cfg = polymorph_core::LoopConfig {
        max_iterations: *max_rounds,
        ..Default::default()
    };
    Ok(LiveLoopParts {
        proof: proof_gate.clone(),
        lsp_gate,
        reviewer,
        executor,
        loop_cfg,
        goal: goal.to_string(),
        criteria: criteria.clone(),
        artifact,
        mode,
        wt_parent,
        seed,
        restore,
        review_tools,
        drive_tree,
        pricing,
        cost_source,
        role_pricing,
        run_id,
        workdir_path,
        pre_digests,
        ledger_path: effective_ledger_path,
        receipt_out: receipt_out.clone(),
        sarif_out: sarif_out.clone(),
        attest_out: attest_out.clone(),
        signing_key: signing_key.clone(),
        run_header,
        verify_cmds: verify_cmds_for_receipt,
        models_used,
        goal_sha256,
    })
}

/// Open the `--repo` drive tree under the pid-scoped temp parent (refused
/// when `repo` is not a git repo). Drive-unique ids: one process can run
/// several drives.
async fn open_drive_tree(
    repo: &std::path::Path,
    wt_parent: &std::path::Path,
) -> anyhow::Result<polymorph_delegate::DriveWorktree> {
    static DRIVE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if !polymorph_delegate::worktree::is_git_repo(repo).await {
        anyhow::bail!("--repo {} is not a git repo", repo.display());
    }
    std::fs::create_dir_all(wt_parent)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", wt_parent.display()))?;
    let id = format!(
        "drive-{}",
        DRIVE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    let tree = polymorph_delegate::DriveWorktree::create(repo, wt_parent, &id).await?;
    tracing::info!(path = %tree.path().display(), start = tree.start_commit(), "--repo drive worktree");
    Ok(tree)
}

/// Re-spell the operator's paths for the `--repo` drive tree: the artifact
/// file, every declared set member, and `proof_request` become repo-relative
/// (resolved against the tree, like every tool path), and the `--diff` default
/// base (`HEAD`) pins to the drive's start commit, so a fixer `git commit` in
/// the tree cannot hide its own changes.
fn rebase_on_drive_tree(
    tree: &polymorph_delegate::DriveWorktree,
    artifact_file: Option<&std::path::PathBuf>,
    artifact_set: Option<polymorph_review::ArtifactSet>,
    proof_request: Option<&std::path::PathBuf>,
) -> anyhow::Result<(
    Option<std::path::PathBuf>,
    Option<polymorph_review::ArtifactSet>,
    Option<std::path::PathBuf>,
)> {
    let artifact_file = match artifact_file {
        Some(path) => Some(std::path::PathBuf::from(repo_relative(
            tree.repo(),
            &path.to_string_lossy(),
        )?)),
        None => None,
    };
    let artifact_set = match artifact_set {
        Some(mut set) => {
            for raw in &mut set.declared {
                *raw = repo_relative(tree.repo(), raw)?;
            }
            if set.diff_base.as_deref() == Some("HEAD") {
                set.diff_base = Some(tree.start_commit().to_string());
            }
            Some(set)
        }
        None => None,
    };
    let proof_request = match proof_request {
        Some(path) => Some(std::path::PathBuf::from(
            repo_relative(tree.repo(), &path.to_string_lossy())
                .map_err(|e| anyhow::anyhow!("--proof-request {} rejected: {e}", path.display()))?,
        )),
        None => None,
    };
    Ok((artifact_file, artifact_set, proof_request))
}

/// One `--repo` path, repo-relative and canonically confined within `repo`.
/// Relative paths must not escape `repo` via `..` or symlinks (both literal
/// paths and globs are validated); absolute paths must lie inside `repo` (a
/// missing file resolves through its parent). Outside refuses: the drive would
/// read or write the operator's files.
fn repo_relative(repo: &std::path::Path, raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        anyhow::bail!("path must be non-empty");
    }
    if trimmed.contains('\0') {
        anyhow::bail!("path must not contain NUL bytes");
    }
    let path = std::path::Path::new(trimmed);
    let has_glob = trimmed.contains(['*', '?', '[', '{']);
    if !path.is_absolute() && has_glob {
        polymorph_mcp::validate_artifact_entry(repo, trimmed)
            .map_err(|e| anyhow::anyhow!("{raw} is outside --repo {}: {e}", repo.display()))?;
        return Ok(trimmed.to_string());
    }
    let canon_repo = std::fs::canonicalize(repo)
        .map_err(|e| anyhow::anyhow!("cannot canonicalize --repo {}: {e}", repo.display()))?;
    let contained = polymorph_core::path_guard::contain_within(&canon_repo, path).map_err(|e| {
        anyhow::anyhow!(
            "{raw} is outside --repo {}: with --repo, name files inside the repo (relative paths are repo-relative): {e}",
            repo.display()
        )
    })?;
    let rel = contained.strip_prefix(&canon_repo).map_err(|_| {
        anyhow::anyhow!(
            "{raw} is outside --repo {}: with --repo, name files inside the repo (relative paths are repo-relative)",
            repo.display()
        )
    })?;
    Ok(rel.to_string_lossy().replace('\\', "/"))
}

/// The review scope the set flags ask for: `None` without `--artifact-files` and `--diff` (single-
/// file mode, unchanged); else `--artifact-file` first, then each `--artifact-files` value, plus
/// the diff base.
fn live_artifact_set(
    artifact_file: Option<&std::path::Path>,
    artifact_files: &[String],
    diff: Option<&str>,
) -> Option<polymorph_review::ArtifactSet> {
    if artifact_files.is_empty() && diff.is_none() {
        return None;
    }
    let declared = artifact_file
        .map(|p| p.to_string_lossy().into_owned())
        .into_iter()
        .chain(artifact_files.iter().cloned())
        .collect();
    Some(polymorph_review::ArtifactSet {
        declared,
        diff_base: diff.map(str::to_string),
    })
}

/// CREATE seed decision: exactly when the reviewer brief would carry the CREATE note (missing file,
/// empty text) and the operator has not opted out. An existing file, even empty, stays review-
/// first.
fn live_create_seed(
    opted_out: bool,
    workdir: &polymorph_delegate::WorkdirSpec,
    artifact_file: &std::path::Path,
    artifact: &str,
) -> Option<polymorph_review::RoundSeed> {
    if opted_out {
        return None;
    }
    polymorph_review::create_job_seed(workdir, artifact_file, artifact)
}

/// Print one loop board (the `run` dialect, verbatim — shared so `run` and `drive` cannot drift
/// apart). `review_tools`: the tool reviewer's per-call reports, each printed under the round it
/// reviewed.
fn print_loop_report(
    report: &polymorph_review::LoopReport,
    review_tools: &[polymorph_review::ReviewToolReport],
) {
    let reviewed = reviewed_round_reports(report, review_tools);
    for (r, tools) in report.rounds_log.iter().zip(reviewed) {
        println!(
            "round {}: {:?} findings={}{}",
            r.round,
            r.verdict,
            r.findings,
            round_suffix(r)
        );
        for issue in &r.issues {
            println!("  - {issue}");
        }
        for line in tools.map(|t| t.board_lines()).unwrap_or_default() {
            println!("{line}");
        }
    }
    match &report.outcome {
        polymorph_review::Outcome::Passed { rounds } => println!(
            "PASSED in {rounds} round{}",
            if *rounds == 1 { "" } else { "s" }
        ),
        polymorph_review::Outcome::Escalated { reason, rounds } => {
            println!("ESCALATED after {rounds} rounds: {reason:?}")
        }
    }
}

/// The tool reviewer report of each round, in round order: one report per reviewer call, so they
/// pair off with the rounds that called the reviewer (every round but a harness-seeded one), oldest
/// first. `None` for seeded rounds and when reviewer tools are off.
fn reviewed_round_reports<'a>(
    report: &polymorph_review::LoopReport,
    review_tools: &'a [polymorph_review::ReviewToolReport],
) -> Vec<Option<&'a polymorph_review::ReviewToolReport>> {
    let mut calls = review_tools.iter();
    report
        .rounds_log
        .iter()
        .map(|r| {
            if r.synthesized.is_some() {
                None
            } else {
                calls.next()
            }
        })
        .collect()
}

/// Attach each reviewed round's tool report to its `verdict` event as one additive `reviewer_tools`
/// object, so existing consumers keep parsing; nothing changes with reviewer tools off.
fn attach_review_tools(
    events: &mut serde_json::Value,
    report: &polymorph_review::LoopReport,
    review_tools: &[polymorph_review::ReviewToolReport],
) {
    let reviewed = reviewed_round_reports(report, review_tools);
    let verdicts = events
        .as_array_mut()
        .into_iter()
        .flatten()
        .filter(|e| e["type"] == "verdict");
    for (event, tools) in verdicts.zip(reviewed) {
        if let (Some(event), Some(tools)) = (event.as_object_mut(), tools) {
            event.insert("reviewer_tools".to_string(), tools.to_json());
        }
    }
}

/// Board/event marker of a round whose verdict was not a parsed model reply: a harness-seeded round
/// or an Invalid round (says why). Empty for every other round, so their boards and event files
/// stay byte-identical.
fn round_suffix(r: &polymorph_review::RoundRecord) -> String {
    match (r.synthesized, invalid_reason(r)) {
        (Some(kind), _) => format!(
            " (harness-synthesized {} finding; no reviewer call)",
            kind.label()
        ),
        (None, Some(reason)) => format!(" (unparseable reviewer verdict: {reason})"),
        (None, None) => String::new(),
    }
}

/// Bound on an Invalid round's reason on the board and in events.
const MAX_INVALID_REASON_CHARS: usize = 200;

/// An Invalid round's reason as one bounded line (`None` otherwise).
fn invalid_reason(r: &polymorph_review::RoundRecord) -> Option<String> {
    let detail = r
        .invalid
        .as_deref()?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut reason: String = detail.chars().take(MAX_INVALID_REASON_CHARS).collect();
    if detail.chars().count() > MAX_INVALID_REASON_CHARS {
        reason.push('\u{2026}');
    }
    Some(reason)
}

/// Remove the pid worktree parent (empty by now — ignore errors). The bus
/// auto-removes each worktree; this is the parent-dir half.
fn scrub_worktree_parent(wt_parent: &std::path::Path) {
    let _ = std::fs::remove_dir(wt_parent);
}

/// Map a loop report 1:1 onto drive events (LlmResponder precedent —
/// cross-crate composition lives in CLI; manual JSON mapping beside it
/// keeps tui serde-free). Counts must match observed rounds (unit-pinned
/// here).
fn report_to_events(
    report: &polymorph_review::LoopReport,
    max_rounds: u32,
) -> Vec<polymorph_drive::DriveEvent> {
    use polymorph_drive::DriveEvent;
    let mut events = Vec::new();
    for r in &report.rounds_log {
        events.push(DriveEvent::RoundStarted {
            round: r.round as usize,
            max_rounds: max_rounds as usize,
        });
        events.push(DriveEvent::Verdict {
            round: r.round as usize,
            passed: matches!(r.verdict, polymorph_review::RoundVerdict::Pass),
            summary: format!("findings={}{}", r.findings, round_suffix(r)),
            invalid: invalid_reason(r),
            synthesized: r.synthesized.map(|k| k.as_str().to_string()),
        });
        for issue in &r.issues {
            events.push(DriveEvent::Finding {
                location: exports::extract_finding_location(issue).unwrap_or_default(),
                message: issue.clone(),
            });
        }
    }
    match &report.outcome {
        polymorph_review::Outcome::Passed { .. } => events.push(DriveEvent::Finished {
            verdict: "PASSED".into(),
        }),
        polymorph_review::Outcome::Escalated { reason, .. } => events.push(DriveEvent::Halted {
            reason: format!("{reason:?}"),
        }),
    }
    events
}

/// Render events as JSON (the `--events-json` file shape — drive machine
/// seam; the protocol types stay serde-free, mapping lives here).
fn events_json_value(events: &[polymorph_drive::DriveEvent]) -> serde_json::Value {
    use polymorph_drive::DriveEvent;
    serde_json::Value::Array(
        events
            .iter()
            .map(|e| match e {
                DriveEvent::RoundStarted { round, max_rounds } => serde_json::json!({
                    "type": "round_started", "round": round, "max_rounds": max_rounds
                }),
                DriveEvent::Verdict {
                    round,
                    passed,
                    summary,
                    invalid,
                    synthesized,
                } => {
                    let mut v = serde_json::json!({
                        "type": "verdict", "round": round, "passed": passed, "summary": summary
                    });
                    // Additive keys, present only when they apply (an
                    // ordinary verdict event stays byte-identical).
                    if let Some(reason) = invalid {
                        v["invalid"] = serde_json::json!(true);
                        v["parse_error"] = serde_json::json!(reason);
                    }
                    if let Some(kind) = synthesized {
                        v["synthesized"] = serde_json::json!(kind);
                    }
                    v
                }
                DriveEvent::Finding { location, message } => serde_json::json!({
                    "type": "finding", "location": location, "message": message
                }),
                DriveEvent::DiffAvailable { status, stat } => serde_json::json!({
                    "type": "diff", "status": status, "stat": stat
                }),
                DriveEvent::PlanProgress { title, tasks } => serde_json::json!({
                    "type": "plan", "title": title,
                    "tasks": tasks.iter().map(|t| serde_json::json!({
                        "id": t.id, "title": t.title, "status": t.status
                    })).collect::<Vec<_>>()
                }),
                DriveEvent::Budget {
                    rounds_used,
                    rounds_max,
                    tools_used,
                    tools_max,
                    prompt_tokens,
                    completion_tokens,
                    total_tokens,
                    tokens_estimated,
                    estimated_cost_micros,
                    estimated_cost_usd_display,
                    cost_source,
                    by_role,
                } => {
                    let mut obj = serde_json::json!({
                        "type": "budget", "rounds_used": rounds_used,
                        "rounds_max": rounds_max, "tools_used": tools_used,
                        "tools_max": tools_max
                    });
                    if let Some(map) = obj.as_object_mut() {
                        if let Some(v) = prompt_tokens {
                            map.insert("prompt_tokens".into(), serde_json::json!(v));
                        }
                        if let Some(v) = completion_tokens {
                            map.insert("completion_tokens".into(), serde_json::json!(v));
                        }
                        if let Some(v) = total_tokens {
                            map.insert("total_tokens".into(), serde_json::json!(v));
                        }
                        if let Some(v) = tokens_estimated {
                            map.insert("tokens_estimated".into(), serde_json::json!(v));
                        }
                        if let Some(v) = estimated_cost_micros {
                            map.insert("estimated_cost_micros".into(), serde_json::json!(v));
                        }
                        if let Some(v) = estimated_cost_usd_display {
                            map.insert("estimated_cost_usd_display".into(), serde_json::json!(v));
                        }
                        if let Some(v) = cost_source {
                            map.insert("cost_source".into(), serde_json::json!(v));
                        }
                        if !by_role.is_empty() {
                            map.insert("by_role".into(), serde_json::json!(by_role));
                        }
                    }
                    obj
                }
                DriveEvent::ProofRound {
                    round,
                    verdict,
                    class,
                    solver_ms,
                    certificate_digest,
                } => serde_json::json!({
                    "type": "proof_round", "round": round, "verdict": verdict,
                    "class": class, "solver_ms": solver_ms,
                    "certificate_digest": certificate_digest
                }),
                DriveEvent::Proof {
                    verdict,
                    class,
                    certificate_digest,
                    summary,
                    certificate_source_present,
                    trust_tier,
                    backend,
                } => {
                    let mut obj = serde_json::json!({
                        "type": "proof", "verdict": verdict, "class": class,
                        "certificate_digest": certificate_digest, "summary": summary,
                        "certificate_source_present": certificate_source_present
                    });
                    if let Some(map) = obj.as_object_mut() {
                        if let Some(v) = trust_tier {
                            map.insert("trust_tier".into(), serde_json::json!(v));
                        }
                        if let Some(v) = backend {
                            map.insert("backend".into(), serde_json::json!(v));
                        }
                    }
                    obj
                }
                DriveEvent::Halted { reason } => {
                    serde_json::json!({"type": "halted", "reason": reason})
                }
                DriveEvent::Finished { verdict } => {
                    serde_json::json!({"type": "finished", "verdict": verdict})
                }
            })
            .collect(),
    )
}

fn mode_label(mode: polymorph_review::LoopMode) -> &'static str {
    match mode {
        polymorph_review::LoopMode::Act => "act",
        polymorph_review::LoopMode::Plan => "plan",
    }
}

fn open_drive_ledger(parts: &LiveLoopParts) -> anyhow::Result<Option<ledger::LedgerWriter>> {
    let Some(path) = parts.ledger_path.as_deref() else {
        return Ok(None);
    };
    let mut writer = ledger::LedgerWriter::open(path, &parts.run_id)?;
    writer.append_run_header(&parts.run_header)?;
    Ok(Some(writer))
}

fn finalize_drive_interrupted(
    _parts: &LiveLoopParts,
    events_json: Option<&std::path::Path>,
    rollback: Option<&polymorph_review::RollbackReport>,
    ledger_writer: &mut Option<ledger::LedgerWriter>,
) -> anyhow::Result<()> {
    let halted = polymorph_drive::DriveEvent::Halted {
        reason: "interrupted".to_string(),
    };
    let events = vec![halted.clone()];
    if let Some(writer) = ledger_writer.as_mut() {
        writer.append_drive_event(&halted)?;
        writer.append_interrupted("interrupted", rollback.is_some())?;
    }
    if let Some(path) = events_json {
        let mut value = events_json_value(&events);
        if let Some(rb) = rollback {
            attach_rollback(&mut value, rb);
        }
        let mut bytes = serde_json::to_vec_pretty(&value)?;
        bytes.push(b'\n');
        ledger::write_bytes_atomic(path, &bytes, false)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn finalize_drive_completed(
    parts: &LiveLoopParts,
    events_json: Option<&std::path::Path>,
    max_tool_rounds: u32,
    report: &polymorph_review::LoopReport,
    rollback: Option<&polymorph_review::RollbackReport>,
    review_reports: &[polymorph_review::ReviewToolReport],
    ledger_writer: &mut Option<ledger::LedgerWriter>,
    emit_events_count: bool,
) -> anyhow::Result<()> {
    let mut events = report_to_events(report, parts.loop_cfg.max_iterations);
    let proof_receipt = parts.proof.as_deref().and_then(|gate| {
        let hist = gate.history();
        events.extend(proof_events(&hist, gate.certificate_source_present()));
        hist.last().map(|last| ledger::ProofReceipt {
            verdict: last.verdict.clone(),
            trust_tier: last.trust_tier.clone(),
            backend: last.backend.clone(),
            certificate_digest: last.certificate_digest.clone(),
        })
    });
    let tools_used = parts
        .executor
        .tool_outcomes
        .lock()
        .map(|l| l.len())
        .unwrap_or(0);
    let (cost_micros, cost_display, resolved_source) = resolve_role_usage_cost(
        &report.by_role,
        report.usage,
        &parts.role_pricing,
        parts.pricing.as_ref(),
        parts.cost_source,
    );
    let mut budget_ev = report.budget_event(
        parts.loop_cfg.max_iterations as usize,
        tools_used,
        max_tool_rounds as usize,
        parts.pricing.as_ref(),
        parts.cost_source,
    );
    if let polymorph_drive::DriveEvent::Budget {
        estimated_cost_micros,
        estimated_cost_usd_display,
        cost_source,
        ..
    } = &mut budget_ev
    {
        *estimated_cost_micros = cost_micros;
        *estimated_cost_usd_display = cost_display.clone();
        *cost_source = resolved_source;
    }
    events.push(budget_ev);

    let extra_paths: Vec<std::path::PathBuf> = parts
        .executor
        .peripherals
        .as_ref()
        .map(|p| {
            p.paths()
                .into_iter()
                .map(std::path::PathBuf::from)
                .collect()
        })
        .unwrap_or_default();
    let artifacts = build_artifact_pairs(&parts.workdir_path, &parts.pre_digests, &extra_paths);
    let mut usage_summary = report.usage_receipt_summary(parts.pricing.as_ref(), parts.cost_source);
    usage_summary.estimated_cost_micros = cost_micros;
    usage_summary.estimated_cost_usd_display = cost_display;
    usage_summary.cost_source = resolved_source;
    let (verdict_str, reason_opt) = match &report.outcome {
        polymorph_review::Outcome::Passed { .. } => ("passed".to_string(), None),
        polymorph_review::Outcome::Escalated { reason, .. } => {
            ("halted".to_string(), Some(format!("{reason:?}")))
        }
    };
    let rollback_outcome = rollback.map(|r| r.summary_lines().join("; "));
    let ledger_head_hash = if let Some(writer) = ledger_writer.as_mut() {
        for ev in &events {
            writer.append_drive_event(ev)?;
        }
        let terminal = writer.append_terminal(&ledger::TerminalLedgerInfo {
            verdict: verdict_str.clone(),
            reason: reason_opt.clone(),
            artifacts: artifacts.clone(),
            usage: usage_summary.usage,
            estimated_cost_micros: usage_summary.estimated_cost_micros,
            estimated_cost_usd_display: usage_summary.estimated_cost_usd_display.clone(),
            cost_source: usage_summary.cost_source,
            rollback_executed: rollback.is_some(),
            rollback_outcome,
        })?;
        Some(terminal.event_hash)
    } else {
        None
    };

    if let Some(path) = events_json {
        let mut value = events_json_value(&events);
        attach_review_tools(&mut value, report, review_reports);
        if let Some(rb) = rollback {
            attach_rollback(&mut value, rb);
        }
        let mut bytes = serde_json::to_vec_pretty(&value)?;
        bytes.push(b'\n');
        ledger::write_bytes_atomic(path, &bytes, false)?;
    }

    let lsp_errors = parts
        .lsp_gate
        .as_ref()
        .map(|g| g.pending().len())
        .unwrap_or(0);
    let needs_receipt = parts.receipt_out.is_some() || parts.attest_out.is_some();
    let receipt = needs_receipt.then(|| ledger::ReceiptV1 {
        schema_version: ledger::RECEIPT_SCHEMA_VERSION.to_string(),
        run_id: parts.run_id.clone(),
        timestamp_utc: ledger::now_utc_rfc3339(),
        polymorph_version: env!("CARGO_PKG_VERSION").to_string(),
        repo_head_sha: parts.run_header.git_head_sha.clone(),
        goal_sha256: parts.goal_sha256.clone(),
        artifacts,
        verdict: verdict_str,
        rounds_used: report.rounds_log.len(),
        verify_cmds: parts.verify_cmds.clone(),
        lsp_errors,
        proof: proof_receipt,
        rollback_executed: rollback.is_some(),
        usage: usage_summary.usage,
        estimated_cost_micros: usage_summary.estimated_cost_micros,
        estimated_cost_usd_display: usage_summary.estimated_cost_usd_display,
        cost_source: usage_summary.cost_source,
        models_used: parts.models_used.clone(),
        ledger_head_hash,
    });
    if let (Some(path), Some(rcpt)) = (parts.receipt_out.as_deref(), receipt.as_ref()) {
        ledger::write_receipt_atomic(path, rcpt)?;
    }
    if let Some(path) = parts.sarif_out.as_deref() {
        let mut extra_findings: Vec<exports::SarifFinding> = Vec::new();
        if let Some(lsp_gate) = parts.lsp_gate.as_ref() {
            for f in lsp_gate.pending() {
                extra_findings.push(exports::SarifFinding {
                    rule_id: "polymorph/lsp-error".to_string(),
                    severity: "error".to_string(),
                    message: f.issue,
                    file: (!f.file.is_empty()).then_some(f.file),
                    start_line: f.line,
                });
            }
        }
        let sarif = exports::build_sarif_v210(&events, &extra_findings);
        exports::write_sarif_atomic(path, &sarif)?;
    }
    if let (Some(path), Some(rcpt)) = (parts.attest_out.as_deref(), receipt.as_ref()) {
        let (envelope, signed) =
            exports::build_dsse_attestation(rcpt, parts.signing_key.as_deref())?;
        exports::write_dsse_atomic(path, &envelope)?;
        if !signed {
            eprintln!(
                "warning: UNSIGNED attestation written to {} (configure --signing-key or POLYMORPH_LEDGER_SIGNING_KEY to sign)",
                path.display()
            );
        }
    }

    if emit_events_count {
        match &report.outcome {
            polymorph_review::Outcome::Passed { rounds } => println!(
                "DRIVE PASSED in {rounds} round{} ({} events)",
                if *rounds == 1 { "" } else { "s" },
                events.len()
            ),
            polymorph_review::Outcome::Escalated { reason, rounds } => println!(
                "DRIVE HALTED after {rounds} rounds: {reason:?} ({}, {} events)",
                if rollback.is_some() {
                    "tree rolled back"
                } else if parts.drive_tree.is_some() {
                    "--repo worktree discarded"
                } else {
                    "tree kept"
                },
                events.len()
            ),
        }
    }
    Ok(())
}

fn acquire_drive_lock_and_check_journal(
    lock_root: &std::path::Path,
    lock_held_by_parent: bool,
) -> anyhow::Result<Option<polymorph_core::repo_lock::RepoLock>> {
    let repo_lock = if lock_held_by_parent {
        None
    } else {
        match polymorph_core::repo_lock::RepoLock::acquire(lock_root) {
            Ok(lock) => Some(lock),
            Err(polymorph_core::repo_lock::RepoLockError::Busy { path }) => {
                return Err(CliExit::new(
                    CliExit::DRIVE_LOCK_BUSY,
                    format!(
                        "drive lock is busy at {} (another drive is already running for this repository)",
                        path.display()
                    ),
                )
                .into());
            }
            Err(e) => return Err(e.into()),
        }
    };
    if polymorph_review::restore::has_active_journal(lock_root)? {
        return Err(CliExit::new(
            CliExit::ROLLBACK_JOURNAL_PRESENT,
            format!(
                "unrecovered rollback journal found under {}/{}; run `polymorph rollback recover` or `polymorph rollback discard` before starting a new drive",
                lock_root.display(),
                polymorph_review::restore::ACTIVE_ROLLBACK_REL_DIR
            ),
        )
        .into());
    }
    Ok(repo_lock)
}

async fn run_review_live(
    mut args: Box<ReviewRunArgs>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    apply_drive_spec_file(&mut args)?;
    let _repo_lock = if args.tools {
        let lock_root = match &args.repo {
            Some(repo) => repo.clone(),
            None => std::env::current_dir()?,
        };
        acquire_drive_lock_and_check_journal(&lock_root, args.lock_held_by_parent)?
    } else {
        None
    };
    let max_tool_rounds = args.max_tool_rounds;
    let mut parts = prepare_live_loop_with_context(
        &args,
        overrides,
        trust_opts,
        cli_offline,
        LoopEntry::default(),
    )
    .await?;
    let mut ledger_writer = open_drive_ledger(&parts)?;
    let cancel = tokio_util::sync::CancellationToken::new();
    match parts.run_guarded_cancellable(true, &cancel).await {
        DriveRunOutcome::Interrupted { rollback } => {
            finalize_drive_interrupted(&parts, None, rollback.as_ref(), &mut ledger_writer)?;
            parts.finish();
            Err(CliExit::new(CliExit::INTERRUPTED, "interrupted (Ctrl-C)").into())
        }
        DriveRunOutcome::Completed { report, rollback } => {
            let review_reports = parts.review_reports();
            print_loop_report(&report, &review_reports);
            print_rollback(rollback.as_ref());
            finalize_drive_completed(
                &parts,
                None,
                max_tool_rounds,
                &report,
                rollback.as_ref(),
                &review_reports,
                &mut ledger_writer,
                false,
            )?;
            parts.finish();
            Ok(())
        }
    }
}

/// Rollback summary lines on the board.
fn print_rollback(rollback: Option<&polymorph_review::RollbackReport>) {
    for line in rollback.map(|r| r.summary_lines()).unwrap_or_default() {
        println!("{line}");
    }
}

/// Attach the rollback report to the terminal `halted` event: one additive `rollback` key, so
/// existing consumers keep parsing.
fn attach_rollback(events: &mut serde_json::Value, rollback: &polymorph_review::RollbackReport) {
    let halted = events.as_array_mut().and_then(|evs| {
        evs.iter_mut()
            .rev()
            .find(|e| e["type"] == "halted")
            .and_then(|e| e.as_object_mut())
    });
    if let Some(halted) = halted {
        halted.insert("rollback".to_string(), rollback.to_json());
    }
}

/// The proof gate's ledger rows, computed at drive end (after any rollback):
/// one `proof_round` per gate invocation, then the final `proof` verdict.
/// `source_present` is the gate's re-read of the last certificate's sources.
fn proof_events(
    history: &[polymorph_review::ProofSummary],
    source_present: Option<bool>,
) -> Vec<polymorph_drive::DriveEvent> {
    let mut events: Vec<polymorph_drive::DriveEvent> = history
        .iter()
        .enumerate()
        .map(|(i, s)| polymorph_drive::DriveEvent::ProofRound {
            round: i + 1,
            verdict: s.verdict.clone(),
            class: s.class.clone(),
            solver_ms: s.solver_ms,
            certificate_digest: s.certificate_digest.clone(),
        })
        .collect();
    if let Some(last) = history.last() {
        events.push(polymorph_drive::DriveEvent::Proof {
            verdict: last.verdict.clone(),
            class: last.class.clone(),
            certificate_digest: last.certificate_digest.clone(),
            summary: last.summary.clone(),
            certificate_source_present: source_present,
            trust_tier: (!last.trust_tier.is_empty()).then(|| last.trust_tier.clone()),
            backend: (!last.backend.is_empty()).then(|| last.backend.clone()),
        });
    }
    events
}

/// `review drive`: goal-as-text in (no ingestion — softened charter),
/// `DriveEvent` vec JSON out (drive machine seam), human board on stdout.
/// DAG pre-pass and merge-back are not implemented.
#[cfg(test)]
async fn run_review_drive(
    args: Box<ReviewRunArgs>,
    events_json: Option<std::path::PathBuf>,
    overrides: &polymorph_core::config::CliOverrides,
) -> anyhow::Result<()> {
    run_review_drive_with_context(
        args,
        events_json,
        overrides,
        &polymorph_core::config::TrustOptions::default(),
        false,
        None,
    )
    .await
}

async fn run_review_drive_with_context(
    args: Box<ReviewRunArgs>,
    events_json: Option<std::path::PathBuf>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
    external_cancel: Option<tokio_util::sync::CancellationToken>,
) -> anyhow::Result<()> {
    let config_paths = polymorph_core::config::ConfigPaths::default_for_cwd();
    run_review_drive_with_config_paths(
        args,
        events_json,
        overrides,
        trust_opts,
        cli_offline,
        external_cancel,
        &config_paths,
    )
    .await
}

async fn run_review_drive_with_config_paths(
    mut args: Box<ReviewRunArgs>,
    events_json: Option<std::path::PathBuf>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
    external_cancel: Option<tokio_util::sync::CancellationToken>,
    config_paths: &polymorph_core::config::ConfigPaths,
) -> anyhow::Result<()> {
    apply_drive_spec_file(&mut args)?;
    let lock_root = match &args.repo {
        Some(repo) => repo.clone(),
        None => std::env::current_dir()?,
    };
    let _repo_lock = acquire_drive_lock_and_check_journal(&lock_root, args.lock_held_by_parent)?;
    let max_tool_rounds = args.max_tool_rounds;
    let entry = LoopEntry {
        drive: true,
        events_json: events_json.as_deref(),
    };
    let mut parts = prepare_live_loop_with_config_paths(
        &args,
        overrides,
        trust_opts,
        cli_offline,
        entry,
        config_paths,
    )
    .await?;
    let mut ledger_writer = open_drive_ledger(&parts)?;
    let is_cli = external_cancel.is_none();
    let cancel = external_cancel.unwrap_or_default();
    let outcome = parts.run_guarded_cancellable(is_cli, &cancel).await;
    match outcome {
        DriveRunOutcome::Interrupted { rollback } => {
            finalize_drive_interrupted(
                &parts,
                events_json.as_deref(),
                rollback.as_ref(),
                &mut ledger_writer,
            )?;
            parts.finish();
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            Err(CliExit::new(CliExit::INTERRUPTED, "interrupted (Ctrl-C)").into())
        }
        DriveRunOutcome::Completed { report, rollback } => {
            let review_reports = parts.review_reports();
            print_loop_report(&report, &review_reports);
            print_rollback(rollback.as_ref());
            finalize_drive_completed(
                &parts,
                events_json.as_deref(),
                max_tool_rounds,
                &report,
                rollback.as_ref(),
                &review_reports,
                &mut ledger_writer,
                true,
            )?;
            parts.finish();
            // Explicit flush: guarantees console output lands even if a downstream
            // drop misbehaves. No std::process::exit: propagate via Result so
            // async destructors, Tokio shutdown, and log-guard flush all run.
            use std::io::Write;
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            match &report.outcome {
                polymorph_review::Outcome::Passed { .. } => Ok(()),
                polymorph_review::Outcome::Escalated { reason, rounds } => {
                    anyhow::bail!("DRIVE HALTED after {rounds} rounds: {reason:?}")
                }
            }
        }
    }
}

/// `review eval-ab`: the SAME seeded case through two live reviewer arms. Arm A reviews on
/// `review_model_a`, arm B on `review_model_b`. Both fixers share the mode executor chain text-only
/// — the reviewer model is the isolated variable. One process, one bus, one shared fallback state
/// (cooldowns shared, same as `run`). InPlace workdir only (no `--repo`: worktree isolation is
/// orthogonal to the reviewer-model question). Spend guard: `--max-rounds`
/// caps EACH arm (worst case 2 × max_rounds rounds × 2 turns; default 2 bounds a probe to 8 turns).
#[allow(clippy::too_many_arguments)]
async fn run_review_eval_ab(
    goal: String,
    artifact_file: std::path::PathBuf,
    criteria: String,
    mode: String,
    scope: Option<String>,
    review_pack: std::path::PathBuf,
    exec_pack: std::path::PathBuf,
    plan_pack: std::path::PathBuf,
    review_model_a: String,
    review_model_b: String,
    max_rounds: u32,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    use polymorph_review::{BusExecutor, BusReviewer, FixTurnRunner, LlmTarget, ReviewTurnRunner};
    use std::sync::Arc;
    let mode = polymorph_review::LoopMode::parse(&mode)
        .ok_or_else(|| anyhow::anyhow!("unknown mode {mode:?} (plan|act)"))?;
    let artifact = match std::fs::read_to_string(&artifact_file) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => anyhow::bail!("cannot read {}: {e}", artifact_file.display()),
    };
    let review_system = polymorph_review::load_pack(&review_pack)?;
    let exec_pack_path = match mode {
        polymorph_review::LoopMode::Act => &exec_pack,
        polymorph_review::LoopMode::Plan => &plan_pack,
    };
    let exec_system = polymorph_review::load_pack(exec_pack_path)?;
    let (loaded_cfg, effective_offline) =
        load_cwd_config_layered(overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config;
    let llm_client = new_llm_client(effective_offline)?;
    // Per-arm reviewer chains: clone the configured roles, override ONLY
    // the review key (executors keep the configured mode chain on the base
    // router — the reviewer model is the isolated variable). Qualification
    // first, so bare names ride claiming entries exactly like `exec`.
    let spec_a = polymorph_core::config::qualify_model(&cfg.providers, &review_model_a);
    let spec_b = polymorph_core::config::qualify_model(&cfg.providers, &review_model_b);
    let mut roles_a = cfg.roles.clone();
    roles_a.insert("review".to_string(), vec![spec_a.clone()]);
    let mut roles_b = cfg.roles.clone();
    roles_b.insert("review".to_string(), vec![spec_b.clone()]);
    let router_base = polymorph_llm::RoleRouter::from_config(&cfg);
    let router_a = polymorph_llm::RoleRouter::with_pins(roles_a, cfg.pins.clone());
    let router_b = polymorph_llm::RoleRouter::with_pins(roles_b, cfg.pins.clone());
    let state = std::sync::Arc::new(tokio::sync::Mutex::new(polymorph_llm::FallbackState::new(
        std::time::Duration::from_secs(300),
    )));
    let bus = std::sync::Arc::new(polymorph_delegate::Bus::flat());
    let workdir = polymorph_delegate::WorkdirSpec::InPlace(std::env::current_dir()?);
    let reviewer_a = BusReviewer {
        bus: bus.clone(),
        runner: Arc::new(ReviewTurnRunner {
            client: llm_client.clone(),
            target: LlmTarget::Managed {
                router: router_a,
                providers: cfg.providers.clone(),
                state: state.clone(),
                role: polymorph_core::Role::Review,
                scope: scope.clone(),
            },
            system: review_system.clone(),
            pinned: Default::default(),
        }),
        workdir: workdir.clone(),
        artifact_path: Some(artifact_file.clone()),
    };
    let reviewer_b = BusReviewer {
        bus: bus.clone(),
        runner: Arc::new(ReviewTurnRunner {
            client: llm_client.clone(),
            target: LlmTarget::Managed {
                router: router_b,
                providers: cfg.providers.clone(),
                state: state.clone(),
                role: polymorph_core::Role::Review,
                scope: scope.clone(),
            },
            system: review_system,
            pinned: Default::default(),
        }),
        workdir: workdir.clone(),
        artifact_path: Some(artifact_file.clone()),
    };
    // Text-only fixers on the CONFIGURED mode chain (shared): unchanged
    // behavior, still the right default when the reviewer is the variable.
    let mk_fixer = |router: polymorph_llm::RoleRouter| {
        Arc::new(FixTurnRunner {
            client: llm_client.clone(),
            target: LlmTarget::Managed {
                router,
                providers: cfg.providers.clone(),
                state: state.clone(),
                role: mode.executor_role(),
                scope: scope.clone(),
            },
            system: exec_system.clone(),
            pinned: Default::default(),
        })
    };
    let executor_a = BusExecutor {
        bus: bus.clone(),
        runner: mk_fixer(router_base.clone()),
        workdir: workdir.clone(),
        tools: Vec::new(),
        tool_outcomes: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        merge: None,
        // Eval-ab boards stay comparable — stays None.
        artifact_path: None,
        peripherals: None,
        artifact_set: None,
    };
    let executor_b = BusExecutor {
        bus,
        runner: mk_fixer(router_base),
        workdir,
        tools: Vec::new(),
        tool_outcomes: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        merge: None,
        // Eval-ab boards stay comparable — stays None.
        artifact_path: None,
        peripherals: None,
        artifact_set: None,
    };
    let loop_cfg = polymorph_core::LoopConfig {
        max_iterations: max_rounds,
        ..Default::default()
    };
    let case = polymorph_review::AbCase::new("eval-ab", &goal, &criteria, &artifact);
    let rep = polymorph_review::run_ab_pair(
        &loop_cfg,
        &case,
        mode,
        &format!("A:{spec_a}"),
        &reviewer_a,
        &executor_a,
        &format!("B:{spec_b}"),
        &reviewer_b,
        &executor_b,
    )
    .await;
    for (arm, r) in [("A", &rep.arm_a), ("B", &rep.arm_b)] {
        println!(
            "arm {arm} ({}): turns={} invalid={} findings_seen={} passed={} {:?}",
            r.arm, r.turns, r.invalid_rounds, r.findings_seen, r.passed, r.report.outcome,
        );
        for rd in &r.report.rounds_log {
            println!(
                "  arm {arm} round {}: {:?} findings={}",
                rd.round, rd.verdict, rd.findings
            );
            for issue in &rd.issues {
                println!("    - {issue}");
            }
        }
    }
    println!("delta_rounds (B-A): {}", rep.delta_rounds);
    Ok(())
}

/// `eval run`: one live model turn scored against an expected end state. Reads `--input`, mints its
/// tag over normalized text (the same convention the scorer verifies), renders the prompt, runs
/// ONE turn on `--model` (qualified + injected, no fallback), scores with the scorer in a pid-
/// scoped case dir (auto-removed), prints the outcome, and optionally records JSON for CI replay.
/// Needs provider auth like `exec --model`. No Ctrl-C wiring (review-live precedent for short
/// bounded calls — stated, not hidden).
#[allow(clippy::too_many_arguments)]
async fn run_eval_live(
    instruction: String,
    input: std::path::PathBuf,
    expected: std::path::PathBuf,
    model: String,
    system_pack: std::path::PathBuf,
    format_raw: String,
    record: Option<std::path::PathBuf>,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    use polymorph_tools::hashline::{apply::normalize, SnapshotStore};
    // Bogus `--format` bails before any IO/scorer/LLM work
    // (fail-fast: constraint faults create nothing).
    let format =
        polymorph_tools::EvalFormat::parse(&format_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
    let system_pack = resolve_system_pack(format, &system_pack);
    let input_text = std::fs::read_to_string(&input)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", input.display()))?;
    let expected_text = std::fs::read_to_string(&expected)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", expected.display()))?;
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "case.txt".to_string());
    // Arm-specific prompt: tagged hashline workspace vs untagged
    // str_replace workspace (tags would leak hashline concepts).
    let prompt = match format {
        polymorph_tools::EvalFormat::Hashline => {
            let norm = normalize(input_text.as_bytes());
            let mut store = SnapshotStore::new();
            let tag = store.mint(std::path::Path::new(&name), &norm.text);
            polymorph_tools::render_eval_prompt(
                &[(name.clone(), input_text.clone(), tag)],
                &instruction,
            )
        }
        polymorph_tools::EvalFormat::StrReplace => {
            polymorph_tools::render_str_prompt(&[(name.clone(), input_text.clone())], &instruction)
        }
    };
    let system = polymorph_review::load_pack(&system_pack)?;
    let (loaded_cfg, effective_offline) =
        load_cwd_config_layered(overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config;
    let client = new_llm_client(effective_offline)?;
    let mut state = polymorph_llm::FallbackState::new(std::time::Duration::from_secs(300));
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut sink = String::new();
    let outcome = client
        .stream_chat_single(
            &cfg.providers,
            &mut state,
            &model,
            &system,
            &prompt,
            &cancel,
            &mut sink,
        )
        .await?;
    let case = polymorph_tools::EvalCase {
        id: name.clone(),
        files: vec![(name.clone(), input_text.clone())],
        expected: vec![(name.clone(), expected_text.clone())],
        model_output: outcome.text.clone(),
    };
    // Pid-scoped case dir (run_review_live precedent); the guard removes it
    // on EVERY exit (same strand class the sweep guard covers).
    let case_dir = std::env::temp_dir().join(format!("polymorph-eval-{}", std::process::id()));
    std::fs::create_dir_all(&case_dir)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", case_dir.display()))?;
    let _guard = RemoveOnDrop(case_dir.clone());
    let report = match format {
        polymorph_tools::EvalFormat::Hashline => polymorph_tools::score_case(&case, &case_dir),
        polymorph_tools::EvalFormat::StrReplace => {
            polymorph_tools::score_str_case(&case, &case_dir)
        }
    };
    let head: String = outcome.text.chars().take(300).collect();
    println!("model output (head): {head}");
    println!("score: {:?}", report.outcome);
    let board = polymorph_tools::Scoreboard {
        reports: vec![report.clone()],
    };
    match polymorph_tools::gate(&board, 1.0) {
        Ok(()) => println!("GATE: green"),
        Err(e) => println!("GATE: red ({e})"),
    }
    if let Some(dir) = record {
        std::fs::create_dir_all(&dir)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
        let rec = recording_json(
            &case.id,
            &model,
            &instruction,
            &[(name.clone(), input_text.clone())],
            &[(name.clone(), expected_text.clone())],
            &outcome.text,
            &format!("{:?}", report.outcome),
            1,
            format,
        );
        let dest = dir.join(format!("{name}.eval.json"));
        std::fs::write(&dest, serde_json::to_string_pretty(&rec).unwrap())
            .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", dest.display()))?;
        println!("recorded: {}", dest.display());
    }
    Ok(())
}

/// Re-score `eval run --record` JSONs offline and gate the board. `path` is one recording or a dir
/// of sorted `*.eval.json`; every case scores in its own tempdir (auto-removed). Prints per-id
/// outcomes plus the GATE line and bails on red (`review check` precedent — a CI gate that prints
/// red but exits 0 gates nothing). Corrupt recordings bail naming the file + field (loader
/// precedent: operator error, never a model score).
fn run_eval_check(path: std::path::PathBuf, min_rate: f64) -> anyhow::Result<()> {
    run_eval_check_in(path, min_rate, &std::env::temp_dir())
}

/// `run_eval_check` with the scratch parent created under `temp_root`.
fn run_eval_check_in(
    path: std::path::PathBuf,
    min_rate: f64,
    temp_root: &std::path::Path,
) -> anyhow::Result<()> {
    let mut files: Vec<std::path::PathBuf> = if path.is_dir() {
        let found: Vec<std::path::PathBuf> = std::fs::read_dir(&path)
            .map_err(|e| anyhow::anyhow!("cannot list {}: {e}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".eval.json"))
            })
            .collect();
        found
    } else if path.is_file() {
        vec![path]
    } else {
        anyhow::bail!("cannot read {}: no such file or directory", path.display());
    };
    // Single-file check skips the extension filter above (the operator named
    // it); dir scans stay `*.eval.json`-only so stray files never score.
    files.sort();
    // Pid- + sequence-scoped parent (run_eval_live precedent — tempfile stays dev-only); one subdir
    // per recording, whole parent auto-removed at the end. The sequence suffix keeps concurrent in-
    // process runs (tests) off each other's tempdirs — pid alone collides across threads of one
    // process.
    static CHECK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = CHECK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let parent = temp_root.join(format!("polymorph-eval-check-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&parent)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    // Score inside a closure so EVERY exit (loader bail included) runs past
    // the parent removal below — a corrupt recording must not strand temp.
    let scored = (|| -> anyhow::Result<polymorph_tools::Scoreboard> {
        let mut board = polymorph_tools::Scoreboard::default();
        for file in &files {
            let text = std::fs::read_to_string(file)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", file.display()))?;
            // Per-record arm dispatch: each recording declares its scorer via the `format` stamp
            // (absent = hashline, so every legacy recording replays unchanged). Scoring under the
            // non-stamped arm would forge data — the loader refuses unknown stamps naming the
            // value.
            let (case, format) = polymorph_tools::load_recording_with_format(&text)
                .map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            let stem = file
                .file_stem()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "case".to_string());
            let dir = parent.join(stem);
            std::fs::create_dir_all(&dir)
                .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
            let report = match format {
                polymorph_tools::EvalFormat::Hashline => polymorph_tools::score_case(&case, &dir),
                polymorph_tools::EvalFormat::StrReplace => {
                    polymorph_tools::score_str_case(&case, &dir)
                }
            };
            println!("{} [{}]: {:?}", report.id, format, report.outcome);
            board.reports.push(report);
        }
        Ok(board)
    })();
    let _ = std::fs::remove_dir_all(&parent);
    let board = scored?;
    println!("score: {}/{} passed", board.passed(), board.total());
    match polymorph_tools::gate(&board, min_rate) {
        Ok(()) => {
            println!("GATE: green");
            Ok(())
        }
        Err(e) => {
            println!("GATE: red ({e})");
            anyhow::bail!("{e}");
        }
    }
}

/// Default system packs per eval format arm: `--format` selects the default unless `--system-pack`
/// is explicitly overridden (resolved by `resolve_system_pack` — an explicit non-default path
/// always wins).
const DEFAULT_HASHLINE_PACK: &str = "prompts/glm/glm-5.3/edit.md";
const DEFAULT_STR_PACK: &str = "prompts/glm/glm-5.3/str_replace.md";

/// Resolve the system-pack path for an eval invocation: the str-replace
/// default applies when the caller left the clap default (hashline pack)
/// untouched and asked for `--format str-replace`. Pure for tests.
fn resolve_system_pack(
    format: polymorph_tools::EvalFormat,
    system_pack: &std::path::Path,
) -> std::path::PathBuf {
    use polymorph_tools::EvalFormat;
    match format {
        EvalFormat::StrReplace if system_pack == std::path::Path::new(DEFAULT_HASHLINE_PACK) => {
            std::path::PathBuf::from(DEFAULT_STR_PACK)
        }
        _ => system_pack.to_path_buf(),
    }
}

/// One recording's worth of fields (v2 shape: `files` + `expected` as `{name, content}`
/// arrays — multi-file, absence, and rename all expressible; the loader still reads legacy string
/// shapes). `attempts` is provenance like `outcome` (the scorer re-derives, the loader ignores it —
/// pinned by test). `format` stamps the scoring arm; `check` dispatches per record through
/// `load_recording_with_format`. Shared by `run` (single-element arrays, 1 attempt) and `sweep` so
/// `check` replays both with zero cases.
#[allow(clippy::too_many_arguments)]
fn recording_json(
    id: &str,
    model: &str,
    instruction: &str,
    files: &[(String, String)],
    expected: &[(String, String)],
    output: &str,
    outcome: &str,
    attempts: u32,
    format: polymorph_tools::EvalFormat,
) -> serde_json::Value {
    let pair = |(n, c): &(String, String)| serde_json::json!({"name": n, "content": c});
    serde_json::json!({
        "id": id,
        "model": model,
        "instruction": instruction,
        "files": files.iter().map(pair).collect::<Vec<_>>(),
        "expected": expected.iter().map(pair).collect::<Vec<_>>(),
        "output": output,
        "outcome": outcome,
        "attempts": attempts,
        "format": format.as_str(),
    })
}

/// Retry feedback for one scored attempt: `None` stops (Pass — terminal success); `Some(text)`
/// retries with the text appended to the next attempt's prompt. Non-leakage by construction:
/// Extract/Apply displays name faults/paths (never expected bytes — verified against every
/// `HashlineError`/`ExtractError` variant), and Mismatch feedback is a CONSTANT (the verdict names
/// the file on the board line already; the diff itself never reaches the model).
fn retry_feedback(outcome: &polymorph_tools::CaseOutcome) -> Option<String> {
    use polymorph_tools::CaseOutcome;
    match outcome {
        CaseOutcome::Pass => None,
        CaseOutcome::Mismatch(_) => Some(
            "Your previous patch applied but the result did not match the task. \
             Re-read the task and emit ONE corrected hashline patch per the system prompt."
                .to_string(),
        ),
        CaseOutcome::ExtractFail(fault) | CaseOutcome::ApplyFail(fault) => Some(format!(
            "Your previous output failed ({fault}). \
             Emit ONE hashline patch per the system prompt."
        )),
    }
}

/// Retry feedback for the str_replace arm: the SAME shape as `retry_feedback` (attempt parity,
/// design rule 3) with the arm's nouns. Same non-leakage contract: fault text verbatim, mismatch
/// constant.
fn retry_feedback_str(outcome: &polymorph_tools::CaseOutcome) -> Option<String> {
    use polymorph_tools::CaseOutcome;
    match outcome {
        CaseOutcome::Pass => None,
        CaseOutcome::Mismatch(_) => Some(
            "Your previous patch applied but the result did not match the task. \
             Re-read the task and emit ONE corrected str_replace patch per the system prompt."
                .to_string(),
        ),
        CaseOutcome::ExtractFail(fault) | CaseOutcome::ApplyFail(fault) => Some(format!(
            "Your previous output failed ({fault}). \
             Emit ONE str_replace patch per the system prompt."
        )),
    }
}

/// One parsed edit-corpus task. `files`/`expected` sorted by name; `expect_error` carries the
/// rejection variant when the corpus declares one (those tasks skip — byte-compare cannot score a
/// rejection, and a live turn mints live tags so it could never reproduce the stale/corrupt setup
/// anyway).
#[derive(Debug, Clone)]
struct SweepTask {
    id: String,
    description: String,
    instruction: Option<String>,
    files: Vec<(String, String)>,
    expected: Vec<(String, String)>,
    expect_error: Option<String>,
}

/// Parse the edit-corpus TOML into tasks (pure over text so fixtures prove the
/// skip classes; the live test parses the committed corpus). Table shapes
/// mirror the edit-corpus driver; unknown shapes bail naming
/// the task (operator error, never a score).
fn parse_sweep_corpus(toml_text: &str) -> Result<Vec<SweepTask>, String> {
    let doc: toml::Value =
        toml::from_str(toml_text).map_err(|e| format!("corpus: invalid TOML: {e}"))?;
    let tasks = doc
        .get("task")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| "corpus: no [[task]] array".to_string())?;
    let mut out = Vec::new();
    for t in tasks {
        let id = t
            .get("id")
            .and_then(toml::Value::as_str)
            .ok_or_else(|| "corpus: task missing `id`".to_string())?
            .to_string();
        let field = |name: &str| {
            t.get(name)
                .and_then(toml::Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("corpus: task {id:?} missing `{name}`"))
        };
        let description = field("description")?;
        let files_table = t
            .get("files")
            .and_then(toml::Value::as_table)
            .ok_or_else(|| format!("corpus: task {id:?} missing `[task.files]`"))?;
        let mut files: Vec<(String, String)> = files_table
            .iter()
            .map(|(k, v)| {
                v.as_str()
                    .map(|s| (k.clone(), s.to_string()))
                    .ok_or_else(|| format!("corpus: task {id:?} file {k:?} not a string"))
            })
            .collect::<Result<_, _>>()?;
        files.sort();
        let expect = t
            .get("expect")
            .and_then(toml::Value::as_table)
            .ok_or_else(|| format!("corpus: task {id:?} missing `[task.expect]`"))?;
        let expect_error = expect
            .get("error")
            .and_then(toml::Value::as_str)
            .map(str::to_string);
        let mut expected = Vec::new();
        if let Some(want) = expect.get("files").and_then(toml::Value::as_table) {
            for (k, v) in want {
                expected.push((
                    k.clone(),
                    v.as_str().map(str::to_string).ok_or_else(|| {
                        format!("corpus: task {id:?} expect file {k:?} not a string")
                    })?,
                ));
            }
            expected.sort();
        }
        out.push(SweepTask {
            id,
            description,
            instruction: t
                .get("instruction")
                .and_then(toml::Value::as_str)
                .map(str::to_string),
            files,
            expected,
            expect_error,
        });
    }
    Ok(out)
}

/// One sweepable case: workspace files + expected end state as (name,
/// content) vecs (v2 recording shape — multi-file, absence, and rename
/// all expressible; only rejection tasks stay out).
#[derive(Debug, Clone)]
struct SweepCase {
    id: String,
    instruction: String,
    files: Vec<(String, String)>,
    expected: Vec<(String, String)>,
}

/// Split tasks into scorable cases + NAMED skips (nothing narrows silently: every skip prints with
/// its class at runtime). Only rejection tasks skip — byte-compare cannot score a rejection, and a
/// live turn mints live tags so it could never reproduce the stale setup. Under the str_replace arm
/// two more shapes skip NAMED: whole-file deletion (empty `expected`) and rename/create (file-name
/// sets differ) — substitution has no form for either, so forcing them would measure the contract
/// gap, not the format.
fn sweep_plan(
    tasks: Vec<SweepTask>,
    format: polymorph_tools::EvalFormat,
) -> (Vec<SweepCase>, Vec<String>) {
    let mut cases = Vec::new();
    let mut skips = Vec::new();
    for t in tasks {
        if let Some(variant) = t.expect_error {
            skips.push(format!(
                "{}: rejection-task (expects {variant}; byte-compare cannot score rejection)",
                t.id
            ));
        } else if format == polymorph_tools::EvalFormat::StrReplace && t.expected.is_empty() {
            skips.push(format!(
                "{}: str-replace-unsupported (whole-file deletion has no substitution form; named skip)",
                t.id
            ));
        } else if format == polymorph_tools::EvalFormat::StrReplace && {
            let mut have: Vec<&str> = t.files.iter().map(|(n, _)| n.as_str()).collect();
            let mut want: Vec<&str> = t.expected.iter().map(|(n, _)| n.as_str()).collect();
            have.sort_unstable();
            want.sort_unstable();
            have != want
        } {
            skips.push(format!(
                "{}: str-replace-unsupported (rename/create has no substitution form; named skip)",
                t.id
            ));
        } else {
            // Content-specified instruction when the corpus carries one;
            // description fallback keeps custom corpora working (the
            // live-disk test forbids relying on it for these tasks).
            let instruction = t.instruction.unwrap_or(t.description);
            cases.push(SweepCase {
                id: t.id,
                instruction,
                files: t.files,
                expected: t.expected,
            });
        }
    }
    (cases, skips)
}

/// Narrow cases to `--only` (pure for tests): hit wins, a skipped id
/// bails with its recorded reason, an unknown id names the corpus miss.
fn select_only(
    cases: Vec<SweepCase>,
    skips: &[String],
    only: Option<String>,
) -> Result<Vec<SweepCase>, String> {
    match only {
        None => Ok(cases),
        Some(want) => {
            if let Some(hit) = cases.into_iter().find(|c| c.id == want) {
                Ok(vec![hit])
            } else if let Some(reason) = skips.iter().find(|s| s.starts_with(&want)) {
                Err(format!("task {want:?} is not sweepable ({reason})"))
            } else {
                Err(format!("unknown task {want:?} (not in corpus)"))
            }
        }
    }
}

/// Per-task pass tally over repeated run boards: `(id, passed, total)` sorted by id. Boards may
/// differ in membership only if `--only` changed between runs (never in one sweep — same cases
/// every run); unknown ids merge by name regardless.
fn stability_table(boards: &[polymorph_tools::Scoreboard]) -> Vec<(String, usize, usize)> {
    let mut tally: std::collections::BTreeMap<String, (usize, usize)> =
        std::collections::BTreeMap::new();
    for board in boards {
        for report in &board.reports {
            let entry = tally.entry(report.id.clone()).or_insert((0, 0));
            entry.1 += 1;
            if report.passed() {
                entry.0 += 1;
            }
        }
    }
    tally
        .into_iter()
        .map(|(id, (passed, total))| (id, passed, total))
        .collect()
}

/// Sweep the corpus live: one turn per scorable case on `--model`, scored in pid-parent/run-N/case-
/// id/attempt-M subdirs, one recording per case per run for `eval check`. Skips print named (never
/// silent). `--runs N` repeats the matrix; pooled board gated. Red gate bails non-zero. No
/// Ctrl-C wiring (short bounded calls — review-live precedent, stated not hidden).
async fn run_eval_sweep(
    args: EvalSweepArgs,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    use polymorph_tools::hashline::{apply::normalize, SnapshotStore};
    let EvalSweepArgs {
        corpus,
        model,
        record,
        system_pack,
        format: format_raw,
        only,
        max_attempts,
        runs,
        min_rate,
    } = args;
    // Bogus `--format` bails before corpus IO/records/LLM work (fail-fast
    // precedent: constraint faults create nothing).
    let format =
        polymorph_tools::EvalFormat::parse(&format_raw).map_err(|e| anyhow::anyhow!("{e}"))?;
    let system_pack = resolve_system_pack(format, &system_pack);
    if max_attempts == 0 {
        anyhow::bail!("`--max-attempts` must be at least 1");
    }
    if runs == 0 {
        anyhow::bail!("`--runs` must be at least 1");
    }
    let text = std::fs::read_to_string(&corpus)
        .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", corpus.display()))?;
    let (cases, skips) = sweep_plan(
        parse_sweep_corpus(&text).map_err(|e| anyhow::anyhow!("{e}"))?,
        format,
    );
    println!("format: {format}");
    for s in &skips {
        println!("skip: {s}");
    }
    let cases = select_only(cases, &skips, only).map_err(|e| anyhow::anyhow!("{e}"))?;
    if cases.is_empty() {
        anyhow::bail!("nothing sweepable (all tasks skipped)");
    }
    let system = polymorph_review::load_pack(&system_pack)?;
    let (loaded_cfg, effective_offline) =
        load_cwd_config_layered(overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config;
    let client = new_llm_client(effective_offline)?;
    let mut state = polymorph_llm::FallbackState::new(std::time::Duration::from_secs(300));
    let cancel = tokio_util::sync::CancellationToken::new();
    std::fs::create_dir_all(&record)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", record.display()))?;
    // Pid-scoped parent (check precedent); the guard removes it on EVERY exit including mid-loop
    // live bails.
    let parent = std::env::temp_dir().join(format!("polymorph-eval-sweep-{}", std::process::id()));
    std::fs::create_dir_all(&parent)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", parent.display()))?;
    let _guard = RemoveOnDrop(parent.clone());
    // Matrix repeats: same cases every run; one client + fallback
    // state for the whole invocation (cooldowns shared, as within a run).
    let mut run_boards: Vec<polymorph_tools::Scoreboard> = Vec::new();
    let mut run_firsts: Vec<usize> = Vec::new();
    for run in 1..=runs {
        if runs > 1 {
            println!("=== run {run}/{runs} ===");
        }
        // Run-indexed record dir: every run replays in `check` as-is
        // (flat scan per dir — no check change needed).
        let run_record = record.join(format!("run-{run}"));
        std::fs::create_dir_all(&run_record)
            .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", run_record.display()))?;
        let mut board = polymorph_tools::Scoreboard::default();
        let mut first_passed: usize = 0;
        for case in &cases {
            // Arm-specific prompt: hashline mints one live tag per file
            // (identical tags across
            // attempts); str_replace shows plain files (no tags exist in
            // that arm — showing them would leak hashline concepts).
            let base_prompt = match format {
                polymorph_tools::EvalFormat::Hashline => {
                    let mut store = SnapshotStore::new();
                    let mut shown: Vec<(String, String, String)> = Vec::new();
                    for (name, content) in &case.files {
                        let norm = normalize(content.as_bytes());
                        let tag = store.mint(std::path::Path::new(name), &norm.text);
                        shown.push((name.clone(), content.clone(), tag));
                    }
                    polymorph_tools::render_eval_prompt(&shown, &case.instruction)
                }
                polymorph_tools::EvalFormat::StrReplace => polymorph_tools::render_str_prompt(
                    &case
                        .files
                        .iter()
                        .map(|(n, c)| (n.clone(), c.clone()))
                        .collect::<Vec<_>>(),
                    &case.instruction,
                ),
            };
            // Bounded retry (pass@k): attempt N>1 appends the previous fault.
            // Each attempt scores in its own subdir (setup rewrites initials,
            // but applied renames/removals would otherwise leak across).
            let mut feedback = String::new();
            let mut attempts: u32 = 0;
            let (final_text, final_report) = loop {
                attempts += 1;
                let prompt = if feedback.is_empty() {
                    base_prompt.clone()
                } else {
                    format!("{base_prompt}\n\nRETRY FEEDBACK:\n{feedback}")
                };
                let mut sink = String::new();
                let outcome = client
                    .stream_chat_single(
                        &cfg.providers,
                        &mut state,
                        &model,
                        &system,
                        &prompt,
                        &cancel,
                        &mut sink,
                    )
                    .await?;
                let eval_case = polymorph_tools::EvalCase {
                    id: case.id.clone(),
                    files: case.files.clone(),
                    expected: case.expected.clone(),
                    model_output: outcome.text.clone(),
                };
                let dir = parent
                    .join(format!("run-{run}"))
                    .join(&case.id)
                    .join(format!("attempt-{attempts}"));
                std::fs::create_dir_all(&dir)
                    .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
                let report = match format {
                    polymorph_tools::EvalFormat::Hashline => {
                        polymorph_tools::score_case(&eval_case, &dir)
                    }
                    polymorph_tools::EvalFormat::StrReplace => {
                        polymorph_tools::score_str_case(&eval_case, &dir)
                    }
                };
                println!("{} attempt {attempts}: {:?}", report.id, report.outcome);
                if attempts == 1 && report.passed() {
                    first_passed += 1;
                }
                // Same retry SHAPE both arms (attempt parity); only the
                // nouns differ (fault text verbatim / mismatch constant).
                let feedback_for = match format {
                    polymorph_tools::EvalFormat::Hashline => retry_feedback,
                    polymorph_tools::EvalFormat::StrReplace => retry_feedback_str,
                };
                match feedback_for(&report.outcome) {
                    None => break (outcome.text, report),
                    Some(_) if attempts >= max_attempts => break (outcome.text, report),
                    Some(next) => feedback = next,
                }
            };
            println!(
                "{}: {:?} (after {attempts} attempt(s))",
                final_report.id, final_report.outcome
            );
            let rec = recording_json(
                &case.id,
                &model,
                &case.instruction,
                &case.files,
                &case.expected,
                &final_text,
                &format!("{:?}", final_report.outcome),
                attempts,
                format,
            );
            let dest = run_record.join(format!("{}.eval.json", case.id));
            std::fs::write(&dest, serde_json::to_string_pretty(&rec).unwrap())
                .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", dest.display()))?;
            println!("recorded: {}", dest.display());
            board.reports.push(final_report);
        }
        println!(
            "run {run}: first-attempt {first_passed}/{} passed; score {}/{} passed, {} skipped",
            board.total(),
            board.passed(),
            board.total(),
            skips.len()
        );
        run_firsts.push(first_passed);
        run_boards.push(board);
    }
    // Pooled board (strict gate: any flip reddens — variance must hurt
    // the gate or the gate is theatre) + per-task stability table.
    let mut pooled = polymorph_tools::Scoreboard::default();
    for board in &run_boards {
        pooled.reports.extend(board.reports.iter().cloned());
    }
    let pooled_first: usize = run_firsts.iter().sum();
    let pooled_total = pooled.total();
    println!("stability ({runs} run(s)):");
    for (id, passed, total) in stability_table(&run_boards) {
        let mark = if passed == total { "stable" } else { "FLIP" };
        println!("  {id}: {passed}/{total} {mark}");
    }
    println!(
        "first-attempt pooled: {pooled_first}/{pooled_total} passed; score: {}/{} passed, {} skipped",
        pooled.passed(),
        pooled_total,
        skips.len()
    );
    let board = pooled;
    match polymorph_tools::gate(&board, min_rate) {
        Ok(()) => {
            println!("GATE: green");
            Ok(())
        }
        Err(e) => {
            println!("GATE: red ({e})");
            anyhow::bail!("{e}");
        }
    }
}

/// Removes a temp dir on drop — EVERY exit runs it, including `?` bails.
struct RemoveOnDrop(std::path::PathBuf);
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `eval` dispatch (`run` and `sweep` are live; `check` replays offline).
async fn run_eval(
    cmd: EvalCmd,
    overrides: &polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    offline: bool,
) -> anyhow::Result<()> {
    match cmd {
        EvalCmd::Run { args } => {
            let EvalRunArgs {
                instruction,
                input,
                expected,
                model,
                system_pack,
                format,
                record,
            } = *args;
            run_eval_live(
                instruction,
                input,
                expected,
                model,
                system_pack,
                format,
                record,
                overrides,
                trust_opts,
                offline,
            )
            .await
        }
        EvalCmd::Check { args } => {
            let EvalCheckArgs { path, min_rate } = *args;
            run_eval_check(path, min_rate)
        }
        EvalCmd::Sweep { args } => run_eval_sweep(*args, overrides, trust_opts, offline).await,
    }
}

/// `exec`: single streamed turn over the `default` role chain.
///
/// Turns run managed — path scope selects chain pins, the provider mapped to each model donates one
/// pool key (injection), 429s cool down per model with restore. `--model` is the
/// operator's manual override: single attempt, injection still applies, no fallback.
///
/// Ctrl-C cancels the token: the stream fold returns its partial text with
/// `aborted: true`, no orphan request survives (the HTTP body is owned by the
/// cancelled future), and the process exits 130 (conventional SIGINT).
/// stdout carries ONLY model deltas so `exec` composes in pipes; diagnostics
/// go to stderr via tracing.
async fn run_exec(
    prompt: String,
    model: Option<String>,
    system: Option<String>,
    scope: Option<String>,
    overrides: polymorph_core::config::CliOverrides,
    trust_opts: &polymorph_core::config::TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    use polymorph_core::Role;
    use polymorph_llm::{FallbackState, RoleRouter, StreamSink, DEFAULT_SYSTEM};
    use tokio_util::sync::CancellationToken;

    let (loaded_cfg, effective_offline) =
        load_cwd_config_layered(&overrides, trust_opts, cli_offline)?;
    let cfg = loaded_cfg.config;
    let router = RoleRouter::from_config(&cfg);
    let system = system.unwrap_or_else(|| DEFAULT_SYSTEM.to_string());

    let cancel = CancellationToken::new();
    let cancel_sig = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel_sig.cancel();
        }
    });

    struct StdoutSink;
    impl StreamSink for StdoutSink {
        fn push_text(&mut self, chunk: &str) {
            use std::io::Write;
            let _ = std::io::stdout().write_all(chunk.as_bytes());
            let _ = std::io::stdout().flush();
        }
    }

    let client = new_llm_client(effective_offline)?;
    let mut sink = StdoutSink;
    // One invocation = one fallback state (cooldowns + pool cursors).
    let mut state = FallbackState::new(std::time::Duration::from_secs(300));
    if let Some(model) = model {
        let outcome = client
            .stream_chat_single(
                &cfg.providers,
                &mut state,
                &model,
                &system,
                &prompt,
                &cancel,
                &mut sink,
            )
            .await?;
        finish_exec(outcome.aborted)?;
        return Ok(());
    }
    let (outcome, used) = client
        .stream_chat_managed(
            &router,
            &cfg.providers,
            &mut state,
            Role::Default,
            scope.as_deref(),
            &system,
            &prompt,
            &cancel,
            &mut sink,
        )
        .await?;
    tracing::info!(model = used, "exec turn complete");
    finish_exec(outcome.aborted)
}

fn finish_exec(aborted: bool) -> anyhow::Result<()> {
    use std::io::Write;
    let _ = writeln!(std::io::stdout());
    if aborted {
        return Err(CliExit::new(
            CliExit::INTERRUPTED,
            "[aborted by user — partial output above]",
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn cli_tree_parses_all_subcommands() {
        for argv in [
            vec!["polymorph", "exec", "hello"],
            vec!["polymorph", "mcp"],
            vec!["polymorph", "exec", "hello", "--scope", "crates/x"],
            vec!["polymorph", "--debug", "exec", "hello"],
            vec!["polymorph", "sessions", "list"],
            vec!["polymorph", "sessions", "create", "my-title"],
            vec!["polymorph", "config", "show"],
            vec!["polymorph", "config", "set", "options.debug", "true"],
            vec!["polymorph", "providers", "list"],
            vec!["polymorph", "models", "list"],
            vec!["polymorph", "delegate", "run", "--task", "probe"],
            vec!["polymorph", "review", "demo"],
            vec![
                "polymorph",
                "review",
                "demo",
                "--mode",
                "act",
                "--script",
                "survivor",
            ],
            vec!["polymorph", "review", "check", "v.json"],
            vec![
                "polymorph",
                "review",
                "run",
                "--goal",
                "hold the line",
                "--artifact-file",
                "artifact.txt",
            ],
            vec![
                "polymorph",
                "review",
                "run",
                "--goal",
                "hold the line",
                "--artifact-file",
                "artifact.txt",
                "--criteria",
                "no nits",
                "--max-rounds",
                "2",
            ],
            vec![
                "polymorph",
                "review",
                "run",
                "--goal",
                "hold the line",
                "--artifact-file",
                "artifact.txt",
                "--mode",
                "act",
                "--scope",
                "crates/x",
                "--repo",
                ".",
            ],
            vec![
                "polymorph",
                "review",
                "run",
                "--goal",
                "hold the line",
                "--artifact-file",
                "PLAN.md",
                "--mode",
                "plan",
                "--plan-pack",
                "prompts/glm/glm-5.3/plan.md",
            ],
            vec![
                "polymorph",
                "review",
                "eval-ab",
                "--goal",
                "hold the line",
                "--artifact-file",
                "artifact.txt",
                "--review-model-a",
                "opencode_go::glm-5.3-flash",
                "--review-model-b",
                "glm-5.3",
            ],
            vec![
                "polymorph",
                "eval",
                "run",
                "--instruction",
                "Replace line 2.",
                "--input",
                "in.txt",
                "--expected",
                "want.txt",
                "--model",
                "glm-5.3",
            ],
            vec![
                "polymorph",
                "eval",
                "run",
                "--instruction",
                "Replace line 2.",
                "--input",
                "in.txt",
                "--expected",
                "want.txt",
                "--model",
                "glm-5.3",
                "--record",
                "out/",
            ],
            vec![
                "polymorph",
                "review",
                "eval-ab",
                "--goal",
                "hold the line",
                "--artifact-file",
                "artifact.txt",
                "--review-model-a",
                "a-model",
                "--review-model-b",
                "b-model",
                "--mode",
                "plan",
                "--max-rounds",
                "1",
            ],
            vec![
                "polymorph",
                "delegate",
                "run",
                "--children",
                "3",
                "--task",
                "probe",
                "--role",
                "smol",
            ],
            vec!["polymorph", "update-catalog"],
            vec![
                "polymorph",
                "update-catalog",
                "--url",
                "http://127.0.0.1:9/x",
            ],
        ] {
            assert!(Cli::try_parse_from(&argv).is_ok(), "{argv:?}");
        }
        // `review run` flags reach the parsed tree with values.
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "run",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--mode",
            "act",
            "--scope",
            "crates/x",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Run { args },
            }) => {
                assert_eq!(args.mode, "act");
                assert_eq!(args.scope.as_deref(), Some("crates/x"));
                assert!(args.repo.is_none());
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // Plan mode parses with its pack flag (both modes live).
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "run",
            "--goal",
            "g",
            "--artifact-file",
            "PLAN.md",
            "--mode",
            "plan",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Run { args },
            }) => {
                assert_eq!(args.mode, "plan");
                assert_eq!(
                    args.plan_pack,
                    std::path::PathBuf::from("prompts/glm/glm-5.3/plan.md")
                );
                // Tools default OFF with 30 feed rounds (opt-in).
                assert!(!args.tools);
                assert_eq!(args.max_tool_rounds, 30);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `--tools --max-tool-rounds` parse.
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "run",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--tools",
            "--max-tool-rounds",
            "2",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Run { args },
            }) => {
                assert!(args.tools);
                assert_eq!(args.max_tool_rounds, 2);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `eval-ab` flags reach the tree with values.
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "eval-ab",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--review-model-a",
            "a-model",
            "--review-model-b",
            "b-model",
            "--mode",
            "plan",
            "--max-rounds",
            "1",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::EvalAb { args },
            }) => {
                assert_eq!(args.review_model_a, "a-model");
                assert_eq!(args.review_model_b, "b-model");
                assert_eq!(args.mode, "plan");
                assert_eq!(args.max_rounds, 1);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `eval-ab` defaults: act mode, max-rounds 2 (bounded two-arm spend).
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "eval-ab",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--review-model-a",
            "a-model",
            "--review-model-b",
            "b-model",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::EvalAb { args },
            }) => {
                assert_eq!(args.mode, "act");
                assert_eq!(args.max_rounds, 2);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `eval run` flags reach the tree with values.
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "run",
            "--instruction",
            "Do it.",
            "--input",
            "in.txt",
            "--expected",
            "want.txt",
            "--model",
            "glm-5.3",
            "--record",
            "out/",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Run { args },
            }) => {
                assert_eq!(args.instruction, "Do it.");
                assert_eq!(args.model, "glm-5.3");
                assert_eq!(
                    args.system_pack,
                    std::path::PathBuf::from("prompts/glm/glm-5.3/edit.md")
                );
                assert!(args.record.is_some());
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `--model` is required (eval names its subject — no chain default).
        assert!(Cli::try_parse_from([
            "polymorph",
            "eval",
            "run",
            "--instruction",
            "Do it.",
            "--input",
            "in.txt",
            "--expected",
            "want.txt",
        ])
        .is_err());
        // `eval check` flags reach the tree with values + defaults
        // (parse layer; scoring stays live-proven by the smoke below).
        let cli = Cli::try_parse_from(["polymorph", "eval", "check", "--path", "rec/"]).unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Check { args },
            }) => {
                assert_eq!(args.path, std::path::PathBuf::from("rec/"));
                assert_eq!(args.min_rate, 1.0);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "check",
            "--path",
            "one.eval.json",
            "--min-rate",
            "0.5",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Check { args },
            }) => {
                assert_eq!(args.min_rate, 0.5);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `--path` is required (check names its recordings, not subjects).
        assert!(Cli::try_parse_from(["polymorph", "eval", "check"]).is_err());
        // `eval sweep` flags reach the tree with values + defaults
        // (parse layer; live turns stay operator/key-gated like `run`).
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "sweep",
            "--model",
            "glm-5.3",
            "--record",
            "rec/",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Sweep { args },
            }) => {
                assert_eq!(args.model, "glm-5.3");
                assert_eq!(args.record, std::path::PathBuf::from("rec/"));
                assert_eq!(args.min_rate, 1.0);
                assert!(args.only.is_none());
                assert!(args.corpus.ends_with("edit_corpus.toml"));
                assert_eq!(args.format, "hashline");
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `--format str-replace` reaches the tree.
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "sweep",
            "--model",
            "m",
            "--record",
            "r/",
            "--format",
            "str-replace",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Sweep { args },
            }) => {
                assert_eq!(args.format, "str-replace");
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "sweep",
            "--model",
            "m",
            "--record",
            "r/",
            "--only",
            "cut-delete",
            "--min-rate",
            "0.5",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Sweep { args },
            }) => {
                assert_eq!(args.only.as_deref(), Some("cut-delete"));
                assert_eq!(args.min_rate, 0.5);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `--model` and `--record` are both required (named subject +
        // CI artifact are the command's purpose, not defaults).
        assert!(Cli::try_parse_from(["polymorph", "eval", "sweep", "--model", "m"]).is_err());
        assert!(Cli::try_parse_from(["polymorph", "eval", "sweep", "--record", "r/"]).is_err());
        // `--max-attempts` defaults to 2 (one retry); explicit values parse.
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "sweep",
            "--model",
            "m",
            "--record",
            "r/",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Sweep { args },
            }) => {
                assert_eq!(args.max_attempts, 2);
                assert_eq!(args.runs, 1);
            }
            other => panic!("unexpected parse: {other:?}"),
        }
        // `--runs 3` parses (multi-run aggregation).
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "sweep",
            "--model",
            "m",
            "--record",
            "r/",
            "--runs",
            "3",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Sweep { args },
            }) => assert_eq!(args.runs, 3),
            other => panic!("unexpected parse: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "polymorph",
            "eval",
            "sweep",
            "--model",
            "m",
            "--record",
            "r/",
            "--max-attempts",
            "1",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Eval {
                cmd: EvalCmd::Sweep { args },
            }) => assert_eq!(args.max_attempts, 1),
            other => panic!("unexpected parse: {other:?}"),
        }
        // Global --debug reaches the parsed tree (CLI layer).
        let cli = Cli::try_parse_from(["polymorph", "--debug", "exec", "hi"]).unwrap();
        assert!(cli.debug);
        assert!(cli_overrides(&cli).debug == Some(true));
        let cli = Cli::try_parse_from(["polymorph", "exec", "hi"]).unwrap();
        assert!(!cli.debug);
        assert!(cli_overrides(&cli).debug.is_none());
    }

    #[test]
    fn eval_check_rescores_recordings_offline() {
        // Replay without spend: hand-written recordings (NOT model runs) through the real
        // loader + scorer + gate. Tags mint exactly like score_case's setup.
        use polymorph_tools::hashline::{apply::normalize, SnapshotStore};
        let live_tag = {
            let mut store = SnapshotStore::new();
            let norm = normalize(b"orig\n");
            store.mint(std::path::Path::new("a.txt"), &norm.text)
        };
        let good_patch = format!("[a.txt#{live_tag}]\nPUT 1:\n+fixed\n");
        let good = serde_json::json!({
            "id": "a.txt",
            "model": "fixture-model",
            "instruction": "fix it",
            "input": "orig\n",
            "expected": "fixed\n",
            "output": good_patch,
            "outcome": "Pass",
        })
        .to_string();
        let bad = serde_json::json!({
            "id": "b.txt",
            "model": "fixture-model",
            "instruction": "fix it",
            "input": "orig\n",
            "expected": "fixed\n",
            "output": "I would change it but the tag expired.",
            "outcome": "Pass",
        })
        .to_string();
        let dir = tempfile::tempdir().unwrap();
        // The scratch parents go under a root only this test uses, so the
        // leftover scan below cannot see another test's live directory.
        let scratch = tempfile::tempdir().unwrap();
        let check = |path: std::path::PathBuf, min_rate: f64| {
            run_eval_check_in(path, min_rate, scratch.path())
        };
        std::fs::write(dir.path().join("good.eval.json"), &good).unwrap();
        // Single file greens; the file need not end `.eval.json` (named).
        assert!(check(dir.path().join("good.eval.json"), 1.0).is_ok());
        assert!(check(dir.path().to_path_buf(), 1.0).is_ok());
        // Mixed board goes red naming the bad id; half-rate holds at 0.5.
        std::fs::write(dir.path().join("bad.eval.json"), &bad).unwrap();
        let err = check(dir.path().to_path_buf(), 1.0)
            .unwrap_err()
            .to_string();
        assert!(err.contains("b.txt"), "{err}");
        assert!(check(dir.path().to_path_buf(), 0.5).is_ok());
        // Corrupt recording bails naming the file, never scores.
        std::fs::write(dir.path().join("broken.eval.json"), "{nope").unwrap();
        let err = check(dir.path().join("broken.eval.json"), 0.0)
            .unwrap_err()
            .to_string();
        assert!(err.contains("broken.eval.json"), "{err}");
        std::fs::remove_file(dir.path().join("broken.eval.json")).unwrap();
        // Missing path, empty dir, and stray-only dir all refuse. No scratch parent survives
        // any exit, the corrupt bail included.
        let strays: Vec<_> = std::fs::read_dir(scratch.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(strays.is_empty(), "stranded temp: {strays:?}");
        assert!(check(dir.path().join("ghost.json"), 1.0).is_err());
        let empty = tempfile::tempdir().unwrap();
        assert!(check(empty.path().to_path_buf(), 0.0).is_err());
        std::fs::write(empty.path().join("notes.txt"), "stray").unwrap();
        assert!(check(empty.path().to_path_buf(), 0.0).is_err());
    }

    #[test]
    fn sweep_plan_keeps_shapes_and_skips_only_rejection() {
        // Fixture-level proof: every shape scores, only rejection skips
        // (NOT model runs).
        let task = |id: &str,
                    files: Vec<(&str, &str)>,
                    expected: Vec<(&str, &str)>,
                    expect_error: Option<&str>| {
            SweepTask {
                id: id.to_string(),
                description: format!("do {id}"),
                instruction: None,
                files: files
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                expected: expected
                    .into_iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
                expect_error: expect_error.map(str::to_string),
            }
        };
        let tasks = vec![
            task("good", vec![("a.txt", "o\n")], vec![("a.txt", "f\n")], None),
            task("rej", vec![("j.txt", "v\n")], vec![], Some("StaleTag")),
            task(
                "multi",
                vec![("h1.txt", "x\n"), ("h2.txt", "y\n")],
                vec![("h1.txt", "X\n"), ("h2.txt", "Y\n")],
                None,
            ),
            task("rem", vec![("m.txt", "bye\n")], vec![], None),
            task("mv", vec![("n.txt", "d\n")], vec![("o.txt", "d\n")], None),
        ];
        // Hashline arm: every shape scores (only rejections skip).
        let (cases, skips) = sweep_plan(tasks.clone(), polymorph_tools::EvalFormat::Hashline);
        assert_eq!(cases.len(), 4);
        let multi = cases.iter().find(|c| c.id == "multi").unwrap();
        assert_eq!(multi.files.len(), 2);
        let rem = cases.iter().find(|c| c.id == "rem").unwrap();
        assert!(rem.expected.is_empty());
        let mv = cases.iter().find(|c| c.id == "mv").unwrap();
        assert_eq!(mv.expected, vec![("o.txt".to_string(), "d\n".to_string())]);
        assert_eq!(skips.len(), 1);
        assert!(skips[0].starts_with("rej:") && skips[0].contains("StaleTag"));
        // Str_replace arm: rem + mv skip NAMED, multi still scores.
        let (cases_s, skips_s) = sweep_plan(tasks, polymorph_tools::EvalFormat::StrReplace);
        assert_eq!(cases_s.len(), 2);
        assert!(cases_s.iter().any(|c| c.id == "good"));
        assert!(cases_s.iter().any(|c| c.id == "multi"));
        assert_eq!(skips_s.len(), 3, "skips: {skips_s:?}");
        assert!(skips_s
            .iter()
            .any(|s| s.starts_with("rem:") && s.contains("str-replace-unsupported")));
        assert!(skips_s
            .iter()
            .any(|s| s.starts_with("mv:") && s.contains("str-replace-unsupported")));
    }

    #[test]
    fn retry_feedback_maps_all_outcomes_without_leaking() {
        use polymorph_tools::CaseOutcome;
        // Pass stops (terminal success — the only None).
        assert!(retry_feedback(&CaseOutcome::Pass).is_none());
        // Extract/Apply faults echo verbatim (actionable, never expected
        // bytes — the fault strings name faults/paths by construction).
        for outcome in [
            CaseOutcome::ExtractFail("no patch block: prose only".into()),
            CaseOutcome::ExtractFail("ambiguous output: 2 fenced blocks (want exactly 1)".into()),
            CaseOutcome::ApplyFail(
                "stale tag for 'a.txt': expected #ab12 but content changed".into(),
            ),
            CaseOutcome::ApplyFail("parse error at patch line 9: expected section header".into()),
        ] {
            let fb = retry_feedback(&outcome).unwrap();
            assert!(
                fb.contains("previous") && fb.contains("ONE hashline patch"),
                "{fb}"
            );
        }
        // Mismatch feedback is a CONSTANT: it must never carry expected
        // content (the leak-scan: even a hostile expected string with
        // distinctive bytes must not appear in the feedback).
        let fb = retry_feedback(&CaseOutcome::Mismatch("content differs: c.txt".into())).unwrap();
        for secret in ["héllo 🌍", "+top", "o.txt", "X\nY"] {
            assert!(!fb.contains(secret), "leak of {secret:?} in {fb:?}");
        }
        assert!(fb.contains("ONE") || fb.contains("patch"), "{fb}");
    }

    #[test]
    fn retry_feedback_str_mirrors_shape_with_own_nouns() {
        use polymorph_tools::CaseOutcome;
        // Attempt parity (design rule 3): same shape, arm's nouns.
        assert!(retry_feedback_str(&CaseOutcome::Pass).is_none());
        let fb = retry_feedback_str(&CaseOutcome::ExtractFail(
            "no patch sections: prose only".into(),
        ))
        .unwrap();
        assert!(
            fb.contains("previous") && fb.contains("ONE str_replace patch"),
            "{fb}"
        );
        assert!(!fb.contains("hashline"), "arm-noun leak: {fb}");
        let fb = retry_feedback(&CaseOutcome::ExtractFail("x".into())).unwrap();
        assert!(!fb.contains("str_replace"), "arm-noun leak: {fb}");
        // Mismatch constant carries no expected bytes (same leak-scan).
        let fb =
            retry_feedback_str(&CaseOutcome::Mismatch("content differs: c.txt".into())).unwrap();
        for secret in ["héllo 🌍", "<<<", ">>>", "[edit ", "o.txt"] {
            assert!(!fb.contains(secret), "leak of {secret:?} in {fb:?}");
        }
    }

    #[test]
    fn resolve_system_pack_follows_format_unless_overridden() {
        use polymorph_tools::EvalFormat;
        use std::path::Path;
        // Defaults follow the arm.
        assert_eq!(
            resolve_system_pack(EvalFormat::Hashline, Path::new(DEFAULT_HASHLINE_PACK)),
            std::path::PathBuf::from(DEFAULT_HASHLINE_PACK)
        );
        assert_eq!(
            resolve_system_pack(EvalFormat::StrReplace, Path::new(DEFAULT_HASHLINE_PACK)),
            std::path::PathBuf::from(DEFAULT_STR_PACK)
        );
        // An explicit non-default path always wins (even a swapped one).
        assert_eq!(
            resolve_system_pack(EvalFormat::StrReplace, Path::new("custom/pack.md")),
            std::path::PathBuf::from("custom/pack.md")
        );
        assert_eq!(
            resolve_system_pack(EvalFormat::Hashline, Path::new(DEFAULT_STR_PACK)),
            std::path::PathBuf::from(DEFAULT_STR_PACK)
        );
    }

    #[test]
    fn sweep_live_corpus_plans_thirteen_with_seven_named_skips_on_str_replace() {
        // Arm-S live gate: 13 scorable + 7 named skips (5 rejections
        // + rem-file + mv-file, which have no substitution form). Same
        // fixture, same instructions — only the arm moved.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../");
        let text = std::fs::read_to_string(
            root.join("crates/polymorph-tools/tests/edit_corpus/edit_corpus.toml"),
        )
        .unwrap();
        let (cases, skips) = sweep_plan(
            parse_sweep_corpus(&text).unwrap(),
            polymorph_tools::EvalFormat::StrReplace,
        );
        assert_eq!(
            cases.len(),
            13,
            "cases: {:?}",
            cases.iter().map(|c| &c.id).collect::<Vec<_>>()
        );
        assert_eq!(skips.len(), 7, "skips: {skips:?}");
        assert!(skips
            .iter()
            .any(|s| s.starts_with("rem-file:") && s.contains("str-replace-unsupported")));
        assert!(skips
            .iter()
            .any(|s| s.starts_with("mv-file:") && s.contains("str-replace-unsupported")));
        assert!(cases
            .iter()
            .all(|c| c.id != "rem-file" && c.id != "mv-file"));
        // Multi-file still scores (multiple sections); crlf/bom stay in
        // (they will refuse as MissingOld live — the measured effect).
        assert!(cases.iter().any(|c| c.id == "multi-file"));
        assert!(cases.iter().any(|c| c.id == "crlf-preserved"));
        // Instruction neutrality, str_replace direction: zero
        // baseline syntax in the shared instructions (else the rival runs
        // a copy test). Hashline direction stays pinned by the sibling test.
        for case in &cases {
            for leak in ["old_string", "[edit ", "<<<", ">>>", "anchor"] {
                assert!(
                    !case.instruction.contains(leak),
                    "{} leaks {leak:?}",
                    case.id
                );
            }
        }
    }

    #[test]
    fn eval_check_dispatches_per_record_format() {
        use polymorph_tools::hashline::{apply::normalize, SnapshotStore};
        use polymorph_tools::EvalFormat;
        let dir = tempfile::tempdir().unwrap();
        // Hashline record with a live tag (passes under score_case).
        let norm = normalize(b"orig\n");
        let mut store = SnapshotStore::new();
        let tag = store.mint(std::path::Path::new("a.txt"), &norm.text);
        let h_patch = format!("[a.txt#{tag}]\nPUT 1:\n+fixed\n");
        let h_rec = recording_json(
            "h-case",
            "fixture-model",
            "change orig to fixed",
            &[("a.txt".to_string(), "orig\n".to_string())],
            &[("a.txt".to_string(), "fixed\n".to_string())],
            &h_patch,
            "Pass",
            1,
            EvalFormat::Hashline,
        );
        // Str_replace record: passes under score_str_case, but under the
        // hashline scorer it would ApplyFail (parse error) — so a green
        // gate proves per-record dispatch, not a lucky shared scorer.
        let s_out = "[edit a.txt]\n<<<\norig\n>>>\nfixed\n";
        let s_rec = recording_json(
            "s-case",
            "fixture-model",
            "change orig to fixed",
            &[("a.txt".to_string(), "orig\n".to_string())],
            &[("a.txt".to_string(), "fixed\n".to_string())],
            s_out,
            "Pass",
            1,
            EvalFormat::StrReplace,
        );
        std::fs::write(dir.path().join("h-case.eval.json"), h_rec.to_string()).unwrap();
        std::fs::write(dir.path().join("s-case.eval.json"), s_rec.to_string()).unwrap();
        assert!(run_eval_check(dir.path().to_path_buf(), 1.0).is_ok());
        // Unknown `format` stamps bail naming the file (never a score).
        let mut bad: serde_json::Value = serde_json::from_str(&s_rec.to_string()).unwrap();
        bad["format"] = serde_json::json!("unified-diff");
        std::fs::write(dir.path().join("bad.eval.json"), bad.to_string()).unwrap();
        let err = run_eval_check(dir.path().join("bad.eval.json"), 0.0)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("bad.eval.json") && err.contains("unified-diff"),
            "{err}"
        );
    }

    #[test]
    fn stability_table_tallies_passes_by_id_sorted() {
        use polymorph_tools::{CaseOutcome, CaseReport, Scoreboard};
        let board = |rows: Vec<(&str, bool)>| Scoreboard {
            reports: rows
                .into_iter()
                .map(|(id, pass)| CaseReport {
                    id: id.to_string(),
                    outcome: if pass {
                        CaseOutcome::Pass
                    } else {
                        CaseOutcome::Mismatch("x".into())
                    },
                })
                .collect(),
        };
        let boards = vec![
            board(vec![("b", true), ("a", true)]),
            board(vec![("b", false), ("a", true)]),
        ];
        let table = stability_table(&boards);
        // Sorted by id regardless of board order; flips tallied honestly.
        assert_eq!(
            table,
            vec![("a".to_string(), 2, 2), ("b".to_string(), 1, 2)]
        );
        assert!(stability_table(&[]).is_empty());
    }

    #[test]
    fn sweep_select_only_covers_all_three_branches() {
        let case = |id: &str| SweepCase {
            id: id.to_string(),
            instruction: String::new(),
            files: vec![("a.txt".to_string(), String::new())],
            expected: vec![("a.txt".to_string(), String::new())],
        };
        let cases = vec![case("a"), case("b")];
        let skips = vec!["rej: rejection-task (expects StaleTag; ...)".to_string()];
        assert_eq!(select_only(cases.clone(), &skips, None).unwrap().len(), 2);
        assert_eq!(
            select_only(cases.clone(), &skips, Some("b".into())).unwrap()[0].id,
            "b"
        );
        assert!(select_only(cases.clone(), &skips, Some("rej".into()))
            .unwrap_err()
            .contains("not sweepable"));
        assert!(select_only(cases, &skips, Some("ghost".into()))
            .unwrap_err()
            .contains("unknown task"));
    }

    #[test]
    fn sweep_corpus_parse_rejects_bad_shapes_naming_tasks() {
        assert!(parse_sweep_corpus("not toml{{{")
            .unwrap_err()
            .contains("invalid TOML"));
        assert!(parse_sweep_corpus("[other]\nx = 1\n")
            .unwrap_err()
            .contains("[[task]]"));
        // Missing description names the task (operator error, never a score).
        let bad = "[[task]]\nid = \"ghost\"\n[task.files]\n\"a.txt\" = \"x\\n\"\n[task.expect.files]\n\"a.txt\" = \"x\\n\"\n";
        assert!(parse_sweep_corpus(bad).unwrap_err().contains("ghost"));
        // `instruction` is optional (fallback: description) and verbatim.
        let ok = "[[task]]\nid = \"t\"\ndescription = \"d\"\ninstruction = 'Do X.'\n[task.files]\n\"a.txt\" = \"x\\n\"\n[task.expect.files]\n\"a.txt\" = \"y\\n\"\n";
        let tasks = parse_sweep_corpus(ok).unwrap();
        assert_eq!(tasks[0].instruction.as_deref(), Some("Do X."));
        let nodesc = "[[task]]\nid = \"t\"\ndescription = \"d\"\n[task.files]\n\"a.txt\" = \"x\\n\"\n[task.expect.files]\n\"a.txt\" = \"y\\n\"\n";
        assert!(parse_sweep_corpus(nodesc).unwrap()[0].instruction.is_none());
    }

    #[test]
    fn sweep_live_corpus_plans_fifteen_with_five_rejection_skips() {
        // Live gate: the committed edit-corpus fixture plans 15 scorable + 5
        // rejection skips (NOTHING else narrows). CWD-independent.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../");
        let text = std::fs::read_to_string(
            root.join("crates/polymorph-tools/tests/edit_corpus/edit_corpus.toml"),
        )
        .unwrap();
        let (cases, skips) = sweep_plan(
            parse_sweep_corpus(&text).unwrap(),
            polymorph_tools::EvalFormat::Hashline,
        );
        assert_eq!(
            cases.len(),
            15,
            "cases: {:?}",
            cases.iter().map(|c| &c.id).collect::<Vec<_>>()
        );
        assert_eq!(skips.len(), 5, "skips: {skips:?}");
        assert!(skips.iter().all(|s| s.contains("rejection-task")));
        // Every scorable case carries an explicit content-specified
        // instruction. Descriptions omit X/o.txt/emoji/ordering, so these
        // assertions verify the instruction text is wired rather than the
        // fallback.
        let by_id = |id: &str| cases.iter().find(|c| c.id == id).unwrap();
        assert!(by_id("replace-range").instruction.contains("`X`"));
        assert!(by_id("mv-file").instruction.contains("o.txt"));
        assert!(by_id("unicode-content").instruction.contains("🌍"));
        assert!(by_id("cut-paste-move")
            .instruction
            .contains("`b`, `c`, `d`, `a`"));
        // No instruction leaks hashline syntax (else the eval is a copy test).
        for case in &cases {
            for leak in ["[a.txt#", "[h1.txt#", "PUT ", "CUT ", "REM\n", "MV "] {
                assert!(
                    !case.instruction.contains(leak),
                    "{} leaks {leak:?}",
                    case.id
                );
            }
        }
        // The previously-deferred shapes now plan: multi-file (2 inputs),
        // REM (empty expect), MV (renamed expect).
        let multi = cases.iter().find(|c| c.id == "multi-file").unwrap();
        assert_eq!(multi.files.len(), 2);
        let rem = cases.iter().find(|c| c.id == "rem-file").unwrap();
        assert!(rem.expected.is_empty());
        let mv = cases.iter().find(|c| c.id == "mv-file").unwrap();
        assert_eq!(mv.expected[0].0, "o.txt");
        // CRLF/BOM fixtures survive TOML parsing byte-exact (the shapes a
        // live model must reproduce — parse must not normalize them away).
        let crlf = cases.iter().find(|c| c.id == "crlf-preserved").unwrap();
        let crlf_input = &crlf.files[0].1;
        assert!(crlf_input.contains("\r\n"), "{}", crlf_input.escape_debug());
        assert!(crlf.expected[0].1.contains("\r\n"));
        let bom = cases.iter().find(|c| c.id == "bom-preserved").unwrap();
        assert!(bom.files[0].1.starts_with("\u{FEFF}"));
        // The v2 writer's bytes load back with identity + file vecs intact
        // (NOT a model run — proves sweep records replay in `check`).
        let first = &cases[0];
        let rec = recording_json(
            &first.id,
            "fixture-model",
            &first.instruction,
            &first.files,
            &first.expected,
            "placeholder output",
            "ExtractFail",
            2,
            polymorph_tools::EvalFormat::Hashline,
        );
        let loaded = polymorph_tools::load_recording(&rec.to_string()).unwrap();
        assert_eq!(loaded.id, first.id);
        assert_eq!(loaded.files, first.files);
        assert_eq!(loaded.expected, first.expected);
        // No v2 shape leaks into legacy: the writer emits no `input` /
        // `expected`-string / `path` keys for the old loader to trip on.
        assert!(rec.get("input").is_none());
        assert!(rec.get("path").is_none());
    }

    #[test]
    fn eval_ab_arm_routers_override_only_review_chain() {
        // Core without spend: per-arm role maps override ONLY the
        // review key; every other chain (act, plan, default) is shared.
        use polymorph_core::Role;
        use std::collections::BTreeMap;
        let mut base: BTreeMap<String, Vec<String>> = BTreeMap::new();
        base.insert("review".to_string(), vec!["base-reviewer".to_string()]);
        base.insert("act".to_string(), vec!["shared-fixer".to_string()]);
        let mut roles_a = base.clone();
        roles_a.insert("review".to_string(), vec!["a-model".to_string()]);
        let mut roles_b = base.clone();
        roles_b.insert("review".to_string(), vec!["b-model".to_string()]);
        let router_a = polymorph_llm::RoleRouter::new(roles_a);
        let router_b = polymorph_llm::RoleRouter::new(roles_b);
        assert_eq!(router_a.chain(Role::Review), vec!["a-model".to_string()]);
        assert_eq!(router_b.chain(Role::Review), vec!["b-model".to_string()]);
        assert_eq!(router_a.chain(Role::Act), vec!["shared-fixer".to_string()]);
        assert_eq!(router_b.chain(Role::Act), vec!["shared-fixer".to_string()]);
    }

    #[test]
    fn apply_set_supported_keys() {
        // Fresh file: debug flip.
        let out = apply_set("", "options.debug", "true").unwrap();
        assert!(out.contains("debug = true"));
        // Role chain set + list trimming.
        let out = apply_set("", "roles.default", "a, b ,,c").unwrap();
        assert!(out.contains("default = [\"a\", \"b\", \"c\"]"), "{out}");
        // Permissions (empty clears).
        let out = apply_set("", "permissions.deny", "").unwrap();
        assert!(out.contains("deny = []"), "{out}");
        // Existing sections survive the edit.
        let out = apply_set("[options]\ndebug = false\n", "roles.review", "r1").unwrap();
        assert!(out.contains("debug = false"));
        assert!(out.contains("r1"));
    }

    #[test]
    fn apply_set_refusals_name_the_help() {
        for (k, v) in [
            ("options.debug", "maybe"),
            ("roles.frobnicate", "a"),
            ("roles.default", " , "),
            ("providers.oa", "x"),
            ("pins", "x"),
            ("bogus", "x"),
            ("a.b.c", "x"),
        ] {
            let err = apply_set("", k, v).unwrap_err();
            assert!(
                err.to_string().contains("supported keys") || err.to_string().contains("must be"),
                "{k}: {err}"
            );
        }
        // Corrupt existing file refused, not overwritten.
        assert!(apply_set("not toml {{{", "options.debug", "true").is_err());
    }

    #[test]
    fn config_set_round_trips_through_the_real_loader() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("u.toml");
        let project = dir.path().join(".polymorph").join("config.toml");
        let msg = apply_config_set(&user, &project, "roles.default", "m1,m2").unwrap();
        assert!(msg.contains("roles.default"), "{msg}");
        // Reload check at the CLI layer: the loader sees the edit.
        let cfg = polymorph_core::config::load(&user, &project).unwrap();
        assert_eq!(
            cfg.chain_for(polymorph_core::Role::Default),
            vec!["m1".to_string(), "m2".to_string()]
        );
        // Deny-beats-allow survives the agent path (Gate semantics owner: tools).
        apply_config_set(&user, &project, "permissions.deny", "bash:rm").unwrap();
        let cfg = polymorph_core::config::load(&user, &project).unwrap();
        assert!(cfg.permissions.deny.iter().any(|d| d == "bash:rm"));
        // show renders the merged file.
        let shown = render_config(
            &user,
            &project,
            &polymorph_core::config::CliOverrides::default(),
        )
        .unwrap();
        assert!(shown.contains("m1"));
    }

    #[tokio::test]
    async fn plan_show_renders_board_and_refuses_faults() {
        // Surfacing: a valid PLAN.md boards offline; missing and corrupt inputs fail naming the
        // path/line (never silent, never partial). the show path is async (session store); with no
        // --session the DB is never touched (any path goes).
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("unused.db");
        let plan = dir.path().join("PLAN.md");
        std::fs::write(
            &plan,
            "# Plan: t\n\n## [b] Second\nDeps: a\nCriteria:\nx\n\n## [a] First\nDeps: none\nCriteria:\ny\n",
        )
        .unwrap();
        run_plan_show(plan, &db, None).await.unwrap();
        let err = run_plan_show(dir.path().join("nope.md"), &db, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("nope.md"), "{err}");
        let bad = dir.path().join("bad.md");
        std::fs::write(&bad, "## [a] A\nDeps: none\n").unwrap();
        let err = run_plan_show(bad, &db, None).await.unwrap_err().to_string();
        assert!(err.contains("title"), "{err}");
    }

    #[tokio::test]
    async fn plan_source_prefers_checkpoint_then_session_then_file() {
        // Resolver contract: checkpoint > session > file; title always from the file; ghosts and
        // corrupt rows are hard errors.
        use polymorph_core::sessions::Store;
        use polymorph_tasks::{Task, TaskGraph};
        fn graph_with(id: &str, title: &str) -> TaskGraph {
            let mut g = TaskGraph::new();
            g.add_task(Task::new(id, title, "c\n", vec![])).unwrap();
            g
        }
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("s.db");
        let plan = dir.path().join("PLAN.md");
        std::fs::write(
            &plan,
            "# Plan: file-title\n\n## [a] File task\nDeps: none\nCriteria:\nfc\n",
        )
        .unwrap();
        let cp = dir.path().join("cp.json");
        graph_with("z", "Checkpoint task").save_json(&cp).unwrap();
        let store = Store::open(&db).await.unwrap();
        let sess = store.create_session("s").await.unwrap();
        store
            .save_plan(&sess.id, &graph_with("m", "Stored task"))
            .await
            .unwrap();
        // Checkpoint wins over everything; title still from the file.
        let (title, g, src) = resolve_plan_graph(&db, &plan, Some(&cp), Some(&sess.id), false)
            .await
            .unwrap();
        assert_eq!(
            (title.as_str(), src),
            ("file-title", PlanSource::Checkpoint)
        );
        assert!(g.get("z").is_some());
        // Session wins over the file when no checkpoint applies.
        let (title, g, src) = resolve_plan_graph(&db, &plan, None, Some(&sess.id), false)
            .await
            .unwrap();
        assert_eq!((title.as_str(), src), ("file-title", PlanSource::Session));
        assert_eq!(g.get("m").unwrap().title, "Stored task");
        // A live session with no saved plan falls back to the file.
        let fresh = store.create_session("fresh").await.unwrap();
        let (title, g, src) = resolve_plan_graph(&db, &plan, None, Some(&fresh.id), false)
            .await
            .unwrap();
        assert_eq!((title.as_str(), src), ("file-title", PlanSource::File));
        assert!(g.get("a").is_some());
        // Ghost sessions refuse on the read-only path (never strand work on
        // a dead id); the drive path initializes instead (init-on-first-use).
        let err = resolve_plan_graph(&db, &plan, None, Some("ghost"), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("ghost"), "{err}");
        let (title, g, src) = resolve_plan_graph(&db, &plan, None, Some("fresh-slot"), true)
            .await
            .unwrap();
        assert_eq!((title.as_str(), src), ("file-title", PlanSource::File));
        assert!(g.get("a").is_some());
        let back = Store::open(&db)
            .await
            .unwrap()
            .load_plan("fresh-slot")
            .await
            .unwrap();
        assert!(back.is_none(), "init creates the session, stores no plan");
    }

    #[test]
    fn providers_list_names_sources_never_values() {
        let mut cfg = polymorph_core::config::PolymorphConfig::default();
        cfg.providers.push(polymorph_core::config::ProviderEntry {
            id: "oa".into(),
            base_url: "https://example.invalid".into(),
            api_key_env: Some("POLYMORPH_TEST_RENDER_ENV".into()),
            api_key_cmd: Some("echo must-not-appear".into()),
            models: vec!["m".into()],
            ..Default::default()
        });
        let out = render_providers(&cfg);
        assert!(out.contains("oa"));
        assert!(out.contains("env:POLYMORPH_TEST_RENDER_ENV"));
        assert!(out.contains("cmd"));
        assert!(!out.contains("must-not-appear-value"));
        // Empty registry says ambient-only.
        let empty = polymorph_core::config::PolymorphConfig::default();
        assert!(render_providers(&empty).contains("ambient"));
    }

    #[test]
    fn models_list_serves_fallback_without_cache() {
        let out = render_models(None).unwrap();
        assert!(out.contains("glm-5.3"));
        assert!(out.contains("muse-spark-1.3"));
    }

    #[tokio::test]
    async fn sessions_commands_hit_the_real_store() {
        use polymorph_core::sessions::Store;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("s.db");
        // Seed one session straight through the store.
        let id = Store::open(&db)
            .await
            .unwrap()
            .create_session("seed")
            .await
            .unwrap()
            .id;
        // list / switch / delete all succeed against the same file.
        run_sessions(SessionsCmd::List, &db).await.unwrap();
        run_sessions(SessionsCmd::Switch { id: id.clone() }, &db)
            .await
            .unwrap();
        run_sessions(SessionsCmd::Delete { id: id.clone() }, &db)
            .await
            .unwrap();
        // Ghost ids fail with useful errors, not panics.
        assert!(
            run_sessions(SessionsCmd::Switch { id: "ghost".into() }, &db)
                .await
                .is_err()
        );
        assert!(run_sessions(SessionsCmd::Delete { id }, &db).await.is_err());
    }

    /// Verify a prompt-pack manifest: every listed pack exists with matching sha256, and every
    /// `.md` under the packs dir is listed (no shadow packs). Pure over injected read/list fns so
    /// fixtures prove both accept and reject directions; the live test runs it on disk.
    fn verify_prompt_manifest(
        manifest_toml: &str,
        read_file: &dyn Fn(&str) -> Option<Vec<u8>>,
        list_md_files: &dyn Fn() -> Vec<String>,
    ) -> anyhow::Result<()> {
        use sha2::{Digest, Sha256};
        let doc: toml::Value = manifest_toml
            .parse()
            .map_err(|e| anyhow::anyhow!("manifest is not valid TOML: {e}"))?;
        let packs = doc
            .get("packs")
            .and_then(toml::Value::as_table)
            .ok_or_else(|| anyhow::anyhow!("manifest has no [packs.*] rows"))?;
        let mut listed = std::collections::BTreeSet::new();
        for (name, row) in packs {
            let path = row
                .get("path")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("pack {name} has no path"))?;
            let want = row
                .get("sha256")
                .and_then(toml::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("pack {name} has no sha256"))?;
            let bytes =
                read_file(path).ok_or_else(|| anyhow::anyhow!("pack {name} missing: {path}"))?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let got = format!("{:x}", hasher.finalize());
            if got != want {
                anyhow::bail!("pack {name} drifted: {path} (manifest stale)");
            }
            listed.insert(path.to_string());
        }
        for found in list_md_files() {
            if !listed.contains(&found) {
                anyhow::bail!("shadow pack (unlisted .md): {found}");
            }
        }
        Ok(())
    }

    /// Recursive `.md` collector returning manifest-style (`/`-joined)
    /// paths relative to `root` (std only — no walkdir dep for one gate).
    fn collect_pack_md_files(prompts_dir: &std::path::Path, root: &std::path::Path) -> Vec<String> {
        fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
            let entries = std::fs::read_dir(dir).unwrap();
            for entry in entries {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
                    let rel = path.strip_prefix(root).unwrap();
                    out.push(
                        rel.components()
                            .map(|c| c.as_os_str().to_string_lossy().into_owned())
                            .collect::<Vec<_>>()
                            .join("/"),
                    );
                }
            }
        }
        let mut out = Vec::new();
        walk(prompts_dir, root, &mut out);
        out
    }

    fn manifest_fixture_sha(body: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(body.as_bytes());
        format!("{:x}", hasher.finalize())
    }

    #[test]
    fn prompt_manifest_gate_rejects_every_drift_direction() {
        let body = "# pack\nBe strict.\n";
        let good_hex = manifest_fixture_sha(body);
        let manifest =
            format!("[packs.demo]\npath = \"prompts/demo/r.md\"\nsha256 = \"{good_hex}\"\n");
        let read_ok = |_: &str| Some(body.as_bytes().to_vec());
        let list_ok = || vec!["prompts/demo/r.md".to_string()];
        // Accept direction: exact manifest passes.
        verify_prompt_manifest(&manifest, &read_ok, &list_ok).unwrap();
        // Tampered bytes fail, naming the pack.
        let read_evil = |_: &str| Some(b"# pack\nBe lax.\n".to_vec());
        let err = verify_prompt_manifest(&manifest, &read_evil, &list_ok).unwrap_err();
        assert!(err.to_string().contains("demo"), "{err}");
        // Missing file fails, naming the path.
        let read_gone = |_: &str| None;
        let err = verify_prompt_manifest(&manifest, &read_gone, &list_ok).unwrap_err();
        assert!(err.to_string().contains("prompts/demo/r.md"), "{err}");
        // Stale hash row fails.
        let stale = manifest.replace(&good_hex, &"0".repeat(64));
        let err = verify_prompt_manifest(&stale, &read_ok, &list_ok).unwrap_err();
        assert!(err.to_string().contains("drifted"), "{err}");
        // Shadow (unlisted).md fails.
        let list_shadow = || {
            vec![
                "prompts/demo/r.md".to_string(),
                "prompts/demo/evil.md".to_string(),
            ]
        };
        let err = verify_prompt_manifest(&manifest, &read_ok, &list_shadow).unwrap_err();
        assert!(err.to_string().contains("evil.md"), "{err}");
    }

    #[test]
    fn prompt_manifest_matches_disk() {
        // Live gate: the committed manifest describes the committed packs.
        // CWD-independent (absolute from the crate manifest dir).
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../");
        let text = std::fs::read_to_string(root.join("prompts.toml")).unwrap();
        let prompts_dir = root.join("crates/polymorph-prompts/prompts");
        verify_prompt_manifest(&text, &|p| std::fs::read(root.join(p)).ok(), &|| {
            collect_pack_md_files(&prompts_dir, &root)
        })
        .unwrap();
    }

    #[test]
    fn plan_pack_demands_bare_section() {
        // Pin: the plan fixer must emit a bare `## [id]` section that `apply_section` accepts (
        // refused prose). Pin phrases, not the full file — prose may evolve, the contract may not.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../");
        let text = std::fs::read_to_string(
            root.join("crates/polymorph-prompts/prompts/glm/glm-5.3/plan.md"),
        )
        .unwrap();
        for phrase in [
            "ONE task section",
            "ONLY the rewritten section",
            "exactly one",
            "## [id]",
            "Status:",
            "Deps:",
            "Criteria:",
            "no code fences",
            "no `# Plan:` title",
            "no extra sections",
            "## [a] First step",
        ] {
            assert!(text.contains(phrase), "plan pack missing {phrase:?}");
        }
    }

    /// Scripted reviewer (local copy): pops one verdict per
    /// round; exhaustion panics (test bug, loud — loop.rs precedent).
    struct DriveReviewer {
        script:
            std::sync::Mutex<Vec<Result<polymorph_core::Verdict, polymorph_review::ReviewerError>>>,
    }

    #[async_trait::async_trait]
    impl polymorph_review::Reviewer for DriveReviewer {
        async fn review(
            &self,
            _input: polymorph_review::ReviewerInput,
        ) -> Result<polymorph_core::Verdict, polymorph_review::ReviewerError> {
            self.script.lock().unwrap().pop().expect("script exhausted")
        }
    }

    struct DriveExecutor {
        fix_to: String,
    }

    #[async_trait::async_trait]
    impl polymorph_review::Executor for DriveExecutor {
        async fn execute(&self, _input: polymorph_review::ExecutorInput) -> anyhow::Result<String> {
            Ok(self.fix_to.clone())
        }
    }

    fn drive_fail(issue: &str) -> polymorph_core::Verdict {
        polymorph_core::Verdict {
            verdict: polymorph_core::VerdictKind::Fail,
            findings: vec![polymorph_core::Finding {
                severity: polymorph_core::Severity::P1,
                file: "a.rs".into(),
                line: Some(1),
                issue: issue.into(),
                proposed_fix: "fix".into(),
            }],
            confidence: 0.8,
        }
    }

    fn drive_pass() -> polymorph_core::Verdict {
        polymorph_core::Verdict {
            verdict: polymorph_core::VerdictKind::Pass,
            findings: vec![],
            confidence: 0.9,
        }
    }

    async fn drive_report(
        script: Vec<Result<polymorph_core::Verdict, polymorph_review::ReviewerError>>,
        max: u32,
    ) -> polymorph_review::LoopReport {
        let r = DriveReviewer {
            script: std::sync::Mutex::new(script.into_iter().rev().collect()),
        };
        let e = DriveExecutor {
            fix_to: "fixed".into(),
        };
        let cfg = polymorph_core::LoopConfig {
            max_iterations: max,
            ..Default::default()
        };
        polymorph_review::run_loop(
            &cfg,
            "goal",
            "criteria",
            "artifact",
            polymorph_review::LoopMode::Act,
            &r,
            &e,
        )
        .await
    }

    #[tokio::test]
    async fn drive_events_fail_then_pass() {
        // Genuine loop output (fail → fix → pass), translated exactly.
        let rep = drive_report(vec![Ok(drive_fail("bug")), Ok(drive_pass())], 3).await;
        assert!(matches!(
            rep.outcome,
            polymorph_review::Outcome::Passed { .. }
        ));
        let evs = report_to_events(&rep, 3);
        // RoundStarted + Verdict × 2 rounds + 1 finding + Finished.
        assert_eq!(evs.len(), 2 + 2 + 1 + 1);
        let v = events_json_value(&evs);
        let arr = v.as_array().unwrap();
        assert_eq!(arr[0]["type"], serde_json::json!("round_started"));
        assert_eq!(arr[1]["type"], serde_json::json!("verdict"));
        assert_eq!(arr[1]["passed"], serde_json::json!(false));
        assert_eq!(arr[2]["type"], serde_json::json!("finding"));
        assert_eq!(arr[5]["type"], serde_json::json!("finished"));
        assert_eq!(arr[5]["verdict"], serde_json::json!("PASSED"));
    }

    #[tokio::test]
    async fn drive_events_escalate_maps_halted() {
        let rep = drive_report(
            vec![
                Ok(drive_fail("x")),
                Ok(drive_fail("x")),
                Ok(drive_fail("x")),
            ],
            2,
        )
        .await;
        assert!(matches!(
            rep.outcome,
            polymorph_review::Outcome::Escalated { .. }
        ));
        let evs = report_to_events(&rep, 2);
        let v = events_json_value(&evs);
        let last = v.as_array().unwrap().last().unwrap();
        assert_eq!(last["type"], serde_json::json!("halted"));
        assert!(
            last["reason"].as_str().unwrap().contains("MaxIterations"),
            "{last}"
        );
    }

    #[test]
    fn drive_flags_parse() {
        // `review drive` = ReviewRunArgs + --events-json.
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "drive",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--events-json",
            "ev.json",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Drive { args, events_json },
            }) => {
                assert_eq!(args.goal.as_deref(), Some("g"));
                assert_eq!(events_json.unwrap(), std::path::PathBuf::from("ev.json"));
                // The verify gate is off unless asked for.
                assert!(args.verify_cmd.is_empty());
                assert_eq!(args.verify_timeout_secs, None);
                // No flag = the per-command default.
                assert_eq!(args.on_fail, None);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    /// `--on-fail` takes exactly rollback|keep; the flag beats config, drives default to `[agent]
    /// drive_on_fail`, `run` keeps.
    #[test]
    fn on_fail_flag_and_defaults() {
        use polymorph_review::OnFail;
        let parse = |mode: &str| {
            Cli::try_parse_from([
                "polymorph",
                "review",
                "run",
                "--goal",
                "g",
                "--artifact-file",
                "a.txt",
                "--on-fail",
                mode,
            ])
        };
        let Ok(Cli {
            command:
                Some(Commands::Review {
                    cmd: ReviewCmd::Run { args },
                }),
            ..
        }) = parse("keep")
        else {
            panic!("--on-fail keep parses");
        };
        assert_eq!(args.on_fail.as_deref(), Some("keep"));
        assert!(parse("discard").is_err());
        assert_eq!(
            resolve_on_fail(None, true, "rollback").unwrap(),
            OnFail::Rollback
        );
        assert_eq!(resolve_on_fail(None, true, "keep").unwrap(), OnFail::Keep);
        assert_eq!(
            resolve_on_fail(None, false, "rollback").unwrap(),
            OnFail::Keep
        );
        assert_eq!(
            resolve_on_fail(Some("rollback"), false, "keep").unwrap(),
            OnFail::Rollback
        );
        assert_eq!(
            resolve_on_fail(Some("keep"), true, "rollback").unwrap(),
            OnFail::Keep
        );
        let err = resolve_on_fail(None, true, "rollbak")
            .unwrap_err()
            .to_string();
        assert!(err.contains("drive_on_fail"), "{err}");
    }

    /// The rollback report rides the `halted` event as one additive key; other events and a passing
    /// file are untouched.
    #[test]
    fn rollback_attaches_to_the_halted_event_only() {
        let report = polymorph_review::LoopReport {
            outcome: polymorph_review::Outcome::Escalated {
                reason: polymorph_review::EscalateReason::MaxIterations,
                rounds: 1,
            },
            rounds_log: Vec::new(),
            surviving: Vec::new(),
            usage: None,
            by_role: std::collections::BTreeMap::new(),
            tokens_estimated: false,
        };
        let mut events = report_to_events(&report, 3);
        events.push(polymorph_drive::DriveEvent::budget(1, 3, 0, 30));
        let mut v = events_json_value(&events);
        let rollback = polymorph_review::RollbackReport {
            restored: vec!["a.rs".into()],
            ..Default::default()
        };
        attach_rollback(&mut v, &rollback);
        assert_eq!(v[0]["type"], "halted");
        assert_eq!(v[0]["reason"], "MaxIterations");
        assert_eq!(v[0]["rollback"]["restored"][0], "a.rs");
        assert!(v[1].get("rollback").is_none());
    }

    /// `--verify-cmd` repeats in order (quotes and spaces kept verbatim for the shell), `--verify-
    /// timeout-secs` is optional.
    #[test]
    fn verify_cmd_flags_parse_in_order() {
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "run",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--verify-cmd",
            "cargo build",
            "--verify-cmd",
            "cargo test -- --exact \"a b\"",
            "--verify-timeout-secs",
            "90",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Run { args },
            }) => {
                assert_eq!(
                    args.verify_cmd,
                    ["cargo build", "cargo test -- --exact \"a b\""]
                );
                assert_eq!(args.verify_timeout_secs, Some(90));
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    /// A seeded round's verdict event says it was harness-synthesized; unseeded drives keep byte-
    /// identical events.
    #[tokio::test]
    async fn drive_events_mark_synthesized_round_only() {
        let cfg = polymorph_core::LoopConfig {
            max_iterations: 3,
            ..Default::default()
        };
        let run = |seed: Option<polymorph_review::RoundSeed>| {
            let cfg = cfg.clone();
            async move {
                let r = DriveReviewer {
                    script: std::sync::Mutex::new(vec![Ok(drive_pass()), Ok(drive_fail("bug"))]),
                };
                let e = DriveExecutor {
                    fix_to: "fixed".into(),
                };
                polymorph_review::run_loop_seeded(
                    &cfg,
                    "goal",
                    "criteria",
                    "",
                    polymorph_review::LoopMode::Act,
                    &r,
                    &e,
                    seed,
                )
                .await
            }
        };
        let plain = drive_report(vec![Ok(drive_fail("bug")), Ok(drive_pass())], 3).await;
        let plain_json = events_json_value(&report_to_events(&plain, 3)).to_string();
        let unseeded = run(None).await;
        assert_eq!(
            events_json_value(&report_to_events(&unseeded, 3)).to_string(),
            plain_json
        );
        assert!(
            plain_json.contains("\"summary\":\"findings=1\""),
            "{plain_json}"
        );
        assert!(!plain_json.contains("synthesized"), "{plain_json}");
        // Seeded: round 1 is the harness finding, then the reviewer's fail;
        // the label and the additive `synthesized` key name the seed rule.
        for (kind, label, wire) in [
            (polymorph_review::SeedKind::Create, "CREATE", "create"),
            (polymorph_review::SeedKind::Start, "START", "start"),
        ] {
            let seeded = run(Some(polymorph_review::RoundSeed {
                kind,
                findings: drive_fail("create a.rs").findings,
            }))
            .await;
            let v = events_json_value(&report_to_events(&seeded, 3));
            let arr = v.as_array().unwrap();
            assert_eq!(arr[1]["type"], serde_json::json!("verdict"));
            assert_eq!(arr[1]["round"], serde_json::json!(1));
            assert_eq!(
                arr[1]["summary"],
                serde_json::json!(format!(
                    "findings=1 (harness-synthesized {label} finding; no reviewer call)"
                ))
            );
            assert_eq!(arr[1]["synthesized"], serde_json::json!(wire));
            assert!(arr[1].get("invalid").is_none());
            assert_eq!(arr[4]["type"], serde_json::json!("verdict"));
            assert_eq!(arr[4]["summary"], serde_json::json!("findings=1"));
            assert!(arr[4].get("synthesized").is_none());
        }
    }

    /// An Invalid round's `verdict` event carries `invalid: true` and a
    /// bounded one-line `parse_error`, and its summary says why; every
    /// other verdict event keeps exactly its four keys.
    #[tokio::test]
    async fn drive_events_mark_invalid_round_with_reason() {
        let long = format!("verdict is not JSON:\n{}", "x".repeat(400));
        let report = drive_report(
            vec![
                Err(polymorph_review::ReviewerError::Invalid(long)),
                Ok(drive_fail("bug")),
                Ok(drive_pass()),
            ],
            3,
        )
        .await;
        let v = events_json_value(&report_to_events(&report, 3));
        let arr = v.as_array().unwrap();
        assert_eq!(arr[1]["type"], serde_json::json!("verdict"));
        assert_eq!(arr[1]["passed"], serde_json::json!(false));
        assert_eq!(arr[1]["invalid"], serde_json::json!(true));
        let reason = arr[1]["parse_error"].as_str().unwrap();
        assert!(reason.starts_with("verdict is not JSON: xxx"), "{reason}");
        assert!(reason.ends_with('\u{2026}'), "{reason}");
        assert_eq!(reason.chars().count(), MAX_INVALID_REASON_CHARS + 1);
        assert_eq!(
            arr[1]["summary"],
            serde_json::json!(format!(
                "findings=0 (unparseable reviewer verdict: {reason})"
            ))
        );
        assert!(arr[1].get("synthesized").is_none());
        let verdicts: Vec<_> = arr.iter().filter(|e| e["type"] == "verdict").collect();
        assert_eq!(verdicts.len(), 3);
        for ok in &verdicts[1..] {
            assert_eq!(ok.as_object().unwrap().len(), 4, "{ok}");
        }
        assert_eq!(verdicts[1]["summary"], serde_json::json!("findings=1"));
    }

    /// The seed follows the CREATE-note condition and both opt-outs (`--no-create-seed`, `[agent]
    /// create_seed = false`).
    #[test]
    fn live_create_seed_follows_create_condition_and_opt_out() {
        let dir = tempfile::tempdir().unwrap();
        let wd = polymorph_delegate::WorkdirSpec::InPlace(dir.path().to_path_buf());
        let ghost = std::path::Path::new("ghost.rs");
        let seed = live_create_seed(false, &wd, ghost, "").expect("seed");
        assert_eq!(seed.kind, polymorph_review::SeedKind::Create);
        assert_eq!(seed.findings.len(), 1);
        assert_eq!(seed.findings[0].file, "ghost.rs");
        assert!(live_create_seed(true, &wd, ghost, "").is_none());
        assert!(live_create_seed(false, &wd, ghost, "body").is_none());
        std::fs::write(dir.path().join("empty.rs"), "").unwrap();
        assert!(live_create_seed(false, &wd, std::path::Path::new("empty.rs"), "").is_none());
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "drive",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
            "--no-create-seed",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Drive { args, .. },
            }) => assert!(args.no_create_seed),
            other => panic!("wrong command: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "run",
            "--goal",
            "g",
            "--artifact-file",
            "a.txt",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Run { args },
            }) => assert!(!args.no_create_seed),
            other => panic!("wrong command: {other:?}"),
        }
    }

    /// `--artifact-files` repeats, `--diff` takes an optional base (HEAD when bare), and either one
    /// makes `--artifact-file` optional; with none of the three the run is refused by clap.
    #[test]
    fn artifact_set_flags_parse() {
        let parse = |extra: &[&str]| {
            let mut argv = vec!["polymorph", "review", "drive", "--goal", "g"];
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv).map(|cli| match cli.command {
                Some(Commands::Review {
                    cmd: ReviewCmd::Drive { args, .. },
                }) => args,
                other => panic!("wrong command: {other:?}"),
            })
        };
        let args = parse(&[
            "--artifact-files",
            "a.rs",
            "--artifact-files",
            "src/*.rs",
            "--diff",
        ])
        .unwrap();
        assert_eq!(args.artifact_file, None);
        assert_eq!(args.artifact_files, ["a.rs", "src/*.rs"]);
        assert_eq!(args.diff.as_deref(), Some("HEAD"));
        let args = parse(&["--diff", "main", "--artifact-file", "x.rs"]).unwrap();
        assert_eq!(args.diff.as_deref(), Some("main"));
        assert_eq!(args.artifact_file, Some(std::path::PathBuf::from("x.rs")));
        let args = parse(&["--diff", "--max-rounds", "2"]).unwrap();
        assert_eq!(args.diff.as_deref(), Some("HEAD"));
        assert_eq!(args.max_rounds, 2);
        // Single-file mode is unchanged: no set flags, no set.
        let args = parse(&["--artifact-file", "x.rs"]).unwrap();
        assert!(args.artifact_files.is_empty() && args.diff.is_none());
        assert!(parse(&[]).is_err());
    }

    /// No set flag → `None` (single-file path, byte for byte); otherwise `--artifact-file` leads,
    /// then `--artifact-files` in order.
    #[test]
    fn live_artifact_set_orders_members() {
        let file = std::path::Path::new("main.rs");
        assert_eq!(live_artifact_set(Some(file), &[], None), None);
        let set = live_artifact_set(Some(file), &["b.rs".into(), "c/*.rs".into()], None).unwrap();
        assert_eq!(set.declared, ["main.rs", "b.rs", "c/*.rs"]);
        assert_eq!(set.diff_base, None);
        let set = live_artifact_set(None, &[], Some("HEAD~1")).unwrap();
        assert!(set.declared.is_empty());
        assert_eq!(set.diff_base.as_deref(), Some("HEAD~1"));
    }

    /// `--reviewer-tools` parses (off by default).
    #[test]
    fn reviewer_tools_flag_parses() {
        let parse = |extra: &[&str]| {
            let mut argv = vec!["polymorph", "review", "run", "--goal", "g"];
            argv.extend_from_slice(extra);
            match Cli::try_parse_from(argv).unwrap().command {
                Some(Commands::Review {
                    cmd: ReviewCmd::Run { args },
                }) => args,
                other => panic!("wrong command: {other:?}"),
            }
        };
        assert!(!parse(&["--artifact-file", "a.rs"]).reviewer_tools);
        assert!(parse(&["--artifact-file", "a.rs", "--reviewer-tools"]).reviewer_tools);
    }

    /// `--repo` test repo: local identity, byte-stable checkouts, a
    /// committed baseline (`src/main.rs`, `src/lib.rs`, an empty
    /// `empty.rs`, `docs/a.md`) plus operator state the drive must never
    /// touch: a staged edit and an untracked file.
    fn repo_fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["config", "user.name", "t"],
            &["config", "user.email", "t@t"],
            &["config", "core.autocrlf", "false"],
        ] {
            git_out(d, args);
        }
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("docs")).unwrap();
        std::fs::write(d.join("src/main.rs"), "fn main() { old(); }\n").unwrap();
        std::fs::write(d.join("src/lib.rs"), "pub fn old() {}\n").unwrap();
        std::fs::write(d.join("empty.rs"), "").unwrap();
        std::fs::write(d.join("docs/a.md"), "# a\n").unwrap();
        git_out(d, &["add", "-A"]);
        git_out(d, &["commit", "-q", "-m", "base"]);
        std::fs::write(d.join("docs/a.md"), "# a (operator wip)\n").unwrap();
        git_out(d, &["add", "docs/a.md"]);
        std::fs::write(d.join("scratch.txt"), "operator notes\n").unwrap();
        dir
    }

    fn git_out(dir: &std::path::Path, args: &[&str]) -> String {
        let out = polymorph_core::git_safe::git_std_command(
            Some(dir),
            &polymorph_core::env_scrub::EnvScrubPolicy::default(),
        )
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Operator-visible repo state: status, index, every fixture file.
    fn operator_state(dir: &std::path::Path) -> Vec<String> {
        let mut state = vec![
            git_out(dir, &["status", "--porcelain"]),
            git_out(dir, &["diff", "--cached"]),
            git_out(dir, &["rev-parse", "HEAD"]),
        ];
        for f in [
            "src/main.rs",
            "src/lib.rs",
            "empty.rs",
            "docs/a.md",
            "scratch.txt",
        ] {
            state.push(std::fs::read_to_string(dir.join(f)).unwrap());
        }
        for f in ["src/helper.rs", "src/extra.rs", ".polymorph"] {
            assert!(!dir.join(f).exists(), "{f} leaked into the operator tree");
        }
        state
    }

    /// No worktree but the main one and no branch but `main`.
    fn assert_no_worktree_litter(dir: &std::path::Path) {
        let list = git_out(dir, &["worktree", "list"]);
        assert_eq!(list.lines().count(), 1, "{list}");
        assert_eq!(git_out(dir, &["branch", "--list"]).trim(), "* main");
    }

    /// `review run` args for a `--repo` drive on `repo` (packs by absolute
    /// path, so the test never depends on the cwd).
    fn repo_run_args(repo: &std::path::Path, extra: &[&str]) -> Box<ReviewRunArgs> {
        let pack = |rel: &str| {
            format!(
                "{}/../../crates/polymorph-prompts/prompts/{rel}",
                env!("CARGO_MANIFEST_DIR")
            )
        };
        let (review, act, plan) = (
            pack("muse/muse-spark-1.3/review.md"),
            pack("glm/glm-5.3/act.md"),
            pack("glm/glm-5.3/plan.md"),
        );
        let repo = repo.to_string_lossy().into_owned();
        let mut argv = vec![
            "polymorph",
            "review",
            "run",
            "--goal",
            "call new()",
            "--repo",
            &repo,
            "--review-pack",
            &review,
            "--exec-pack",
            &act,
            "--plan-pack",
            &plan,
        ];
        argv.extend_from_slice(extra);
        match Cli::try_parse_from(argv).unwrap().command {
            Some(Commands::Review {
                cmd: ReviewCmd::Run { args },
            }) => args,
            other => panic!("wrong command: {other:?}"),
        }
    }

    /// One recorded child turn: its workdir, brief, and the files it read.
    #[derive(Debug, Clone)]
    struct SeenTurn {
        workdir: std::path::PathBuf,
        brief: String,
        reads: Vec<(String, Option<String>)>,
    }

    fn read_all(workdir: &std::path::Path, files: &[String]) -> Vec<(String, Option<String>)> {
        files
            .iter()
            .map(|f| (f.clone(), std::fs::read_to_string(workdir.join(f)).ok()))
            .collect()
    }

    /// Reviewer stand-in (what a tool reviewer reads, from its workdir):
    /// answers the scripted verdicts in order, reading `files` (plus the
    /// spill path once the fixer has made one) every call.
    struct RepoReviewer {
        verdicts: std::sync::Mutex<std::collections::VecDeque<&'static str>>,
        files: Vec<String>,
        spill: std::sync::Arc<std::sync::Mutex<Option<String>>>,
        seen: std::sync::Mutex<Vec<SeenTurn>>,
    }

    #[async_trait::async_trait]
    impl polymorph_delegate::TurnRunner for RepoReviewer {
        async fn run_turn(
            &self,
            ctx: polymorph_delegate::TurnContext,
        ) -> anyhow::Result<polymorph_delegate::TurnOutput> {
            let mut files = self.files.clone();
            files.extend(self.spill.lock().unwrap().clone());
            self.seen.lock().unwrap().push(SeenTurn {
                reads: read_all(&ctx.workdir, &files),
                workdir: ctx.workdir.clone(),
                brief: ctx.brief.clone(),
            });
            let verdict = self.verdicts.lock().unwrap().pop_front().unwrap();
            Ok(polymorph_delegate::TurnOutput {
                text: verdict.to_string(),
                summary: "stub review".to_string(),
                tool_calls: 0,
                done: true,
                data: Some(serde_json::json!({ "verdict_text": verdict })),
                usage: None,
            })
        }
    }

    /// Fixer stand-in with file tools: turn 1 rewrites `src/main.rs`,
    /// creates `src/helper.rs` and spills a tool output (as `bash` does);
    /// later turns only read (round 1's edits and the spill must persist).
    struct RepoFixer {
        spill: std::sync::Arc<std::sync::Mutex<Option<String>>>,
        seen: std::sync::Mutex<Vec<SeenTurn>>,
    }

    #[async_trait::async_trait]
    impl polymorph_delegate::TurnRunner for RepoFixer {
        async fn run_turn(
            &self,
            ctx: polymorph_delegate::TurnContext,
        ) -> anyhow::Result<polymorph_delegate::TurnOutput> {
            let first = self.seen.lock().unwrap().is_empty();
            let mut files = vec!["src/main.rs".to_string(), "src/helper.rs".to_string()];
            files.extend(self.spill.lock().unwrap().clone());
            self.seen.lock().unwrap().push(SeenTurn {
                reads: read_all(&ctx.workdir, &files),
                workdir: ctx.workdir.clone(),
                brief: ctx.brief.clone(),
            });
            let mut mutated: Vec<&str> = Vec::new();
            if first {
                std::fs::write(ctx.workdir.join("src/main.rs"), "fn main() { new(); }\n")?;
                std::fs::write(ctx.workdir.join("src/helper.rs"), "pub fn new() {}\n")?;
                let shown = polymorph_tools::output::save_text(
                    &ctx.workdir,
                    "log",
                    "SPILLED TOOL OUTPUT\n",
                    200,
                )?;
                *self.spill.lock().unwrap() = Some(shown);
                mutated = vec!["src/main.rs", "src/helper.rs"];
            }
            Ok(polymorph_delegate::TurnOutput {
                text: "done".to_string(),
                summary: "stub fix".to_string(),
                tool_calls: 0,
                done: true,
                data: Some(serde_json::json!({
                    "artifact": "edited the files",
                    "mutated_files": first,
                    "mutated_paths": mutated,
                })),
                usage: None,
            })
        }
    }

    const REPO_PASS: &str = r#"{"verdict":"pass","findings":[],"confidence":0.9}"#;
    const REPO_FAIL_1: &str = r#"{"verdict":"fail","findings":[{"severity":"P1","file":"src/main.rs","line":1,"issue":"main calls old()","proposed_fix":"call new()"}],"confidence":0.8}"#;
    const REPO_FAIL_2: &str = r#"{"verdict":"fail","findings":[{"severity":"P2","file":"src/helper.rs","line":1,"issue":"helper lacks docs","proposed_fix":"add a doc line"}],"confidence":0.8}"#;

    /// `--repo` end to end through the real CLI wiring (stub models in
    /// place of the live runners): one drive tree serves every fix turn and
    /// review; the artifact grades from it, peripheral files carry content
    /// (no SKIPPED), the reviewer reads the fixer's edits and the round-1
    /// spill, round 2's fixer still sees round 1's edits, rollback stays
    /// off, and finishing leaves the operator's tree, index and branches
    /// exactly as they were, with no worktree behind.
    #[tokio::test]
    async fn repo_drive_shares_one_live_tree_and_leaves_operator_untouched() {
        let repo = repo_fixture();
        let before = operator_state(repo.path());
        let args = repo_run_args(
            repo.path(),
            &[
                "--artifact-file",
                "src/main.rs",
                "--reviewer-tools",
                "--tools",
                "--on-fail",
                "rollback",
            ],
        );
        let entry = LoopEntry {
            drive: true,
            events_json: None,
        };
        let mut parts = prepare_live_loop(&args, &Default::default(), entry)
            .await
            .unwrap();
        // The operator's tree is never written, so no ledger.
        assert!(parts.restore.is_none());
        let tree = parts.drive_tree.as_ref().unwrap().path().to_path_buf();
        assert!(tree.join("src/main.rs").exists());
        assert_eq!(parts.artifact, "fn main() { old(); }\n");
        let spill = std::sync::Arc::new(std::sync::Mutex::new(None));
        let reviewer = std::sync::Arc::new(RepoReviewer {
            verdicts: std::sync::Mutex::new([REPO_FAIL_1, REPO_FAIL_2, REPO_PASS].into()),
            files: vec!["src/main.rs".into(), "src/helper.rs".into()],
            spill: spill.clone(),
            seen: Default::default(),
        });
        let fixer = std::sync::Arc::new(RepoFixer {
            spill: spill.clone(),
            seen: Default::default(),
        });
        parts.reviewer.inner.runner = reviewer.clone();
        parts.executor.runner = fixer.clone();
        let report = parts.run().await;
        assert_eq!(
            report.outcome,
            polymorph_review::Outcome::Passed { rounds: 3 },
            "{report:?}"
        );
        let reviews = reviewer.seen.lock().unwrap().clone();
        let fixes = fixer.seen.lock().unwrap().clone();
        assert_eq!((reviews.len(), fixes.len()), (3, 2));
        for turn in reviews.iter().chain(&fixes) {
            assert_eq!(turn.workdir, tree, "every child works in the drive tree");
        }
        let spilled = spill.lock().unwrap().clone().unwrap();
        assert!(spilled.starts_with(".polymorph/tool-output/"), "{spilled}");
        // Round 2 grades round 1's edits from the tree: artifact from
        // disk, the peripheral file with content, never SKIPPED.
        let brief = &reviews[1].brief;
        assert!(brief.contains("fn main() { new(); }"), "{brief}");
        assert!(
            brief.contains(polymorph_review::PERIPHERAL_HEADER),
            "{brief}"
        );
        assert!(brief.contains("--- src/helper.rs: FULL"), "{brief}");
        assert!(!brief.contains(": SKIPPED ("), "{brief}");
        // Harness evidence stats the finding's file in the tree too.
        assert!(brief.contains("- src/main.rs: EXISTS (1 lines)"), "{brief}");
        // The reviewer reads the fixer's edits and its spill by path.
        let read = |t: &SeenTurn, f: &str| {
            t.reads
                .iter()
                .find(|(p, _)| p == f)
                .and_then(|(_, c)| c.clone())
        };
        assert_eq!(
            read(&reviews[1], "src/helper.rs").unwrap(),
            "pub fn new() {}\n"
        );
        assert_eq!(
            read(&reviews[1], &spilled).unwrap(),
            "SPILLED TOOL OUTPUT\n"
        );
        // The next fix round starts from round 1's tree, spill included.
        assert_eq!(
            read(&fixes[1], "src/main.rs").unwrap(),
            "fn main() { new(); }\n"
        );
        assert_eq!(read(&fixes[1], &spilled).unwrap(), "SPILLED TOOL OUTPUT\n");
        // Round 1 saw the operator's HEAD content, not its staged wip.
        assert_eq!(
            read(&reviews[0], "src/main.rs").unwrap(),
            "fn main() { old(); }\n"
        );
        parts.finish();
        assert!(!tree.exists());
        assert_no_worktree_litter(repo.path());
        assert_eq!(operator_state(repo.path()), before);
    }

    /// `--diff` + `--artifact-files` under `--repo`: the set is read from
    /// the drive tree after every fix turn, the default base is the drive's
    /// start commit, the tree's marker file is never a member, and an
    /// escalated drive discards the tree with the operator's state intact.
    #[tokio::test]
    async fn repo_drive_grades_diff_set_and_discards_on_escalate() {
        let repo = repo_fixture();
        let before = operator_state(repo.path());
        let start = git_out(repo.path(), &["rev-parse", "--short", "HEAD"]);
        let start = start.trim();
        let args = repo_run_args(
            repo.path(),
            &[
                "--diff",
                "--artifact-files",
                "docs/*.md",
                "--max-rounds",
                "2",
            ],
        );
        let mut parts = prepare_live_loop(&args, &Default::default(), LoopEntry::default())
            .await
            .unwrap();
        let tree = parts.drive_tree.as_ref().unwrap().path().to_path_buf();
        // Round 1: the committed doc (not the operator's staged wip), and
        // an empty diff vs the start commit.
        assert!(
            parts
                .artifact
                .contains(&format!("worktree diff vs {start}: 0 changed")),
            "{}",
            parts.artifact
        );
        assert!(parts.artifact.contains("1 | # a\n"), "{}", parts.artifact);
        let spill = std::sync::Arc::new(std::sync::Mutex::new(None));
        let reviewer = std::sync::Arc::new(RepoReviewer {
            verdicts: std::sync::Mutex::new([REPO_FAIL_1, REPO_FAIL_1].into()),
            files: Vec::new(),
            spill: spill.clone(),
            seen: Default::default(),
        });
        let fixer = std::sync::Arc::new(RepoFixer {
            spill,
            seen: Default::default(),
        });
        parts.reviewer.inner.runner = reviewer.clone();
        parts.executor.runner = fixer;
        let report = parts.run().await;
        assert!(
            matches!(report.outcome, polymorph_review::Outcome::Escalated { .. }),
            "{report:?}"
        );
        let reviews = reviewer.seen.lock().unwrap().clone();
        let brief = &reviews[1].brief;
        assert!(
            brief.contains(&format!("- src/main.rs: MODIFIED vs {start}")),
            "{brief}"
        );
        assert!(brief.contains("- src/helper.rs: UNTRACKED"), "{brief}");
        assert!(brief.contains("1 | fn main() { new(); }"), "{brief}");
        assert!(
            !brief.contains(polymorph_delegate::WORKTREE_MARKER),
            "{brief}"
        );
        assert!(!brief.contains(".polymorph/"), "{brief}");
        parts.finish();
        assert!(!tree.exists());
        assert_no_worktree_litter(repo.path());
        assert_eq!(operator_state(repo.path()), before);
    }

    /// CREATE detection reads the drive tree: a committed empty file stays review-first, a missing
    /// one seeds; an absolute path inside the repo re-spells repo-relative. A drive that errors out
    /// (here: dropped unfinished) still removes its tree.
    #[tokio::test]
    async fn repo_create_seed_sees_the_tree_and_drop_cleans_up() {
        let repo = repo_fixture();
        let before = operator_state(repo.path());
        let empty = repo.path().join("empty.rs").to_string_lossy().into_owned();
        let parts = prepare_live_loop(
            &repo_run_args(repo.path(), &["--artifact-file", &empty]),
            &Default::default(),
            LoopEntry::default(),
        )
        .await
        .unwrap();
        assert!(parts.seed.is_none(), "existing empty file is review-first");
        assert_eq!(
            parts.executor.artifact_path.as_deref(),
            Some(std::path::Path::new("empty.rs"))
        );
        let tree = parts.drive_tree.as_ref().unwrap().path().to_path_buf();
        drop(parts);
        assert!(!tree.exists(), "the guard removes the tree on any exit");
        assert_no_worktree_litter(repo.path());
        let parts = prepare_live_loop(
            &repo_run_args(repo.path(), &["--artifact-file", "src/new.rs"]),
            &Default::default(),
            LoopEntry::default(),
        )
        .await
        .unwrap();
        let seed = parts.seed.as_ref().expect("missing file seeds CREATE");
        assert_eq!(seed.findings[0].file, "src/new.rs");
        drop(parts);
        assert_no_worktree_litter(repo.path());
        assert_eq!(operator_state(repo.path()), before);
    }

    /// `--repo` path rules: relative stays, absolute inside re-spells
    /// (missing files through their parent), outside refuses; a non-repo
    /// refuses before any tree exists.
    #[tokio::test]
    async fn repo_paths_respell_and_refuse_outside() {
        let repo = repo_fixture();
        let root = repo.path();
        assert_eq!(repo_relative(root, "src/main.rs").unwrap(), "src/main.rs");
        let abs = root.join("src").join("main.rs");
        assert_eq!(
            repo_relative(root, &abs.to_string_lossy()).unwrap(),
            "src/main.rs"
        );
        let missing = root.join("src").join("new.rs");
        assert_eq!(
            repo_relative(root, &missing.to_string_lossy()).unwrap(),
            "src/new.rs"
        );
        let outside = tempfile::tempdir().unwrap();
        let err = repo_relative(root, &outside.path().join("x.rs").to_string_lossy()).unwrap_err();
        assert!(err.to_string().contains("outside --repo"), "{err}");
        for rel_escape in ["../secret.rs", "src/../../secret.rs", "src/../other/*.rs"] {
            let err = repo_relative(root, rel_escape).unwrap_err();
            assert!(
                err.to_string().contains("outside --repo"),
                "{rel_escape}: {err}"
            );
        }
        let parent = outside.path().join("wt");
        let err = open_drive_tree(outside.path(), &parent).await.unwrap_err();
        assert!(err.to_string().contains("is not a git repo"), "{err}");
        assert!(!parent.exists());
    }

    /// Tool reviewer reports pair off with the rounds that called the reviewer (a seeded round has
    /// none) and ride the `verdict` events as one additive key; off, events are unchanged.
    #[tokio::test]
    async fn review_tool_reports_attach_to_reviewed_rounds_only() {
        let cfg = polymorph_core::LoopConfig {
            max_iterations: 3,
            ..Default::default()
        };
        let r = DriveReviewer {
            script: std::sync::Mutex::new(vec![Ok(drive_pass()), Ok(drive_fail("bug"))]),
        };
        let e = DriveExecutor {
            fix_to: "fixed".into(),
        };
        let report = polymorph_review::run_loop_seeded(
            &cfg,
            "goal",
            "criteria",
            "",
            polymorph_review::LoopMode::Act,
            &r,
            &e,
            Some(polymorph_review::RoundSeed {
                kind: polymorph_review::SeedKind::Create,
                findings: drive_fail("create a.rs").findings,
            }),
        )
        .await;
        assert_eq!(report.rounds_log.len(), 3);
        let tools = |calls: u32| polymorph_review::ReviewToolReport {
            calls,
            tool_rounds: 1,
            inspected: vec!["src/b.rs".into()],
            ..Default::default()
        };
        let reports = [tools(1), tools(2)];
        let paired = reviewed_round_reports(&report, &reports);
        assert_eq!(paired.len(), 3);
        assert!(paired[0].is_none());
        assert_eq!(paired[1].map(|t| t.calls), Some(1));
        assert_eq!(paired[2].map(|t| t.calls), Some(2));
        let plain = events_json_value(&report_to_events(&report, 3));
        let mut off = plain.clone();
        attach_review_tools(&mut off, &report, &[]);
        assert_eq!(off, plain);
        let mut on = plain.clone();
        attach_review_tools(&mut on, &report, &reports);
        let verdicts: Vec<&serde_json::Value> = on
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["type"] == "verdict")
            .collect();
        assert!(verdicts[0].get("reviewer_tools").is_none());
        assert_eq!(verdicts[1]["reviewer_tools"]["calls"], 1);
        assert_eq!(verdicts[2]["reviewer_tools"]["calls"], 2);
        assert_eq!(verdicts[2]["reviewer_tools"]["inspected"][0], "src/b.rs");
        // Additive only: every original key keeps its value.
        for (a, b) in plain.as_array().unwrap().iter().zip(on.as_array().unwrap()) {
            for (k, v) in a.as_object().unwrap() {
                assert_eq!(&b[k], v, "{k}");
            }
        }
    }

    /// Pins the exact bytes `review drive --events-json` writes: every
    /// `DriveEvent` variant through `events_json_value` + pretty JSON (the
    /// same two calls `run_review_drive` makes), so the drive-crate extraction
    /// can prove byte-identical output. Regenerate with
    /// `POLYMORPH_UPDATE_GOLDEN=1`.
    #[test]
    fn events_json_golden() {
        use polymorph_drive::DriveEvent;
        use polymorph_drive::TaskRow;
        let events = vec![
            DriveEvent::RoundStarted {
                round: 1,
                max_rounds: 3,
            },
            DriveEvent::Verdict {
                round: 1,
                passed: false,
                summary: "findings=1".to_string(),
                invalid: None,
                synthesized: None,
            },
            DriveEvent::Verdict {
                round: 2,
                passed: false,
                summary: "findings=0 (unparseable reviewer verdict: not JSON)".to_string(),
                invalid: Some("not JSON".to_string()),
                synthesized: Some("create".to_string()),
            },
            DriveEvent::Finding {
                location: "src/main.rs:1".to_string(),
                message: "demo finding".to_string(),
            },
            DriveEvent::DiffAvailable {
                status: "M src/main.rs".to_string(),
                stat: " 1 file changed, 1 insertion(+)".to_string(),
            },
            DriveEvent::PlanProgress {
                title: "demo plan".to_string(),
                tasks: vec![TaskRow {
                    id: "t1".to_string(),
                    title: "first task".to_string(),
                    status: "pending".to_string(),
                }],
            },
            DriveEvent::budget(2, 3, 4, 30),
            DriveEvent::ProofRound {
                round: 1,
                verdict: "disproved".to_string(),
                class: Some("spec_bug".to_string()),
                solver_ms: 41,
                certificate_digest: None,
            },
            DriveEvent::ProofRound {
                round: 2,
                verdict: "proved".to_string(),
                class: None,
                solver_ms: 37,
                certificate_digest: Some("sha256:a6e6".to_string()),
            },
            DriveEvent::proof(
                "proved".to_string(),
                None,
                Some("sha256:a6e6".to_string()),
                "all obligations discharged".to_string(),
                Some(false),
            ),
            DriveEvent::Halted {
                reason: "MaxIterations".to_string(),
            },
            DriveEvent::Finished {
                verdict: "PASSED".to_string(),
            },
        ];
        let rendered = serde_json::to_string_pretty(&events_json_value(&events)).unwrap();
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/drive-events.golden.json");
        if std::env::var_os("POLYMORPH_UPDATE_GOLDEN").is_some() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, rendered.as_bytes()).unwrap();
            return;
        }
        let recorded = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "cannot read golden fixture {}: {e} \
                 (regenerate it with POLYMORPH_UPDATE_GOLDEN=1 cargo test -p polymorph-swe \
                 events_json_golden)",
                path.display()
            )
        });
        assert_eq!(
            rendered,
            recorded,
            "events JSON drifted from {}",
            path.display()
        );
    }

    #[test]
    fn proof_events_emit_one_round_per_invocation_then_the_verdict() {
        use polymorph_review::ProofSummary;
        assert!(proof_events(&[], None).is_empty(), "no gate run, no rows");
        let history = vec![
            ProofSummary {
                verdict: "disproved".into(),
                class: Some("spec_bug".into()),
                certificate_digest: None,
                solver_ms: 41,
                summary: "spec_bug: a real execution violates the property".into(),
                trust_tier: "formal_deductive".into(),
                backend: "smtlib2".into(),
            },
            ProofSummary {
                verdict: "proved".into(),
                class: None,
                certificate_digest: Some("sha256:a6e6".into()),
                solver_ms: 37,
                summary: "all obligations discharged".into(),
                trust_tier: "formal_deductive".into(),
                backend: "smtlib2".into(),
            },
        ];
        let v = events_json_value(&proof_events(&history, Some(false)));
        let arr = v.as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0]["type"], "proof_round");
        assert_eq!(arr[0]["round"], 1);
        assert_eq!(arr[0]["verdict"], "disproved");
        assert_eq!(arr[0]["class"], "spec_bug");
        assert_eq!(arr[0]["solver_ms"], 41);
        assert!(arr[0]["certificate_digest"].is_null());
        assert_eq!(arr[1]["round"], 2);
        assert_eq!(arr[1]["certificate_digest"], "sha256:a6e6");
        // The verdict is the last invocation's, with the drive-end re-read.
        assert_eq!(arr[2]["type"], "proof");
        assert_eq!(arr[2]["verdict"], "proved");
        assert_eq!(arr[2]["certificate_digest"], "sha256:a6e6");
        assert_eq!(arr[2]["certificate_source_present"], false);
        assert_eq!(arr[2]["trust_tier"], "formal_deductive");
        assert_eq!(arr[2]["backend"], "smtlib2");
        let mut keys: Vec<&str> = arr[2]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "backend",
                "certificate_digest",
                "certificate_source_present",
                "class",
                "summary",
                "trust_tier",
                "type",
                "verdict"
            ]
        );
    }

    #[test]
    fn resolve_exit_maps_ok_runtime_typed_and_clap_errors() {
        assert_eq!(resolve_exit_code(Ok(())), 0);
        assert_eq!(resolve_exit_code(Err(anyhow::anyhow!("boom"))), 1);
        assert_eq!(
            resolve_exit_code(Err(CliExit::new(
                CliExit::USAGE_OR_STRICT_CONFIG,
                "untrusted key"
            )
            .into())),
            2
        );
        assert_eq!(
            resolve_exit_code(Err(
                CliExit::new(CliExit::DRIVE_LOCK_BUSY, "lock busy").into()
            )),
            3
        );
        assert_eq!(
            resolve_exit_code(Err(CliExit::new(
                CliExit::ROLLBACK_JOURNAL_PRESENT,
                "unrecovered journal"
            )
            .into())),
            4
        );
        assert_eq!(resolve_exit_code(finish_exec(true)), 130);
        let clap_bad = Cli::try_parse_from(["polymorph", "--no-such-flag"]).unwrap_err();
        assert_eq!(resolve_exit_code(Err(clap_bad.into())), 2);
        let clap_help = Cli::try_parse_from(["polymorph", "--help"]).unwrap_err();
        assert_eq!(resolve_exit_code(Err(clap_help.into())), 0);
    }

    #[test]
    fn no_process_exit_calls_in_cli_sources() {
        let needle = concat!("process::", "exit(");
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut hits = Vec::new();
        for entry in std::fs::read_dir(&src_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.contains(needle) {
                    hits.push(format!("{}:{}: {trimmed}", path.display(), idx + 1));
                }
            }
        }
        assert!(
            hits.is_empty(),
            "forbidden hard-exit calls found:\n{}",
            hits.join("\n")
        );
    }

    #[test]
    fn mcp_flags_parse_with_allow_repo_and_no_verify_cmds() {
        let cli = Cli::try_parse_from([
            "polymorph",
            "mcp",
            "--allow-repo",
            "/tmp/a",
            "--allow-repo",
            "/tmp/b",
            "--no-verify-cmds",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Mcp {
                allow_repo,
                no_verify_cmds,
            }) => {
                assert_eq!(
                    allow_repo,
                    vec![
                        std::path::PathBuf::from("/tmp/a"),
                        std::path::PathBuf::from("/tmp/b"),
                    ]
                );
                assert!(no_verify_cmds);
            }
            other => panic!("wrong command: {other:?}"),
        }

        let defaults = Cli::try_parse_from(["polymorph", "mcp"]).unwrap();
        match defaults.command {
            Some(Commands::Mcp {
                allow_repo,
                no_verify_cmds,
            }) => {
                assert!(allow_repo.is_empty());
                assert!(!no_verify_cmds);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[test]
    fn worktree_repo_flag_and_repo_alias_both_parse() {
        let parse = |flag: &str| {
            let cli = Cli::try_parse_from([
                "polymorph",
                "review",
                "drive",
                "--goal",
                "g",
                "--artifact-file",
                "a.rs",
                flag,
                "/tmp/my-repo",
            ])
            .unwrap();
            match cli.command {
                Some(Commands::Review {
                    cmd: ReviewCmd::Drive { args, .. },
                }) => args.repo,
                other => panic!("wrong command: {other:?}"),
            }
        };
        assert_eq!(
            parse("--worktree-repo"),
            Some(std::path::PathBuf::from("/tmp/my-repo"))
        );
        assert_eq!(
            parse("--repo"),
            Some(std::path::PathBuf::from("/tmp/my-repo"))
        );
    }

    #[test]
    fn drive_spec_file_loads_leading_hyphen_fields_and_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let spec_path = dir.path().join("drive-spec.json");
        let spec = polymorph_mcp::DriveSpecFile {
            goal: "--leading-hyphen-goal".into(),
            artifact_files: vec!["src/lib.rs".into(), "src/main.rs".into()],
            diff_base: Some("--diff-base-ref".into()),
            criteria: Some("-c leading criteria".into()),
            verify_cmds: vec!["-v --check".into(), "cargo test".into()],
            mode: "act".into(),
            max_rounds: 4,
            isolated_worktree: true,
            lsp_error_gate: Some(true),
            reviewer_tools: Some(true),
            proof_request: Some("proof/req.json".into()),
            edit_format: Some("str_replace".into()),
            protect_tests: Some(true),
            no_verify_cmds: false,
        };
        std::fs::write(&spec_path, serde_json::to_vec(&spec).unwrap()).unwrap();

        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "drive",
            "--drive-spec-file",
            spec_path.to_str().unwrap(),
            "--lock-held-by-parent",
        ])
        .unwrap();
        let mut args = match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Drive { args, .. },
            }) => args,
            other => panic!("wrong command: {other:?}"),
        };
        assert!(args.lock_held_by_parent);
        assert!(args.goal.is_none());
        assert!(args.repo.is_none());

        apply_drive_spec_file(&mut args).unwrap();
        assert_eq!(args.repo, Some(std::env::current_dir().unwrap()));
        assert!(!args.no_verify_cmds);
        assert_eq!(args.goal.as_deref(), Some("--leading-hyphen-goal"));
        assert_eq!(args.artifact_file, None);
        assert_eq!(
            args.artifact_files,
            vec!["src/lib.rs".to_string(), "src/main.rs".to_string()]
        );
        assert_eq!(args.diff.as_deref(), Some("--diff-base-ref"));
        assert_eq!(args.criteria, "-c leading criteria");
        assert_eq!(
            args.verify_cmd,
            vec!["-v --check".to_string(), "cargo test".to_string()]
        );
        assert_eq!(args.mode, "act");
        assert_eq!(args.max_rounds, 4);
        assert!(args.lsp_error_gate);
        assert!(args.reviewer_tools);
        assert_eq!(
            args.proof_request,
            Some(std::path::PathBuf::from("proof/req.json"))
        );
        assert_eq!(
            args.edit_format,
            Some(polymorph_core::config::EditFormat::StrReplace)
        );
        assert!(args.protect_tests);

        // Neither --goal nor --drive-spec-file must still fail with clap usage exit 2.
        let err = Cli::try_parse_from(["polymorph", "review", "drive", "--artifact-file", "a.rs"])
            .unwrap_err();
        assert_eq!(resolve_exit_code(Err(err.into())), 2);

        // Direct CLI --edit-format and --protect-tests flags also parse.
        let cli = Cli::try_parse_from([
            "polymorph",
            "review",
            "drive",
            "--goal",
            "g",
            "--artifact-file",
            "a.rs",
            "--edit-format",
            "hashline",
            "--protect-tests",
        ])
        .unwrap();
        match cli.command {
            Some(Commands::Review {
                cmd: ReviewCmd::Drive { args, .. },
            }) => {
                assert_eq!(
                    args.edit_format,
                    Some(polymorph_core::config::EditFormat::Hashline)
                );
                assert!(args.protect_tests);
                assert!(!args.lock_held_by_parent);
            }
            other => panic!("wrong command: {other:?}"),
        }
    }

    #[tokio::test]
    async fn drive_exits_with_code_3_on_busy_lock_and_code_4_on_active_journal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Busy lock -> exit code 3.
        let _lock = polymorph_core::repo_lock::RepoLock::acquire(root).unwrap();
        let args = repo_run_args(root, &["--artifact-file", "a.rs"]);
        let err = run_review_drive(args, None, &polymorph_core::config::CliOverrides::default())
            .await
            .unwrap_err();
        assert_eq!(resolve_exit_code(Err(err)), CliExit::DRIVE_LOCK_BUSY);

        // Active rollback journal -> exit code 4 (bypass lock via lock_held_by_parent).
        let mut args = repo_run_args(root, &["--artifact-file", "a.rs"]);
        args.lock_held_by_parent = true;
        let target = root.join("a.rs");
        std::fs::write(&target, b"original\n").unwrap();
        let ledger = polymorph_review::RestoreLedger::new(root.to_path_buf());
        let call = serde_json::json!({ "path": "a.rs" });
        ledger.before_mutation(root, "write", &call);
        std::fs::write(&target, b"changed\n").unwrap();
        ledger.after_mutation(root, "write", &call);
        assert!(polymorph_review::restore::has_active_journal(root).unwrap());
        let err = run_review_drive(args, None, &polymorph_core::config::CliOverrides::default())
            .await
            .unwrap_err();
        assert_eq!(
            resolve_exit_code(Err(err)),
            CliExit::ROLLBACK_JOURNAL_PRESENT
        );
    }

    #[test]
    fn drive_spec_no_verify_cmds_and_isolated_worktree_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let spec_path = dir.path().join("spec-legacy.json");
        // Backward compatibility: omitting `no_verify_cmds` defaults to `false`.
        let legacy_json = serde_json::json!({
            "goal": "g",
            "artifact_files": ["a.rs"],
            "diff_base": null,
            "criteria": null,
            "verify_cmds": ["cargo test"],
            "mode": "act",
            "max_rounds": 2,
            "isolated_worktree": true,
            "lsp_error_gate": null,
            "reviewer_tools": null,
            "proof_request": null,
            "edit_format": null,
            "protect_tests": null
        });
        std::fs::write(&spec_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();
        let explicit_repo = dir.path().join("explicit");
        let mut args = repo_run_args(
            &explicit_repo,
            &["--drive-spec-file", spec_path.to_str().unwrap()],
        );
        apply_drive_spec_file(&mut args).unwrap();
        // Existing explicit --worktree-repo is preserved.
        assert_eq!(args.repo.as_deref(), Some(explicit_repo.as_path()));
        assert!(!args.no_verify_cmds);
        assert_eq!(
            resolve_verify_cmds(args.no_verify_cmds, &args.verify_cmd, &["cfg".into()]),
            vec!["cargo test".to_string()]
        );

        // `no_verify_cmds: true` suppresses both spec commands and config defaults.
        let mut no_verify_json = legacy_json;
        no_verify_json["no_verify_cmds"] = serde_json::json!(true);
        let no_verify_spec = dir.path().join("spec-noverify.json");
        std::fs::write(
            &no_verify_spec,
            serde_json::to_vec(&no_verify_json).unwrap(),
        )
        .unwrap();
        let mut args2 = repo_run_args(
            &explicit_repo,
            &["--drive-spec-file", no_verify_spec.to_str().unwrap()],
        );
        apply_drive_spec_file(&mut args2).unwrap();
        assert!(args2.no_verify_cmds);
        assert!(args2.verify_cmd.is_empty());
        assert!(
            resolve_verify_cmds(args2.no_verify_cmds, &args2.verify_cmd, &["cfg-cmd".into()])
                .is_empty()
        );

        // Direct CLI `--no-verify-cmds` suppresses config `[agent] verify_cmds`.
        let mut cli_args = repo_run_args(
            &explicit_repo,
            &["--artifact-file", "a.rs", "--no-verify-cmds"],
        );
        cli_args.verify_cmd.clear();
        assert!(cli_args.no_verify_cmds);
        assert!(resolve_verify_cmds(
            cli_args.no_verify_cmds,
            &cli_args.verify_cmd,
            &["cargo check".into()]
        )
        .is_empty());
    }

    #[tokio::test]
    async fn prepare_live_loop_rejects_escaping_artifact_files_and_proof_request() {
        let repo = repo_fixture();
        let outside = tempfile::tempdir().unwrap();
        let outside_proof = outside.path().join("proof.json");
        std::fs::write(&outside_proof, "{}").unwrap();

        for bad in ["../secret.txt", "/etc/passwd", "C:\\Windows\\win.ini"] {
            let args = repo_run_args(repo.path(), &["--artifact-files", bad]);
            let err = prepare_live_loop(&args, &Default::default(), LoopEntry::default())
                .await
                .err()
                .expect("expected escaping artifact_files error")
                .to_string();
            assert!(
                err.contains("outside") || err.contains("relative") || err.contains("':'"),
                "{bad}: unexpected error: {err}"
            );
        }

        let abs_outside_proof = outside_proof.to_string_lossy().into_owned();
        for bad_proof in ["../outside.json", abs_outside_proof.as_str()] {
            let args = repo_run_args(
                repo.path(),
                &[
                    "--artifact-file",
                    "src/main.rs",
                    "--proof-request",
                    bad_proof,
                ],
            );
            let err = prepare_live_loop(&args, &Default::default(), LoopEntry::default())
                .await
                .err()
                .expect("expected escaping proof_request error")
                .to_string();
            assert!(
                err.contains("--proof-request"),
                "{bad_proof}: expected proof-request rejection, got: {err}"
            );
        }
    }

    #[test]
    fn proof_target_artifacts_resolve_diff_and_globs_honestly() {
        let repo = repo_fixture();
        let root = repo.path();
        std::fs::create_dir_all(root.join("specs")).unwrap();
        std::fs::write(
            root.join("specs/model.ais"),
            "fn f() -> int { return 0; }\n",
        )
        .unwrap();
        let smt = polymorph_ais::backend::BackendRegistry::resolve("ais-core", "smtlib2").unwrap();

        // Pure `.ais` glob stays formal_deductive.
        let ais_set = polymorph_review::ArtifactSet {
            declared: vec!["specs/*.ais".into()],
            diff_base: None,
        };
        let ais_targets = resolve_proof_target_artifacts(root, None, Some(&ais_set), None);
        assert_eq!(
            polymorph_review::proof_gate::effective_trust_tier(smt, &ais_targets),
            polymorph_ais::cert::TrustTier::FormalDeductive
        );

        // `src/**` glob expands real files (and stays non-.ais even if empty) -> modelled.
        let src_glob = polymorph_review::ArtifactSet {
            declared: vec!["src/**".into()],
            diff_base: None,
        };
        let src_targets = resolve_proof_target_artifacts(root, None, Some(&src_glob), None);
        assert!(src_targets
            .iter()
            .any(|p| p.to_string_lossy().contains("src/main.rs")));
        assert_eq!(
            polymorph_review::proof_gate::effective_trust_tier(smt, &src_targets),
            polymorph_ais::cert::TrustTier::Modelled
        );

        // Clean `--diff HEAD` on a repo tracking non-.ais files -> modelled.
        let diff_set = polymorph_review::ArtifactSet {
            declared: Vec::new(),
            diff_base: Some("HEAD".into()),
        };
        let rendered = diff_set.render(root).unwrap();
        let diff_targets =
            resolve_proof_target_artifacts(root, None, Some(&diff_set), Some(&rendered.text));
        assert_eq!(
            polymorph_review::proof_gate::effective_trust_tier(smt, &diff_targets),
            polymorph_ais::cert::TrustTier::Modelled
        );
    }

    #[test]
    fn local_backend_selects_six_tool_floor_unless_local_extra_tools() {
        let loopback = polymorph_core::config::ProviderEntry {
            id: "local_vllm".into(),
            base_url: "http://127.0.0.1:8000/v1".into(),
            models: vec!["my-coder".into()],
            ..Default::default()
        };
        let keyed_loopback = polymorph_core::config::ProviderEntry {
            id: "proxy".into(),
            base_url: "http://127.0.0.1:9000/v1".into(),
            api_key_env: Some("PROXY_API_KEY".into()),
            models: vec!["proxied".into()],
            ..Default::default()
        };
        let providers = vec![loopback, keyed_loopback];

        assert!(is_local_backend("ollama::qwen2.5-coder:7b", &providers));
        assert!(is_local_backend("local_vllm::my-coder", &providers));
        assert!(!is_local_backend("proxy::proxied", &providers));
        assert!(!is_local_backend(
            "openrouter::qwen/qwen2.5-coder-32b-instruct",
            &providers
        ));

        let lean = polymorph_tools::registry::v1_registry_for(
            is_local_backend("ollama::qwen2.5-coder:7b", &providers),
            false,
        );
        assert_eq!(
            lean.names(),
            vec!["bash", "edit", "glob", "grep", "read", "write"]
        );
        let expanded = polymorph_tools::registry::v1_registry_for(
            is_local_backend("ollama::qwen2.5-coder:7b", &providers),
            true,
        );
        assert!(expanded.len() > lean.len());
    }

    #[tokio::test]
    async fn prepare_live_loop_rejects_escaping_artifact_file_with_set_flags() {
        let repo = repo_fixture();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("outside.txt");
        std::fs::write(&outside_file, "secret").unwrap();
        let abs_outside = outside_file.to_string_lossy().into_owned();

        for (extra, bad) in [
            (vec!["--diff", "HEAD"], "../outside.txt"),
            (vec!["--diff", "HEAD"], abs_outside.as_str()),
            (vec!["--artifact-files", "src/main.rs"], "../outside.txt"),
            (
                vec!["--artifact-files", "src/main.rs"],
                abs_outside.as_str(),
            ),
        ] {
            let mut argv = vec!["--artifact-file", bad];
            argv.extend(extra);
            // With --worktree-repo, rebase_on_drive_tree rejects outside paths pre-spend.
            let args = repo_run_args(repo.path(), &argv);
            let err = prepare_live_loop(&args, &Default::default(), LoopEntry::default())
                .await
                .err()
                .expect("expected escaping --artifact-file error in worktree set mode")
                .to_string();
            assert!(
                err.contains("outside") || err.contains("relative") || err.contains("':'"),
                "worktree {argv:?}: unexpected error: {err}"
            );

            // Without --worktree-repo, validate_artifact_entry on artifact_set.declared rejects pre-spend.
            let mut direct_args = repo_run_args(repo.path(), &argv);
            direct_args.repo = None;
            let err = prepare_live_loop(&direct_args, &Default::default(), LoopEntry::default())
                .await
                .err()
                .expect("expected escaping --artifact-file error in direct set mode")
                .to_string();
            assert!(
                err.contains("--artifact-file")
                    && (err.contains("outside") || err.contains("relative") || err.contains("':'")),
                "direct {argv:?}: unexpected error: {err}"
            );
        }
    }

    #[tokio::test]
    async fn rebase_on_drive_tree_rebases_in_repo_proof_request() {
        let repo = repo_fixture();
        let specs = repo.path().join("specs");
        std::fs::create_dir_all(&specs).unwrap();
        let abs_proof = specs.join("proof.json");
        std::fs::write(&abs_proof, "{}").unwrap();
        let canon_repo = std::fs::canonicalize(repo.path()).unwrap();
        let canon_proof = canon_repo.join("specs").join("proof.json");

        let wt_parent = tempfile::tempdir().unwrap();
        let tree = open_drive_tree(repo.path(), wt_parent.path())
            .await
            .expect("open_drive_tree should succeed");
        let (_, _, rebased) = rebase_on_drive_tree(&tree, None, None, Some(&canon_proof))
            .expect("in-repo absolute proof_request should rebase");
        let rebased_path = rebased.expect("rebased proof_request should be Some");
        assert_eq!(rebased_path, std::path::PathBuf::from("specs/proof.json"));

        let contained = polymorph_core::path_guard::contain_within(tree.path(), &rebased_path)
            .expect("rebased proof_request should stay within drive worktree");
        let canon_tree = std::fs::canonicalize(tree.path()).unwrap();
        assert_eq!(
            contained.as_path(),
            canon_tree.join("specs").join("proof.json")
        );

        let outside = tempfile::tempdir().unwrap();
        let outside_proof = outside.path().join("outside.json");
        std::fs::write(&outside_proof, "{}").unwrap();
        let err = rebase_on_drive_tree(&tree, None, None, Some(&outside_proof))
            .expect_err("outside proof_request must fail")
            .to_string();
        assert!(
            err.contains("--proof-request") && err.contains("outside"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn ctrl_c_flushes_atomic_interrupted_events_json_and_valid_ledger_chain() {
        struct StallOnRequest {
            entered: std::sync::Arc<tokio::sync::Notify>,
        }
        impl wiremock::Respond for StallOnRequest {
            fn respond(&self, _req: &wiremock::Request) -> wiremock::ResponseTemplate {
                self.entered.notify_one();
                wiremock::ResponseTemplate::new(200)
                    .set_delay(std::time::Duration::from_secs(30))
                    .set_body_string("")
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let repo_dir = dir.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .current_dir(&repo_dir)
                .args(args)
                .status()
                .expect("spawn git");
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test User"]);
        std::fs::write(
            repo_dir.join("calc.py"),
            "def add(a, b):\n    return a - b\n",
        )
        .unwrap();
        run_git(&["add", "calc.py"]);
        run_git(&["commit", "-m", "initial"]);

        let mock = wiremock::MockServer::start().await;
        let entered = std::sync::Arc::new(tokio::sync::Notify::new());
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(StallOnRequest {
                entered: entered.clone(),
            })
            .mount(&mock)
            .await;

        let user_cfg = dir.path().join("user.toml");
        let proj_cfg = repo_dir.join(".polymorph").join("config.toml");
        let cfg_text = format!(
            r#"
[policy]
network_egress = "localhost_only"

[[providers]]
id = "ollama"
base_url = "{}"
models = ["ollama::qwen2.5-coder:7b"]

[roles]
default = ["ollama::qwen2.5-coder:7b"]
review = ["ollama::qwen2.5-coder:7b"]
act = ["ollama::qwen2.5-coder:7b"]
plan = ["ollama::qwen2.5-coder:7b"]
"#,
            mock.uri()
        );
        std::fs::write(&user_cfg, cfg_text).unwrap();
        let config_paths = polymorph_core::config::ConfigPaths {
            user_config: user_cfg,
            project_config: proj_cfg,
            user_policy: None,
            system_policy: None,
            trust_store: Some(dir.path().join("trusted-repos.toml")),
            repo_root: Some(repo_dir.clone()),
        };

        let events_path = dir.path().join("nested").join("dir").join("events.json");
        let ledger_path = dir.path().join("nested").join("dir").join("ledger.jsonl");
        let args = Box::new(ReviewRunArgs {
            goal: Some("fix add function".to_string()),
            artifact_file: Some(std::path::PathBuf::from("calc.py")),
            artifact_files: Vec::new(),
            diff: None,
            criteria: String::new(),
            mode: "act".to_string(),
            scope: None,
            repo: Some(repo_dir.clone()),
            drive_spec_file: None,
            review_pack: std::path::PathBuf::from(DEFAULT_REVIEW_PACK),
            exec_pack: std::path::PathBuf::from(DEFAULT_EXEC_PACK),
            plan_pack: std::path::PathBuf::from(DEFAULT_PLAN_PACK),
            max_rounds: 2,
            tools: false,
            max_tool_rounds: 2,
            lsp_error_gate: false,
            proof_request: None,
            reviewer_tools: false,
            verify_cmd: Vec::new(),
            verify_timeout_secs: None,
            no_create_seed: true,
            on_fail: Some("rollback".to_string()),
            edit_format: None,
            protect_tests: false,
            allow_harness_edits: false,
            allow_gitignore_edit: false,
            receipt_out: None,
            ledger: Some(ledger_path.clone()),
            sarif_out: None,
            attest_out: None,
            signing_key: None,
            no_verify_cmds: true,
            lock_held_by_parent: false,
        });

        let cancel = tokio_util::sync::CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            entered.notified().await;
            cancel_trigger.cancel();
        });

        let err = run_review_drive_with_config_paths(
            args,
            Some(events_path.clone()),
            &polymorph_core::config::CliOverrides::default(),
            &polymorph_core::config::TrustOptions::default(),
            true,
            Some(cancel),
            &config_paths,
        )
        .await
        .expect_err("cancelled production drive must return INTERRUPTED exit error");
        let exit = err
            .downcast_ref::<CliExit>()
            .unwrap_or_else(|| panic!("must return CliExit::INTERRUPTED, got: {err:#}"));
        assert_eq!(exit.code, CliExit::INTERRUPTED);

        // Verify events.json exists, has interrupted halted event, and zero stray temp files.
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&events_path).unwrap()).unwrap();
        let evs = parsed.as_array().expect("events.json must be array");
        assert!(
            evs.iter()
                .any(|e| e["type"] == "halted" && e["reason"] == "interrupted"),
            "expected halted/interrupted event in {parsed}"
        );
        for entry in std::fs::read_dir(events_path.parent().unwrap()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".tmp"), "stray temp file: {name}");
        }

        // Verify ledger chain is valid and ends in interrupted.
        ledger::run_ledger(ledger::LedgerCmd::Verify {
            file: ledger_path.clone(),
            pubkey: None,
            attest: None,
            json: false,
        })
        .expect("interrupted ledger must verify cleanly");
        let stream = ledger::load_events_or_ledger(&ledger_path).unwrap();
        assert!(stream.interrupted.is_some());
    }

    #[test]
    fn dual_model_role_pricing_sums_micros_across_different_models() {
        let mut by_role = std::collections::BTreeMap::new();
        // Exec: 1_000_000 prompt @ $2.00 + 500_000 completion @ $4.00 => $4.00 = 4_000_000 micros.
        by_role.insert(
            "fix".to_string(),
            polymorph_core::TokenUsage::new(1_000_000, 500_000),
        );
        // Review: 2_000_000 prompt @ $0.50 + 1_000_000 completion @ $1.00 => $2.00 = 2_000_000 micros.
        by_role.insert(
            "review".to_string(),
            polymorph_core::TokenUsage::new(2_000_000, 1_000_000),
        );
        let report = polymorph_review::LoopReport {
            outcome: polymorph_review::Outcome::Passed { rounds: 1 },
            rounds_log: Vec::new(),
            surviving: Vec::new(),
            usage: Some(polymorph_core::TokenUsage::new(3_000_000, 1_500_000)),
            by_role,
            tokens_estimated: false,
        };
        let role_pricing = RolePricing {
            exec: Some((
                polymorph_core::ModelPricing {
                    cost_input_micros_per_mtok: Some(2_000_000),
                    cost_output_micros_per_mtok: Some(4_000_000),
                },
                polymorph_core::CostSource::Catalog,
            )),
            review: Some((
                polymorph_core::ModelPricing {
                    cost_input_micros_per_mtok: Some(500_000),
                    cost_output_micros_per_mtok: Some(1_000_000),
                },
                polymorph_core::CostSource::Catalog,
            )),
            advisor: None,
        };
        let (micros, display, source) = resolve_role_usage_cost(
            &report.by_role,
            report.usage,
            &role_pricing,
            None,
            Some(polymorph_core::CostSource::Unpriced),
        );
        assert_eq!(micros, Some(6_000_000));
        assert_eq!(display.as_deref(), Some("$6.000000"));
        assert_eq!(source, Some(polymorph_core::CostSource::Catalog));

        // Missing pricing for a role with non-zero tokens falls back to Unpriced.
        let incomplete = RolePricing {
            exec: role_pricing.exec,
            review: None,
            advisor: None,
        };
        let (micros, _, source) =
            resolve_role_usage_cost(&report.by_role, report.usage, &incomplete, None, None);
        assert_eq!(micros, None);
        assert_eq!(source, Some(polymorph_core::CostSource::Unpriced));
    }

    #[test]
    fn plan_drive_dual_model_pricing_updates_budget_and_ledger_cost() {
        let mut by_role = std::collections::BTreeMap::new();
        // Plan/fix: 1_000_000 prompt @ $3.00 + 500_000 completion @ $6.00 => $6.00 = 6_000_000 micros.
        by_role.insert(
            "fix".to_string(),
            polymorph_core::TokenUsage::new(1_000_000, 500_000),
        );
        // Review: 2_000_000 prompt @ $0.25 + 1_000_000 completion @ $0.50 => $1.00 = 1_000_000 micros.
        by_role.insert(
            "review".to_string(),
            polymorph_core::TokenUsage::new(2_000_000, 1_000_000),
        );
        let total_usage = polymorph_core::TokenUsage::new(3_000_000, 1_500_000);
        let role_pricing = RolePricing {
            exec: Some((
                polymorph_core::ModelPricing {
                    cost_input_micros_per_mtok: Some(3_000_000),
                    cost_output_micros_per_mtok: Some(6_000_000),
                },
                polymorph_core::CostSource::Catalog,
            )),
            review: Some((
                polymorph_core::ModelPricing {
                    cost_input_micros_per_mtok: Some(250_000),
                    cost_output_micros_per_mtok: Some(500_000),
                },
                polymorph_core::CostSource::Catalog,
            )),
            advisor: None,
        };
        assert_eq!(
            role_pricing.single_fallback(),
            (None, Some(polymorph_core::CostSource::Unpriced)),
            "single fallback must report unpriced for differently priced models"
        );

        let mut events = vec![polymorph_drive::DriveEvent::budget_with_usage(
            2,
            2,
            0,
            0,
            total_usage,
            Some(false),
            None,
            None,
            None,
            by_role.clone(),
        )];
        let (cost_micros, cost_display, resolved_source) =
            apply_plan_drive_budget_cost(&mut events, &by_role, Some(total_usage), &role_pricing);

        assert_eq!(cost_micros, Some(7_000_000));
        assert_eq!(cost_display.as_deref(), Some("$7.000000"));
        assert_eq!(resolved_source, Some(polymorph_core::CostSource::Catalog));
        match &events[0] {
            polymorph_drive::DriveEvent::Budget {
                estimated_cost_micros,
                estimated_cost_usd_display,
                cost_source,
                by_role: ev_by_role,
                ..
            } => {
                assert_eq!(*estimated_cost_micros, Some(7_000_000));
                assert_eq!(estimated_cost_usd_display.as_deref(), Some("$7.000000"));
                assert_eq!(*cost_source, Some(polymorph_core::CostSource::Catalog));
                assert_eq!(ev_by_role.len(), 2);
            }
            other => panic!("expected Budget event, got {other:?}"),
        }

        let terminal = ledger::TerminalLedgerInfo {
            verdict: "passed".to_string(),
            reason: None,
            artifacts: vec![],
            usage: Some(total_usage),
            estimated_cost_micros: cost_micros,
            estimated_cost_usd_display: cost_display,
            cost_source: resolved_source,
            rollback_executed: false,
            rollback_outcome: None,
        };
        assert_eq!(terminal.estimated_cost_micros, Some(7_000_000));
        assert_eq!(
            terminal.estimated_cost_usd_display.as_deref(),
            Some("$7.000000")
        );
        assert_eq!(
            terminal.cost_source,
            Some(polymorph_core::CostSource::Catalog)
        );
    }

    #[test]
    fn doctor_offline_flag_parses_before_and_after_subcommand() {
        let before = Cli::try_parse_from(["polymorph", "--offline", "doctor"]).unwrap();
        assert!(before.offline);
        let after = Cli::try_parse_from(["polymorph", "doctor", "--offline"]).unwrap();
        assert!(after.offline);
    }

    #[test]
    fn config_show_emits_trust_stripped_keys_and_policy_digest_comments() {
        let loaded = polymorph_core::config::LoadedConfig {
            config: polymorph_core::config::PolymorphConfig::default(),
            trust: polymorph_core::config::ProjectConfigTrust::Untrusted,
            config_sha256: "sha256:abcd".to_string(),
            stripped_keys: vec!["agent.verify_cmds".to_string()],
            policy_digest: Some("sha256:ef01".to_string()),
            permission_layers: Vec::new(),
        };
        let out = format_config_show(&loaded).unwrap();
        assert!(out.contains("# trust = Untrusted"));
        assert!(out.contains("# config_sha256 = sha256:abcd"));
        assert!(out.contains("# stripped_keys = agent.verify_cmds"));
        assert!(out.contains("# policy_digest = sha256:ef01"));
        // Output must remain valid TOML.
        let _: toml::Value = toml::from_str(&out).expect("config show output must parse as TOML");
    }
}

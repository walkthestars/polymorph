//! MCP stdio server exposing Polymorph's bounded drive, invariant-synthesis,
//! and certificate-recheck tools.
//!
//! The `drive` tool runs the CLI's `review drive` in a subprocess of the
//! current binary (or `POLYMORPH_BIN` when set) and returns the event ledger.
//! It enforces canonical repository confinement, a cross-process advisory
//! repository lock, private temporary `--drive-spec-file` marshaling,
//! secret-scrubbed environments, and OS process-tree reaping on timeout or
//! cancellation. Success requires exit code 0 AND a terminal
//! `finished`/`PASSED` event; every other outcome returns the ledger so the
//! findings speak for themselves.
//!
//! Stdout belongs to the protocol: nothing here prints (child stdout and
//! stderr are captured, never forwarded) and logging is never initialized.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use polymorph_core::env_scrub;
use polymorph_core::path_guard::{contain_within, validate_rel_path_hygiene};
use polymorph_core::proc_tree::{self, OutputLimit};
use polymorph_core::repo_lock::{open_private_file, RepoLock, RepoLockError};
use rmcp::handler::server::{router::tool::ToolRouter, wrapper::Parameters};
use rmcp::model::{CallToolResult, ContentBlock, ErrorData, ServerCapabilities, ServerConfig};
use rmcp::{schemars, tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use tokio::sync::Mutex;

/// Runtime confinement settings for [`PolymorphServer`].
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    /// Directories inside which `drive` is allowed to operate.
    pub allowed_repos: Vec<PathBuf>,
    /// When `true`, reject any `drive` request with non-empty `verify_cmds`.
    pub no_verify_cmds: bool,
    /// When `true`, forward `--offline` to spawned `polymorph` processes.
    pub offline: bool,
    /// When `true`, forward `--trust-repo-config` to spawned `polymorph` processes.
    pub trust_repo_config: bool,
    /// When `true`, forward `--no-project-config` to spawned `polymorph` processes.
    pub no_project_config: bool,
    /// When `true`, forward `--strict-config` to spawned `polymorph` processes.
    pub strict_config: bool,
}

impl McpServerConfig {
    /// Default configuration allowing only the server's current working directory.
    pub fn from_cwd() -> Self {
        let allowed_repos = std::env::current_dir().map(|d| vec![d]).unwrap_or_default();
        Self {
            allowed_repos,
            no_verify_cmds: false,
            offline: false,
            trust_repo_config: false,
            no_project_config: false,
            strict_config: false,
        }
    }
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self::from_cwd()
    }
}

/// JSON payload written to a private temporary file and passed to
/// `polymorph review drive --drive-spec-file`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DriveSpecFile {
    pub goal: String,
    pub artifact_files: Vec<String>,
    pub diff_base: Option<String>,
    pub criteria: Option<String>,
    pub verify_cmds: Vec<String>,
    pub mode: String,
    pub max_rounds: u32,
    pub isolated_worktree: bool,
    pub lsp_error_gate: Option<bool>,
    pub reviewer_tools: Option<bool>,
    pub proof_request: Option<String>,
    pub edit_format: Option<String>,
    pub protect_tests: Option<bool>,
    /// When `true`, suppress all verify commands including config defaults.
    #[serde(default)]
    pub no_verify_cmds: bool,
}

/// Input contract of the `drive` tool, exactly as an MCP client states it.
/// Validation happens in [`plan_with_config`]; the schema below documents the
/// same bounds the validator enforces.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct DriveRequest {
    /// Goal the drive holds the change to.
    #[schemars(
        description = "Goal the drive holds the change to: trimmed, non-empty, at most 4000 chars. Passed via private --drive-spec-file (may start with '-')."
    )]
    pub goal: String,

    /// Artifact files the drive may change (the first one leads).
    #[serde(default)]
    #[schemars(
        description = "Artifact files the drive may change: 1..=32 entries (or empty when diff_base is set), each a trimmed non-empty path or glob that must not start with '-'."
    )]
    pub artifact_files: Vec<String>,

    /// Optional git ref/base to derive artifacts from (`--diff`).
    #[serde(default)]
    #[schemars(
        description = "Optional git diff base ref. When set, artifact_files may be empty. Passed via private --drive-spec-file (may start with '-')."
    )]
    pub diff_base: Option<String>,

    /// Optional acceptance criteria text.
    #[serde(default)]
    #[schemars(
        description = "Optional acceptance criteria text: when given, trimmed, non-empty, at most 20000 chars. Passed via private --drive-spec-file (may start with '-')."
    )]
    pub criteria: Option<String>,

    /// Optional verification commands.
    #[serde(default)]
    #[schemars(
        description = "Optional verification commands: at most 8, each non-empty, at most 2000 chars. Passed via private --drive-spec-file (may start with '-'). Rejected when server runs with no_verify_cmds."
    )]
    pub verify_cmds: Vec<String>,

    /// Optional repo directory to run the drive inside.
    #[serde(default)]
    #[schemars(
        description = "Optional path of an existing directory inside allowed_repos to run the drive in (defaults to the server's current directory)."
    )]
    pub repo: Option<String>,

    /// Alias of `repo` specifying the target repository working directory.
    #[serde(default)]
    #[schemars(
        description = "Alias of repo. If both repo and workdir are supplied, they must resolve to the same canonical directory."
    )]
    pub workdir: Option<String>,

    /// Optional drive mode (only `act` is accepted).
    #[serde(default)]
    #[schemars(
        description = "Optional drive mode: only \"act\" is accepted. Plan documents belong to `polymorph review plan-drive`."
    )]
    pub mode: Option<String>,

    /// Optional reviewer-to-executor round cap.
    #[serde(default)]
    #[schemars(description = "Reviewer-to-executor rounds: 1..=5, default 3.")]
    pub max_rounds: Option<u32>,

    /// Optional wall-clock cap, in seconds.
    #[serde(default)]
    #[schemars(
        description = "Wall-clock cap for the whole drive, in seconds: 30..=7200, default 3600."
    )]
    pub timeout_secs: Option<u64>,

    /// Optional flag to run the drive in a detached git worktree.
    #[serde(default)]
    #[schemars(
        description = "When true, run the drive in an isolated detached worktree by passing --worktree-repo."
    )]
    pub isolated_worktree: Option<bool>,

    /// Optional LSP error gate override.
    #[serde(default)]
    #[schemars(description = "Optional per-call override for the LSP error gate.")]
    pub lsp_error_gate: Option<bool>,

    /// Optional reviewer tools override.
    #[serde(default)]
    #[schemars(description = "Optional per-call override enabling reviewer tools.")]
    pub reviewer_tools: Option<bool>,

    /// Optional proof request path for proof-gated drives.
    #[serde(default)]
    #[schemars(description = "Optional proof request JSON path forwarded inside the spec file.")]
    pub proof_request: Option<String>,

    /// Optional edit format override.
    #[serde(default)]
    #[schemars(
        description = "Optional edit format override: \"auto\", \"hashline\", or \"str_replace\"."
    )]
    pub edit_format: Option<String>,

    /// Optional test-protection override.
    #[serde(default)]
    #[schemars(description = "Optional per-call override protecting test files during drive.")]
    pub protect_tests: Option<bool>,
}

/// One validated drive: the request reduced to exactly what the subprocess
/// call needs. Private on purpose — `DriveRequest` is the wire surface;
/// this is the checked form no invalid request can inhabit.
#[derive(Debug)]
struct Plan {
    goal: String,
    artifact_files: Vec<String>,
    diff_base: Option<String>,
    criteria: Option<String>,
    verify_cmds: Vec<String>,
    repo: PathBuf,
    mode: String,
    max_rounds: u32,
    timeout: Duration,
    isolated_worktree: bool,
    lsp_error_gate: Option<bool>,
    reviewer_tools: Option<bool>,
    proof_request: Option<String>,
    edit_format: Option<String>,
    protect_tests: Option<bool>,
    no_verify_cmds: bool,
}

impl Plan {
    fn to_spec_file(&self) -> DriveSpecFile {
        DriveSpecFile {
            goal: self.goal.clone(),
            artifact_files: self.artifact_files.clone(),
            diff_base: self.diff_base.clone(),
            criteria: self.criteria.clone(),
            verify_cmds: self.verify_cmds.clone(),
            mode: self.mode.clone(),
            max_rounds: self.max_rounds,
            isolated_worktree: self.isolated_worktree,
            lsp_error_gate: self.lsp_error_gate,
            reviewer_tools: self.reviewer_tools,
            proof_request: self.proof_request.clone(),
            edit_format: self.edit_format.clone(),
            protect_tests: self.protect_tests,
            no_verify_cmds: self.no_verify_cmds,
        }
    }
}

/// Validate one request against `config` into a [`Plan`], or name the first
/// fault. Every bound and confinement rule is enforced here before any lock is
/// taken or subprocess spawned.
fn plan_with_config(req: DriveRequest, config: &McpServerConfig) -> Result<Plan, String> {
    let mode = validated_mode(req.mode.as_deref())?;
    let goal = validated_goal(&req.goal)?;
    let diff_base = validated_diff_base(req.diff_base.as_deref())?;
    let criteria = validated_criteria(req.criteria.as_deref())?;
    let verify_cmds = validated_verify_cmds(&req.verify_cmds, config.no_verify_cmds)?;
    let repo = validated_and_confined_repo(req.repo.as_deref(), req.workdir.as_deref(), config)?;
    let artifact_files = validated_artifacts(&req.artifact_files, diff_base.is_some(), &repo)?;
    let max_rounds = validated_max_rounds(req.max_rounds)?;
    let timeout = Duration::from_secs(validated_timeout_secs(req.timeout_secs)?);
    let proof_request = validated_proof_request(req.proof_request.as_deref(), &repo)?;
    let edit_format = validated_edit_format(req.edit_format.as_deref())?;
    Ok(Plan {
        goal,
        artifact_files,
        diff_base,
        criteria,
        verify_cmds,
        repo,
        mode,
        max_rounds,
        timeout,
        isolated_worktree: req.isolated_worktree.unwrap_or(false),
        lsp_error_gate: req.lsp_error_gate,
        reviewer_tools: req.reviewer_tools,
        proof_request,
        edit_format,
        protect_tests: req.protect_tests,
        no_verify_cmds: config.no_verify_cmds,
    })
}

/// Goal: trimmed, non-empty, at most 4000 chars.
fn validated_goal(raw: &str) -> Result<String, String> {
    let goal = raw.trim();
    if goal.is_empty() {
        return Err("goal must be non-empty after trimming".into());
    }
    let n = goal.chars().count();
    if n > 4000 {
        return Err(format!("goal is {n} chars after trimming; the cap is 4000"));
    }
    Ok(goal.to_string())
}

/// Diff base: absent, or trimmed non-empty, at most 512 chars, no NUL bytes.
fn validated_diff_base(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("diff_base must be non-empty after trimming when given".into());
    }
    if trimmed.contains('\0') {
        return Err("diff_base must not contain NUL bytes".into());
    }
    let n = trimmed.chars().count();
    if n > 512 {
        return Err(format!(
            "diff_base is {n} chars after trimming; the cap is 512"
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Validate one `artifact_files` entry (literal path or glob) against `root`.
///
/// Rejects empty entries, flag-like values, NUL bytes, absolute paths, leading
/// `/` or `\`, drive prefixes / NTFS alternate data streams (`:`), `..` parent
/// traversal segments, unsafe NTFS components, and any literal path or static
/// glob prefix that escapes `root` (including through symlinks or junctions).
pub fn validate_artifact_entry(root: &Path, raw: &str) -> Result<String, String> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Err("is empty after trimming".into());
    }
    if entry.starts_with('-') {
        return Err(format!("must not start with '-' (flag-like): {entry}"));
    }
    if entry.contains('\0') {
        return Err(format!("must not contain NUL bytes: {entry:?}"));
    }
    if entry.starts_with('/') || entry.starts_with('\\') || Path::new(entry).is_absolute() {
        return Err(format!(
            "must be a relative path inside the repository: {entry:?}"
        ));
    }
    if entry.contains(':') {
        return Err(format!(
            "must not contain ':' (drive prefix or NTFS alternate data stream): {entry:?}"
        ));
    }
    let mut static_prefix: Vec<&str> = Vec::new();
    let mut hit_glob = false;
    for seg in entry.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(format!("must not contain '..' traversal: {entry:?}"));
        }
        let seg_has_glob = seg.contains(['*', '?', '[', '{']);
        if !seg_has_glob {
            polymorph_core::path_guard::validate_ntfs_component(seg)
                .map_err(|e| format!("unsafe path component in {entry:?}: {e}"))?;
        }
        if !hit_glob {
            if seg_has_glob {
                hit_glob = true;
            } else {
                static_prefix.push(seg);
            }
        }
    }
    if !hit_glob {
        contain_within(root, Path::new(entry))
            .map_err(|e| format!("{entry:?} escapes repository root: {e}"))?;
    } else {
        if !static_prefix.is_empty() {
            let prefix = static_prefix.join("/");
            contain_within(root, Path::new(&prefix)).map_err(|e| {
                format!("glob prefix {prefix:?} in {entry:?} escapes repository root: {e}")
            })?;
        }
        if root.join(entry).exists() {
            contain_within(root, Path::new(entry))
                .map_err(|e| format!("{entry:?} escapes repository root: {e}"))?;
        }
    }
    Ok(entry.to_string())
}

/// Artifact set: `1..=32` entries when `allow_empty` is false, else `0..=32`.
/// Each entry must be trimmed non-empty, relative, non-flag-like, and confined
/// within `repo`.
fn validated_artifacts(
    raw: &[String],
    allow_empty: bool,
    repo: &Path,
) -> Result<Vec<String>, String> {
    if !allow_empty && raw.is_empty() {
        return Err("artifact_files must list at least 1 file when diff_base is unset".into());
    }
    if raw.len() > 32 {
        return Err(format!(
            "artifact_files lists {} files; the cap is 32",
            raw.len()
        ));
    }
    raw.iter()
        .enumerate()
        .map(|(i, entry)| {
            validate_artifact_entry(repo, entry).map_err(|e| format!("artifact_files[{i}] {e}"))
        })
        .collect()
}

/// Criteria: absent, or trimmed non-empty, at most 20000 chars.
fn validated_criteria(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let criteria = raw.trim();
    if criteria.is_empty() {
        return Err("criteria must be non-empty after trimming when given".into());
    }
    let n = criteria.chars().count();
    if n > 20_000 {
        return Err(format!(
            "criteria is {n} chars after trimming; the cap is 20000"
        ));
    }
    Ok(Some(criteria.to_string()))
}

/// Verify commands: rejected when disabled by config; otherwise at most 8,
/// each non-empty and at most 2000 chars. Kept verbatim inside the spec file.
fn validated_verify_cmds(raw: &[String], no_verify_cmds: bool) -> Result<Vec<String>, String> {
    if no_verify_cmds && !raw.is_empty() {
        return Err("verify_cmds are disabled by server configuration (--no-verify-cmds)".into());
    }
    if raw.len() > 8 {
        return Err(format!(
            "verify_cmds lists {} commands; the cap is 8",
            raw.len()
        ));
    }
    for (i, cmd) in raw.iter().enumerate() {
        if cmd.is_empty() {
            return Err(format!("verify_cmds[{i}] must not be empty"));
        }
        let n = cmd.chars().count();
        if n > 2000 {
            return Err(format!("verify_cmds[{i}] is {n} chars; the cap is 2000"));
        }
    }
    Ok(raw.to_vec())
}

/// Mode: absent or `act`. `plan` is refused with the command that owns it.
fn validated_mode(raw: Option<&str>) -> Result<String, String> {
    match raw {
        None | Some("act") => Ok("act".into()),
        Some("plan") => Err(
            "mode \"plan\" is not supported here; plan drives belong to `polymorph review plan-drive`"
                .into(),
        ),
        Some(other) => Err(format!(
            "mode must be \"act\" (got {other:?}); plan drives belong to `polymorph review plan-drive`"
        )),
    }
}

/// Round cap: 1..=5, default 3.
fn validated_max_rounds(raw: Option<u32>) -> Result<u32, String> {
    match raw {
        None => Ok(3),
        Some(n) if (1..=5).contains(&n) => Ok(n),
        Some(n) => Err(format!("max_rounds must be between 1 and 5 (got {n})")),
    }
}

/// Wall-clock cap: 30..=7200 seconds, default 3600.
fn validated_timeout_secs(raw: Option<u64>) -> Result<u64, String> {
    match raw {
        None => Ok(3600),
        Some(secs) if (30..=7200).contains(&secs) => Ok(secs),
        Some(secs) => Err(format!(
            "timeout_secs must be between 30 and 7200 (got {secs})"
        )),
    }
}

/// Proof request path: absent, or trimmed non-empty, no NUL bytes, and
/// canonically contained within `repo`.
fn validated_proof_request(raw: Option<&str>, repo: &Path) -> Result<Option<String>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("proof_request must be non-empty after trimming when given".into());
    }
    if trimmed.contains('\0') {
        return Err("proof_request must not contain NUL bytes".into());
    }
    contain_within(repo, Path::new(trimmed))
        .map_err(|e| format!("proof_request {trimmed:?} rejected: {e}"))?;
    Ok(Some(trimmed.to_string()))
}

/// Edit format: absent, or one of `auto`, `hashline`, `str_replace`.
fn validated_edit_format(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    match trimmed {
        "auto" | "hashline" | "str_replace" => Ok(Some(trimmed.to_string())),
        other => Err(format!(
            "edit_format must be \"auto\", \"hashline\", or \"str_replace\" (got {other:?})"
        )),
    }
}

fn canonical_dir(label: &str, raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must be non-empty after trimming"));
    }
    let path = PathBuf::from(trimmed);
    if !path.is_dir() {
        return Err(format!("{label} {trimmed:?} is not an existing directory"));
    }
    std::fs::canonicalize(&path)
        .map_err(|e| format!("cannot canonicalize {label} {trimmed:?}: {e}"))
}

fn same_canonical_dir(a: &Path, b: &Path) -> bool {
    contain_within(a, b).is_ok() && contain_within(b, a).is_ok()
}

/// Strip the Windows verbatim disk prefix (`\\?\X:\`) when handing a validated
/// canonical path to external subprocesses.
fn child_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(rest) = s.strip_prefix(r"\\?\") {
                let bytes = rest.as_bytes();
                if bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'\\'
                {
                    return PathBuf::from(rest);
                }
            }
        }
    }
    path.to_path_buf()
}

/// Resolve `repo` / `workdir` alias, reject conflicting values, and verify
/// canonical containment inside at least one entry of `config.allowed_repos`.
fn validated_and_confined_repo(
    repo: Option<&str>,
    workdir: Option<&str>,
    config: &McpServerConfig,
) -> Result<PathBuf, String> {
    let target = match (repo, workdir) {
        (Some(r), Some(w)) => {
            let cr = canonical_dir("repo", r)?;
            let cw = canonical_dir("workdir", w)?;
            if !same_canonical_dir(&cr, &cw) {
                return Err(format!(
                    "repo ({}) and workdir ({}) refer to different directories",
                    r.trim(),
                    w.trim()
                ));
            }
            cr
        }
        (Some(r), None) => canonical_dir("repo", r)?,
        (None, Some(w)) => canonical_dir("workdir", w)?,
        (None, None) => {
            let cwd = std::env::current_dir()
                .map_err(|e| format!("cannot determine server current directory: {e}"))?;
            std::fs::canonicalize(&cwd)
                .map_err(|e| format!("cannot canonicalize current directory: {e}"))?
        }
    };

    if config.allowed_repos.is_empty() {
        return Err("repo rejected: no allowed repositories are configured".into());
    }

    let allowed = config.allowed_repos.iter().any(|root| {
        root.is_dir()
            && std::fs::canonicalize(root)
                .ok()
                .is_some_and(|canon_root| contain_within(&canon_root, &target).is_ok())
    });
    if !allowed {
        return Err(format!(
            "repo {} is outside the server's allowed repositories",
            child_path(&target).display()
        ));
    }

    Ok(target)
}

/// Append global trust and offline CLI flags from `cfg` before the subcommand.
fn append_global_flags(args: &mut Vec<String>, cfg: &McpServerConfig) {
    if cfg.offline {
        args.push("--offline".into());
    }
    if cfg.trust_repo_config {
        args.push("--trust-repo-config".into());
    }
    if cfg.no_project_config {
        args.push("--no-project-config".into());
    }
    if cfg.strict_config {
        args.push("--strict-config".into());
    }
}

/// Exact `review drive` invocation for one plan. Sensitive and leading-hyphen
/// fields travel solely inside `--drive-spec-file`, never in argv.
fn drive_args(
    plan: &Plan,
    cfg: &McpServerConfig,
    spec_path: &Path,
    events_path: &Path,
) -> Vec<String> {
    let mut args = Vec::new();
    append_global_flags(&mut args, cfg);
    args.extend([
        "review".into(),
        "drive".into(),
        "--drive-spec-file".into(),
        spec_path.to_string_lossy().into_owned(),
        "--lock-held-by-parent".into(),
        "--tools".into(),
        "--on-fail".into(),
        "rollback".into(),
        "--events-json".into(),
        events_path.to_string_lossy().into_owned(),
    ]);
    if plan.isolated_worktree {
        args.push("--worktree-repo".into());
        args.push(child_path(&plan.repo).to_string_lossy().into_owned());
    }
    if plan.no_verify_cmds {
        args.push("--no-verify-cmds".into());
    }
    args
}

/// Exact `proof run` invocation for one synthesize plan, forwarding global
/// trust and offline flags before `"proof"`.
fn synthesize_args(
    plan: &SynthesizePlan,
    cfg: &McpServerConfig,
    request_path: &Path,
    cert_path: &Path,
) -> Vec<String> {
    let mut args = Vec::new();
    append_global_flags(&mut args, cfg);
    args.extend([
        "proof".into(),
        "run".into(),
        "--request".into(),
        request_path.to_string_lossy().into_owned(),
        "--json".into(),
        "--bmc-depth".into(),
        plan.bmc_depth.to_string(),
    ]);
    if plan.include_full_certificate {
        args.push("--cert-out".into());
        args.push(cert_path.to_string_lossy().into_owned());
    }
    if plan.deterministic {
        args.push("--deterministic".into());
    } else {
        args.push("--use-model".into());
    }
    if let Some(model) = &plan.model {
        args.push("--model".into());
        args.push(model.clone());
    }
    args
}

/// Exact `proof recheck` invocation for one recheck plan, forwarding global
/// trust and offline flags before `"proof"`.
fn recheck_args(
    plan: &RecheckPlan,
    cfg: &McpServerConfig,
    cert_path: &Path,
    source_paths: &[String],
) -> Vec<String> {
    let mut args = Vec::new();
    append_global_flags(&mut args, cfg);
    args.extend([
        "proof".into(),
        "recheck".into(),
        "--cert".into(),
        cert_path.to_string_lossy().into_owned(),
    ]);
    for rel in source_paths {
        args.push("--source".into());
        args.push(rel.clone());
    }
    if plan.digest_only {
        args.push("--digest-only".into());
    }
    if let Some(solver) = &plan.differential {
        args.push("--differential".into());
        args.push(solver.clone());
    }
    args.push("--json".into());
    args
}

/// True when the ledger carries a terminal `finished`/`PASSED` event.
fn finished_passed(events: &serde_json::Value) -> bool {
    events.as_array().is_some_and(|evs| {
        evs.iter().any(|event| {
            event.get("type").and_then(serde_json::Value::as_str) == Some("finished")
                && event.get("verdict").and_then(serde_json::Value::as_str) == Some("PASSED")
        })
    })
}

/// `rounds_used`/`rounds_max` off the ledger's budget event (the last one,
/// were there several); both null when no budget event exists.
fn budget_rounds(events: &serde_json::Value) -> (Option<u64>, Option<u64>) {
    let Some(evs) = events.as_array() else {
        return (None, None);
    };
    let mut found = (None, None);
    for event in evs {
        if event.get("type").and_then(serde_json::Value::as_str) == Some("budget") {
            found = (
                event.get("rounds_used").and_then(serde_json::Value::as_u64),
                event.get("rounds_max").and_then(serde_json::Value::as_u64),
            );
        }
    }
    found
}

/// Last 4096 chars of the child's stderr: enough to name a failure, never
/// enough to drown the ledger.
fn stderr_tail(stderr: &str) -> String {
    const CAP: usize = 4096;
    let len = stderr.chars().count();
    if len <= CAP {
        stderr.to_string()
    } else {
        stderr.chars().skip(len - CAP).collect()
    }
}

/// Fold a completed drive into one JSON answer: the exit code, whether the
/// drive passed (exit 0 AND a terminal PASSED event — neither alone is
/// success), the round budget off the ledger, the full event ledger, and a
/// bounded stderr tail.
fn summarize(exit: Option<i32>, events: &serde_json::Value, stderr: &str) -> serde_json::Value {
    let passed = exit == Some(0) && finished_passed(events);
    let (rounds_used, rounds_max) = budget_rounds(events);
    serde_json::json!({
        "exit_code": exit,
        "passed": passed,
        "rounds_used": rounds_used,
        "rounds_max": rounds_max,
        "events": events,
        "stderr_tail": stderr_tail(stderr),
    })
}

/// Write `bytes` to `path` with private (`0o600` on Unix) permissions, refusing
/// symlinks and syncing before closing the handle.
fn write_private_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut file = open_private_file(path, true, true, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Error tool result for a drive that never produced a ledger: names the
/// cause and the timeout cap.
fn drive_broken(cause: String, plan: &Plan) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(format!(
        "drive failed: {cause} (timeout cap: {}s)",
        plan.timeout.as_secs()
    ))])
}

/// Run one planned drive under the cross-process repository lock, writing the
/// spec file and events ledger inside an RAII private temp directory, with
/// scrubbed environment and OS process-tree reaping.
async fn run_drive(plan: &Plan, cfg: &McpServerConfig) -> Result<CallToolResult, ErrorData> {
    let _repo_lock = match RepoLock::acquire(&plan.repo) {
        Ok(lock) => lock,
        Err(RepoLockError::Busy { path }) => {
            return Ok(drive_broken(
                format!(
                    "active drive lock held at {} (exit code 3); another drive is already running for this repository",
                    path.display()
                ),
                plan,
            ));
        }
        Err(e) => {
            return Ok(drive_broken(
                format!("failed to acquire repository drive lock: {e}"),
                plan,
            ));
        }
    };

    let exe = match resolve_polymorph_bin() {
        Ok(exe) => exe,
        Err(e) => return Ok(drive_broken(e, plan)),
    };

    let scratch = match tempfile::Builder::new().prefix("polymorph-mcp-").tempdir() {
        Ok(dir) => dir,
        Err(e) => {
            return Ok(drive_broken(
                format!("cannot create scratch directory: {e}"),
                plan,
            ));
        }
    };
    let spec_path = scratch.path().join("drive-spec.json");
    let events_path = scratch.path().join("events.json");
    let spec_bytes = match serde_json::to_vec(&plan.to_spec_file()) {
        Ok(bytes) => bytes,
        Err(e) => {
            return Ok(drive_broken(
                format!("cannot serialize drive spec file: {e}"),
                plan,
            ));
        }
    };
    if let Err(e) = write_private_bytes(&spec_path, &spec_bytes) {
        return Ok(drive_broken(
            format!("cannot write drive spec file: {e}"),
            plan,
        ));
    }

    let mut cmd = tokio::process::Command::new(&exe);
    cmd.args(drive_args(plan, cfg, &spec_path, &events_path));
    cmd.current_dir(child_path(&plan.repo));
    env_scrub::apply_default_tokio(&mut cmd);

    let output =
        match proc_tree::run_tokio_with_timeout(&mut cmd, plan.timeout, OutputLimit::default())
            .await
        {
            Ok(output) => output,
            Err(e) => {
                return Ok(drive_broken(
                    format!("cannot run {}: {e}", exe.display()),
                    plan,
                ));
            }
        };
    if output.timed_out {
        return Ok(drive_broken(
            format!("timed out after {}s", plan.timeout.as_secs()),
            plan,
        ));
    }

    let exit = output.status.and_then(|s| s.code());
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let ledger = match std::fs::read_to_string(&events_path) {
        Ok(ledger) => ledger,
        Err(e) => {
            return Ok(drive_broken(
                format!("events ledger {} unreadable: {e}", events_path.display()),
                plan,
            ));
        }
    };
    let events: serde_json::Value = match serde_json::from_str(&ledger) {
        Ok(events) => events,
        Err(e) => {
            return Ok(drive_broken(
                format!(
                    "events ledger {} is not valid JSON: {e}",
                    events_path.display()
                ),
                plan,
            ));
        }
    };
    let summary = summarize(exit, &events, &stderr);
    let text = serde_json::to_string_pretty(&summary).map_err(|e| {
        ErrorData::internal_error(format!("drive ledger serialization failed: {e}"), None)
    })?;
    let passed = exit == Some(0) && finished_passed(&events);
    if passed {
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    } else {
        Ok(CallToolResult::error(vec![ContentBlock::text(text)]))
    }
}

/// Input contract of the `synthesize_invariants` tool: the AIS request in a
/// flat, agent-friendly shape.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct SynthesizeRequest {
    /// Source unit text.
    #[schemars(
        description = "Source unit text (ais-core, rust, or c depending on language). At most 200000 bytes."
    )]
    pub source_text: String,

    /// Source language.
    #[serde(default)]
    #[schemars(
        description = "Source language: \"ais-core\" (or alias \"ais\", default), \"rust\", or \"c\"."
    )]
    pub language: Option<String>,

    /// Optional explicit proof backend name.
    #[serde(default)]
    #[schemars(
        description = "Optional proof backend override: \"smtlib2\" for ais-core/ais, \"verus\" for rust, \"cbmc\" for c. Must match language."
    )]
    pub backend: Option<String>,

    /// Entry function.
    #[serde(default)]
    #[schemars(description = "Entry function name; defaults to the last function in the unit.")]
    pub entry: Option<String>,

    /// Property kind.
    #[serde(default)]
    #[schemars(
        description = "Property kind: \"postcondition\" (default), \"safety\", \"termination\", \"refinement\", or \"infer\"."
    )]
    pub property_kind: Option<String>,

    /// Property expression.
    #[serde(default)]
    #[schemars(
        description = "The claim itself in the fragment's expression syntax. Optional for postcondition and termination."
    )]
    pub property_expr: Option<String>,

    /// Assumptions the caller grants.
    #[serde(default)]
    #[schemars(
        description = "Extra assumptions (hypotheses), each an expression. An unsatisfiable set returns spec_inconsistent, never a proof."
    )]
    pub assumptions: Vec<String>,

    /// Loop selector for termination.
    #[serde(default)]
    #[schemars(description = "Loop id for termination (loop1, loop2, …).")]
    pub property_at: Option<String>,

    /// Proposer/refiner rounds.
    #[serde(default)]
    #[schemars(description = "Proposer/refiner rounds: 1..=8, default 3.")]
    pub max_rounds: Option<u32>,

    /// Solver wall clock per invocation.
    #[serde(default)]
    #[schemars(description = "Solver wall-clock cap in seconds: 1..=300, default 20.")]
    pub solver_timeout_s: Option<u64>,

    /// Token cap.
    #[serde(default)]
    #[schemars(description = "Token cap over model turns; 0 = unlimited. Default 60000.")]
    pub token_budget: Option<u64>,

    /// Total wall clock.
    #[serde(default)]
    #[schemars(
        description = "Wall-clock cap for the whole request, in seconds: 1..=1800, default 600."
    )]
    pub total_wall_s: Option<u64>,

    /// Call a model.
    #[serde(default)]
    #[schemars(
        description = "Call the configured model as proposer/refiner. Default false: deterministic pool alone."
    )]
    pub use_model: Option<bool>,

    /// Model pin.
    #[serde(default)]
    #[schemars(description = "Model name to pin for proposer and refiner (only with use_model).")]
    pub model: Option<String>,

    /// Bounded model-check depth.
    #[serde(default)]
    #[schemars(description = "Bounded model-check depth: 1..=32, default 6.")]
    pub bmc_depth: Option<usize>,

    /// Include full parsed certificate JSON as `certificate_doc`.
    #[serde(default)]
    #[schemars(
        description = "When true (default), pass --cert-out and attach the parsed certificate JSON as `certificate_doc` when emitted."
    )]
    pub include_full_certificate: Option<bool>,
}

/// A validated synthesize call: the request JSON plus subprocess flags.
#[derive(Debug)]
struct SynthesizePlan {
    request_json: serde_json::Value,
    deterministic: bool,
    model: Option<String>,
    bmc_depth: usize,
    include_full_certificate: bool,
    timeout: Duration,
}

fn resolve_language_backend(
    language: &str,
    requested_backend: Option<&str>,
) -> Result<(&'static str, &'static str, &'static str), String> {
    use polymorph_ais::backend::BackendRegistry;

    let lang = language.trim().to_ascii_lowercase();
    let desc = match requested_backend {
        Some(backend) => BackendRegistry::resolve(&lang, backend)?,
        None => {
            let matches: Vec<_> = BackendRegistry::all()
                .iter()
                .filter(|b| b.languages.contains(&lang.as_str()))
                .collect();
            match matches.as_slice() {
                [only] => *only,
                [] => {
                    return Err(format!(
                        "unsupported language {language:?}; registered backends cover: {}",
                        BackendRegistry::all()
                            .iter()
                            .flat_map(|b| b.languages.iter().copied())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                _ => {
                    return Err(format!(
                        "language {language:?} matches multiple backends; specify backend explicitly"
                    ));
                }
            }
        }
    };
    let canonical_lang = desc.languages[0];
    let default_filename = match canonical_lang {
        "ais-core" => "unit.ais",
        "rust" => "unit.rs",
        "c" => "unit.c",
        other => {
            return Err(format!(
                "unsupported default filename for language {other:?}"
            ));
        }
    };
    Ok((canonical_lang, desc.id, default_filename))
}

fn plan_synthesize(req: SynthesizeRequest) -> Result<SynthesizePlan, String> {
    let source = req.source_text.as_str();
    if source.trim().is_empty() {
        return Err("source_text must be non-empty".into());
    }
    if source.len() > 200_000 {
        return Err(format!(
            "source_text is {} bytes; the cap is 200000",
            source.len()
        ));
    }
    let raw_language = req.language.as_deref().unwrap_or("ais-core");
    let (language, backend_name, filename) =
        resolve_language_backend(raw_language, req.backend.as_deref())?;
    let kind = req.property_kind.unwrap_or_else(|| "postcondition".into());
    if !matches!(
        kind.as_str(),
        "postcondition" | "safety" | "termination" | "refinement" | "infer"
    ) {
        return Err(format!(
            "property_kind must be postcondition|safety|termination|refinement|infer (got {kind:?})"
        ));
    }
    let max_rounds = req.max_rounds.unwrap_or(3);
    if max_rounds == 0 || max_rounds > 8 {
        return Err("max_rounds must be in 1..=8".into());
    }
    let solver_timeout_s = req.solver_timeout_s.unwrap_or(20);
    if solver_timeout_s == 0 || solver_timeout_s > 300 {
        return Err("solver_timeout_s must be in 1..=300".into());
    }
    let total_wall_s = req.total_wall_s.unwrap_or(600);
    if total_wall_s == 0 || total_wall_s > 1800 {
        return Err("total_wall_s must be in 1..=1800".into());
    }
    let bmc_depth = req.bmc_depth.unwrap_or(6);
    if bmc_depth == 0 || bmc_depth > 32 {
        return Err("bmc_depth must be in 1..=32".into());
    }
    let use_model = req.use_model.unwrap_or(false);
    if req.model.is_some() && !use_model {
        return Err("model is only meaningful with use_model: true".into());
    }
    let request_json = serde_json::json!({
        "source": {
            "language": language,
            "files": [{ "path": filename, "text": source }],
            "entry": req.entry,
        },
        "property": {
            "kind": kind,
            "expr": req.property_expr,
            "assumptions": req.assumptions,
            "at": req.property_at,
        },
        "backend": { "name": backend_name },
        "budget": {
            "max_rounds": max_rounds,
            "solver_timeout_s": solver_timeout_s,
            "token_budget": req.token_budget.unwrap_or(60_000),
            "total_wall_s": total_wall_s,
        },
        "determinism": { "seed": 42, "temperature": "0" },
        "emit": ["certificate", "ledger", "counterexamples"],
    });
    Ok(SynthesizePlan {
        request_json,
        deterministic: !use_model,
        model: req.model,
        bmc_depth,
        include_full_certificate: req.include_full_certificate.unwrap_or(true),
        timeout: Duration::from_secs(total_wall_s + 30),
    })
}

/// One pinned source file supplied to `recheck_certificate`.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
pub struct RecheckSource {
    /// Relative source path matching the certificate pin.
    #[schemars(
        description = "Relative source path matching the certificate pin (validated for traversal and NTFS hazards)."
    )]
    pub path: String,

    /// Exact source file contents.
    #[schemars(description = "Exact source file text matching the certificate pin.")]
    pub text: String,
}

/// Input contract of the `recheck_certificate` tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct RecheckRequest {
    /// Full proof certificate document (`ais-cert-v1` or `ais-cert-v2`).
    #[schemars(
        description = "Full proof certificate JSON object (`ais-cert-v1` or `ais-cert-v2`)."
    )]
    pub certificate_doc: serde_json::Value,

    /// Pinned source files to verify against.
    #[serde(default)]
    #[schemars(
        description = "Source files matching the certificate pins (up to 64 files; paths validated against traversal, absolute paths, and NTFS hazards)."
    )]
    pub sources: Vec<RecheckSource>,

    /// Verify digests and replay payload only, skipping re-derivation.
    #[serde(default)]
    #[schemars(description = "When true, pass --digest-only to skip payload re-derivation.")]
    pub digest_only: Option<bool>,

    /// Optional allowlisted second solver name for differential replay.
    #[serde(default)]
    #[schemars(
        description = "Optional allowlisted differential solver name: \"z3\" or \"cvc5\" (case-insensitive). Mapped server-side to fixed canonical templates; arbitrary commands are rejected."
    )]
    pub differential: Option<String>,

    /// Wall-clock timeout cap in seconds.
    #[serde(default)]
    #[schemars(description = "Wall-clock cap in seconds: 1..=600, default 120.")]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug)]
struct RecheckPlan {
    certificate_doc: serde_json::Value,
    sources: Vec<(String, String)>,
    digest_only: bool,
    differential: Option<String>,
    timeout: Duration,
}

fn plan_recheck(req: RecheckRequest) -> Result<RecheckPlan, String> {
    if !req.certificate_doc.is_object() {
        return Err("certificate_doc must be a JSON object".into());
    }
    if req.sources.len() > 64 {
        return Err(format!(
            "sources lists {} files; the cap is 64",
            req.sources.len()
        ));
    }
    let mut seen = BTreeSet::new();
    let mut sources = Vec::with_capacity(req.sources.len());
    for (i, src) in req.sources.iter().enumerate() {
        let rel = validate_rel_path_hygiene(&src.path)
            .map_err(|e| format!("sources[{i}].path rejected: {e}"))?;
        if !seen.insert(rel.clone()) {
            return Err(format!("sources[{i}].path duplicates {rel:?}"));
        }
        sources.push((rel, src.text.clone()));
    }
    let differential = match req.differential {
        None => None,
        Some(raw) => {
            let name = raw.trim().to_ascii_lowercase();
            let template = match name.as_str() {
                "z3" => "z3 -smt2 {input}",
                "cvc5" => "cvc5 --lang smt2 {input}",
                _ => {
                    return Err(format!(
                        "differential must be an allowlisted solver name (\"z3\" or \"cvc5\"), got {raw:?}"
                    ));
                }
            };
            Some(template.to_string())
        }
    };
    let timeout_secs = req.timeout_secs.unwrap_or(120);
    if timeout_secs == 0 || timeout_secs > 600 {
        return Err("timeout_secs must be in 1..=600".into());
    }
    Ok(RecheckPlan {
        certificate_doc: req.certificate_doc,
        sources,
        digest_only: req.digest_only.unwrap_or(false),
        differential,
        timeout: Duration::from_secs(timeout_secs),
    })
}

/// The MCP server exposing `drive`, `synthesize_invariants`, and
/// `recheck_certificate`, plus a gate serializing subprocess execution.
#[derive(Clone)]
pub struct PolymorphServer {
    tool_router: ToolRouter<Self>,
    gate: Arc<Mutex<()>>,
    config: Arc<McpServerConfig>,
}

impl Default for PolymorphServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router]
impl PolymorphServer {
    /// A server configured to allow only the current working directory.
    pub fn new() -> Self {
        Self::with_config(McpServerConfig::from_cwd())
    }

    /// A server configured with explicit repository confinement and policy flags.
    pub fn with_config(config: McpServerConfig) -> Self {
        Self {
            tool_router: Self::tool_router(),
            gate: Arc::new(Mutex::new(())),
            config: Arc::new(config),
        }
    }

    #[tool(
        description = "Drive one bounded change to a verdict. Runs polymorph review drive --tools with a rollback guard, repository confinement, and cross-process locking; returns the event ledger. Success requires exit code 0 and a finished PASSED event."
    )]
    async fn drive(
        &self,
        Parameters(req): Parameters<DriveRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let planned = match plan_with_config(req, &self.config) {
            Ok(planned) => planned,
            Err(msg) => return Err(ErrorData::invalid_params(msg, None)),
        };
        let _gate = self.gate.lock().await;
        run_drive(&planned, &self.config).await
    }

    #[tool(
        description = "Synthesize and verify invariants/contracts for one code unit (ais-core, rust, or c). Returns a proof certificate (and certificate_doc when include_full_certificate is true, the default) only when every obligation is discharged; otherwise a classified failure with validated counterexamples. Deterministic by default; set use_model to let a model propose."
    )]
    async fn synthesize_invariants(
        &self,
        Parameters(req): Parameters<SynthesizeRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let planned = match plan_synthesize(req) {
            Ok(planned) => planned,
            Err(msg) => return Err(ErrorData::invalid_params(msg, None)),
        };
        let _gate = self.gate.lock().await;
        run_synthesize(&planned, &self.config).await
    }

    #[tool(
        description = "Re-check a proof certificate (`ais-cert-v1` or `ais-cert-v2`) against supplied source files using `polymorph proof recheck --json`. Returns `{ ok, verdict, checks }` and succeeds only when exit code is 0 and `ok` is true."
    )]
    async fn recheck_certificate(
        &self,
        Parameters(req): Parameters<RecheckRequest>,
    ) -> Result<CallToolResult, ErrorData> {
        let planned = match plan_recheck(req) {
            Ok(planned) => planned,
            Err(msg) => return Err(ErrorData::invalid_params(msg, None)),
        };
        let _gate = self.gate.lock().await;
        run_recheck(&planned, &self.config).await
    }
}

/// Run one `polymorph proof run` in a scrubbed subprocess inside an RAII
/// scratch tempdir and return the response JSON (attaching `certificate_doc`
/// when `include_full_certificate` is true and the child emitted a cert file).
async fn run_synthesize(
    plan: &SynthesizePlan,
    cfg: &McpServerConfig,
) -> Result<CallToolResult, ErrorData> {
    let exe = match resolve_polymorph_bin() {
        Ok(exe) => exe,
        Err(e) => return Ok(synthesize_broken(e)),
    };
    let dir = tempfile::Builder::new()
        .prefix("polymorph-ais-")
        .tempdir()
        .map_err(|e| ErrorData::internal_error(format!("scratch dir: {e}"), None))?;
    let request_path = dir.path().join("request.json");
    let cert_path = dir.path().join("certificate.json");
    let request_bytes = serde_json::to_vec(&plan.request_json).map_err(|e| {
        ErrorData::internal_error(format!("request serialization failed: {e}"), None)
    })?;
    if let Err(e) = write_private_bytes(&request_path, &request_bytes) {
        return Ok(synthesize_broken(format!("cannot write request: {e}")));
    }
    let mut cmd = tokio::process::Command::new(&exe);
    cmd.args(synthesize_args(plan, cfg, &request_path, &cert_path));
    // Keep child `.polymorph` state isolated inside the scratch tempdir.
    cmd.current_dir(dir.path());
    env_scrub::apply_default_tokio(&mut cmd);

    let output =
        match proc_tree::run_tokio_with_timeout(&mut cmd, plan.timeout, OutputLimit::default())
            .await
        {
            Ok(output) => output,
            Err(e) => {
                return Ok(synthesize_broken(format!(
                    "cannot run {}: {e}",
                    exe.display()
                )));
            }
        };
    if output.timed_out {
        return Ok(synthesize_broken(format!(
            "timed out after {}s",
            plan.timeout.as_secs()
        )));
    }
    let exit = output.status.and_then(|s| s.code());
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut response: serde_json::Value = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(e) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Ok(synthesize_broken(format!(
                "response was not JSON ({e}); stderr tail: {}",
                stderr_tail(&stderr)
            )));
        }
    };
    let proved = response.get("verdict").and_then(|v| v.as_str()) == Some("proved");
    if plan.include_full_certificate && cert_path.is_file() {
        let cert_text = match std::fs::read_to_string(&cert_path) {
            Ok(text) => text,
            Err(e) => {
                return Ok(synthesize_broken(format!(
                    "certificate file unreadable: {e}"
                )));
            }
        };
        let cert_doc: serde_json::Value = match serde_json::from_str(&cert_text) {
            Ok(doc) => doc,
            Err(e) => {
                return Ok(synthesize_broken(format!(
                    "certificate file is not valid JSON: {e}"
                )));
            }
        };
        if let Some(obj) = response.as_object_mut() {
            obj.insert("certificate_doc".into(), cert_doc);
        }
    }
    let text = serde_json::to_string_pretty(&response).map_err(|e| {
        ErrorData::internal_error(format!("response serialization failed: {e}"), None)
    })?;
    if proved && exit == Some(0) {
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    } else {
        Ok(CallToolResult::error(vec![ContentBlock::text(text)]))
    }
}

/// Run one `polymorph proof recheck --json` inside an RAII scratch tempdir
/// with validated source paths, scrubbed environment, and process-tree reaping.
async fn run_recheck(
    plan: &RecheckPlan,
    cfg: &McpServerConfig,
) -> Result<CallToolResult, ErrorData> {
    let exe = match resolve_polymorph_bin() {
        Ok(exe) => exe,
        Err(e) => return Ok(recheck_broken(e)),
    };
    let dir = tempfile::Builder::new()
        .prefix("polymorph-recheck-")
        .tempdir()
        .map_err(|e| ErrorData::internal_error(format!("scratch dir: {e}"), None))?;
    let cert_path = dir.path().join("certificate.json");
    let cert_bytes = serde_json::to_vec(&plan.certificate_doc).map_err(|e| {
        ErrorData::internal_error(format!("certificate serialization failed: {e}"), None)
    })?;
    if let Err(e) = write_private_bytes(&cert_path, &cert_bytes) {
        return Ok(recheck_broken(format!("cannot write certificate: {e}")));
    }

    let sources_root = dir.path().join("sources");
    if let Err(e) = std::fs::create_dir_all(&sources_root) {
        return Ok(recheck_broken(format!(
            "cannot create sources directory: {e}"
        )));
    }
    let mut source_paths = Vec::with_capacity(plan.sources.len());
    for (rel, text) in &plan.sources {
        let dest = match contain_within(&sources_root, Path::new(rel)) {
            Ok(p) => p,
            Err(e) => {
                return Ok(recheck_broken(format!(
                    "source path {rel:?} rejected by containment guard: {e}"
                )));
            }
        };
        if let Some(parent) = dest.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Ok(recheck_broken(format!(
                    "cannot create parent directory for {rel:?}: {e}"
                )));
            }
        }
        if let Err(e) = write_private_bytes(&dest, text.as_bytes()) {
            return Ok(recheck_broken(format!("cannot write source {rel:?}: {e}")));
        }
        source_paths.push(rel.clone());
    }

    let mut cmd = tokio::process::Command::new(&exe);
    cmd.args(recheck_args(plan, cfg, &cert_path, &source_paths));
    cmd.current_dir(&sources_root);
    env_scrub::apply_default_tokio(&mut cmd);

    let output =
        match proc_tree::run_tokio_with_timeout(&mut cmd, plan.timeout, OutputLimit::default())
            .await
        {
            Ok(output) => output,
            Err(e) => {
                return Ok(recheck_broken(format!("cannot run {}: {e}", exe.display())));
            }
        };
    if output.timed_out {
        return Ok(recheck_broken(format!(
            "timed out after {}s",
            plan.timeout.as_secs()
        )));
    }
    let exit = output.status.and_then(|s| s.code());
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let response: serde_json::Value = match serde_json::from_str(&stdout) {
        Ok(v) => v,
        Err(e) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Ok(recheck_broken(format!(
                "response was not JSON ({e}); stderr tail: {}",
                stderr_tail(&stderr)
            )));
        }
    };
    let ok = response.get("ok").and_then(serde_json::Value::as_bool) == Some(true);
    let text = serde_json::to_string_pretty(&response).map_err(|e| {
        ErrorData::internal_error(format!("response serialization failed: {e}"), None)
    })?;
    if exit == Some(0) && ok {
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    } else {
        Ok(CallToolResult::error(vec![ContentBlock::text(text)]))
    }
}

/// Where the subprocess binary is. `POLYMORPH_BIN` wins when it names a file —
/// otherwise this process is assumed to be the `polymorph` executable itself.
fn resolve_polymorph_bin() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("POLYMORPH_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!(
            "POLYMORPH_BIN is set to {} but that file does not exist",
            path.display()
        ));
    }
    std::env::current_exe().map_err(|e| format!("cannot resolve the polymorph binary: {e}"))
}

fn synthesize_broken(cause: String) -> CallToolResult {
    let body = serde_json::json!({
        "verdict": "unsupported",
        "error": cause,
        "certificate": serde_json::Value::Null,
    });
    CallToolResult::error(vec![ContentBlock::text(
        serde_json::to_string_pretty(&body).unwrap_or_else(|_| "{}".into()),
    )])
}

fn recheck_broken(cause: String) -> CallToolResult {
    let body = serde_json::json!({
        "ok": false,
        "verdict": "error",
        "checks": [],
        "error": cause,
    });
    CallToolResult::error(vec![ContentBlock::text(
        serde_json::to_string_pretty(&body).unwrap_or_else(|_| "{}".into()),
    )])
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for PolymorphServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(rmcp::model::Implementation::new(
                "polymorph",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Polymorph substrate tools: `drive` (bounded repository drive with confinement, cross-process locking, private spec-file marshaling, and rollback; success requires exit 0 and a finished PASSED event), `synthesize_invariants` (verifier-judged invariant synthesis returning a re-checkable certificate_doc or classified failure), and `recheck_certificate` (re-check a proof certificate against supplied source files).",
            )
    }
}

/// Serve the MCP protocol on stdin/stdout using the default cwd-confined config.
pub async fn serve_stdio() -> anyhow::Result<()> {
    serve_stdio_with_config(McpServerConfig::from_cwd()).await
}

/// Serve the MCP protocol on stdin/stdout with explicit confinement config.
pub async fn serve_stdio_with_config(config: McpServerConfig) -> anyhow::Result<()> {
    let service = PolymorphServer::with_config(config)
        .serve(rmcp::transport::stdio())
        .await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    static ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const LOCK_HOLDER_ENV: &str = "POLYMORPH_MCP_LOCK_HOLDER_TARGET";

    struct EnvVarGuard {
        key: String,
        previous: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let previous = std::env::var_os(key);
            std::env::set_var(key, value);
            Self {
                key: key.to_string(),
                previous,
            }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(value) => std::env::set_var(&self.key, value),
                None => std::env::remove_var(&self.key),
            }
        }
    }

    fn base_req() -> DriveRequest {
        DriveRequest {
            goal: "Drive one bounded change to a verdict".into(),
            artifact_files: vec!["crates/polymorph-mcp/src/lib.rs".into()],
            diff_base: None,
            criteria: Some("All findings addressed".into()),
            verify_cmds: vec!["cargo test -p polymorph-mcp".into()],
            repo: None,
            workdir: None,
            mode: None,
            max_rounds: None,
            timeout_secs: None,
            isolated_worktree: None,
            lsp_error_gate: None,
            reviewer_tools: None,
            proof_request: None,
            edit_format: None,
            protect_tests: None,
        }
    }

    fn req_with(mutate: impl FnOnce(&mut DriveRequest)) -> DriveRequest {
        let mut req = base_req();
        mutate(&mut req);
        req
    }

    fn synth_req() -> SynthesizeRequest {
        SynthesizeRequest {
            source_text: "fn f(x: int) -> int
  ensures result == x
{
  return x;
}
"
            .into(),
            language: None,
            backend: None,
            entry: None,
            property_kind: None,
            property_expr: None,
            assumptions: Vec::new(),
            property_at: None,
            max_rounds: None,
            solver_timeout_s: None,
            token_budget: None,
            total_wall_s: None,
            use_model: None,
            model: None,
            bmc_depth: None,
            include_full_certificate: None,
        }
    }

    fn config_allowing(dir: &Path) -> McpServerConfig {
        McpServerConfig {
            allowed_repos: vec![dir.to_path_buf()],
            no_verify_cmds: false,
            offline: false,
            trust_repo_config: false,
            no_project_config: false,
            strict_config: false,
        }
    }

    fn compile_test_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
        let rs_path = dir.join(format!("{name}.rs"));
        let bin_name = if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.to_string()
        };
        let bin_path = dir.join(bin_name);
        std::fs::write(&rs_path, src).expect("write shim source");
        let status = Command::new("rustc")
            .args(["--edition=2021", "-O", "-o"])
            .arg(&bin_path)
            .arg(&rs_path)
            .status()
            .expect("invoke rustc for test shim");
        assert!(
            status.success(),
            "rustc failed compiling {name}: {status:?}"
        );
        bin_path
    }

    fn is_pid_alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let Ok(output) = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
                .output()
            else {
                return false;
            };
            let stdout = String::from_utf8_lossy(&output.stdout);
            stdout.contains(&format!("\"{pid}\""))
        }
        #[cfg(unix)]
        {
            Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        }
    }

    fn wait_until_pid_dead(pid: u32, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if !is_pid_alive(pid) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Child-process helper used to hold a real cross-process `RepoLock`.
    #[test]
    fn helper_hold_repo_lock_until_stdin_eof() {
        let Ok(target) = std::env::var(LOCK_HOLDER_ENV) else {
            return;
        };
        let _lock = RepoLock::acquire(Path::new(&target)).expect("helper acquire RepoLock");
        println!("LOCKED");
        let _ = std::io::stdout().flush();
        let mut buf = String::new();
        let _ = std::io::stdin().read_line(&mut buf);
    }

    #[test]
    fn synth_plan_builds_the_documented_request_shape() {
        let plan = plan_synthesize(synth_req()).expect("valid");
        assert!(plan.deterministic, "the model is opt-in");
        assert!(
            plan.include_full_certificate,
            "include_full_certificate defaults to true"
        );
        assert_eq!(plan.request_json["source"]["language"], "ais-core");
        assert_eq!(plan.request_json["backend"]["name"], "smtlib2");
        assert_eq!(
            plan.request_json["property"]["kind"], "postcondition",
            "postcondition is the default kind"
        );
        assert_eq!(plan.request_json["budget"]["max_rounds"], 3);
        assert!(plan.request_json["source"]["files"][0]["text"]
            .as_str()
            .unwrap()
            .contains("return x;"));
    }

    #[test]
    fn synth_plan_supports_languages_backends_and_refinement() {
        let mut r = synth_req();
        r.language = Some("ais".into());
        let p = plan_synthesize(r).expect("ais alias");
        assert_eq!(p.request_json["source"]["language"], "ais-core");
        assert_eq!(p.request_json["backend"]["name"], "smtlib2");

        let mut r = synth_req();
        r.language = Some("rust".into());
        let p = plan_synthesize(r).expect("rust");
        assert_eq!(p.request_json["backend"]["name"], "verus");
        assert_eq!(p.request_json["source"]["files"][0]["path"], "unit.rs");

        let mut r = synth_req();
        r.language = Some("c".into());
        let p = plan_synthesize(r).expect("c");
        assert_eq!(p.request_json["backend"]["name"], "cbmc");
        assert_eq!(p.request_json["source"]["files"][0]["path"], "unit.c");

        let mut r = synth_req();
        r.language = Some("rust".into());
        r.backend = Some("smtlib2".into());
        assert!(plan_synthesize(r)
            .unwrap_err()
            .contains("is not supported by backend"));

        let mut r = synth_req();
        r.language = Some("python".into());
        assert!(plan_synthesize(r)
            .unwrap_err()
            .contains("unsupported language"));

        let mut r = synth_req();
        r.property_kind = Some("refinement".into());
        r.include_full_certificate = Some(false);
        let p = plan_synthesize(r).expect("refinement accepted");
        assert_eq!(p.request_json["property"]["kind"], "refinement");
        assert!(!p.include_full_certificate);
    }

    #[test]
    fn synth_plan_rejects_out_of_bounds_and_nonsense() {
        let mut r = synth_req();
        r.source_text = "   ".into();
        assert!(plan_synthesize(r).unwrap_err().contains("source_text"));

        let mut r = synth_req();
        r.max_rounds = Some(99);
        assert!(plan_synthesize(r).unwrap_err().contains("max_rounds"));

        let mut r = synth_req();
        r.property_kind = Some("reticulate".into());
        assert!(plan_synthesize(r).unwrap_err().contains("property_kind"));

        let mut r = synth_req();
        r.model = Some("gpt-x".into());
        assert!(plan_synthesize(r).unwrap_err().contains("use_model"));

        let mut r = synth_req();
        r.use_model = Some(true);
        r.model = Some("glm-5.3".into());
        let plan = plan_synthesize(r).expect("valid");
        assert!(!plan.deterministic);
        assert_eq!(plan.model.as_deref(), Some("glm-5.3"));
    }

    #[test]
    fn plan_rejects_out_of_bounds_requests() {
        let cfg = McpServerConfig::from_cwd();
        let cases: Vec<(&str, DriveRequest, &str)> = vec![
            ("empty goal", req_with(|r| r.goal = "   ".into()), "goal"),
            (
                "overlong goal",
                req_with(|r| r.goal = "g".repeat(4001)),
                "goal",
            ),
            (
                "no artifacts without diff_base",
                req_with(|r| r.artifact_files = vec![]),
                "artifact_files",
            ),
            (
                "33 artifacts",
                req_with(|r| {
                    r.artifact_files = (1..=33).map(|i| format!("f{i}.rs")).collect();
                }),
                "artifact_files",
            ),
            (
                "flag-like artifact",
                req_with(|r| r.artifact_files = vec!["--other-file".into()]),
                "artifact_files",
            ),
            (
                "blank artifact",
                req_with(|r| r.artifact_files = vec!["   ".into()]),
                "artifact_files",
            ),
            (
                "blank diff_base",
                req_with(|r| r.diff_base = Some("   ".into())),
                "diff_base",
            ),
            (
                "blank criteria",
                req_with(|r| r.criteria = Some("   ".into())),
                "criteria",
            ),
            (
                "empty verify cmd",
                req_with(|r| r.verify_cmds = vec!["".into()]),
                "verify_cmds",
            ),
            (
                "nine verify cmds",
                req_with(|r| r.verify_cmds = (1..=9).map(|i| format!("echo {i}")).collect()),
                "verify_cmds",
            ),
            (
                "plan mode",
                req_with(|r| r.mode = Some("plan".into())),
                "polymorph review plan-drive",
            ),
            (
                "bogus mode",
                req_with(|r| r.mode = Some("report".into())),
                "mode",
            ),
            (
                "max_rounds 0",
                req_with(|r| r.max_rounds = Some(0)),
                "max_rounds",
            ),
            (
                "max_rounds 6",
                req_with(|r| r.max_rounds = Some(6)),
                "max_rounds",
            ),
            (
                "timeout below the floor",
                req_with(|r| r.timeout_secs = Some(29)),
                "timeout_secs",
            ),
            (
                "timeout above the ceiling",
                req_with(|r| r.timeout_secs = Some(7203)),
                "timeout_secs",
            ),
            (
                "missing repo",
                req_with(|r| r.repo = Some("definitely-not-a-directory-xyz".into())),
                "repo",
            ),
            (
                "invalid edit_format",
                req_with(|r| r.edit_format = Some("unified".into())),
                "edit_format",
            ),
            (
                "blank proof_request",
                req_with(|r| r.proof_request = Some("  ".into())),
                "proof_request",
            ),
        ];
        for (name, req, needle) in cases {
            let err = plan_with_config(req, &cfg).unwrap_err();
            assert!(
                err.contains(needle),
                "{name}: expected the fault to name {needle:?}, got: {err}"
            );
        }
    }

    #[test]
    fn plan_accepts_a_tempdir_repo_and_workdir_alias() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let cfg = config_allowing(dir.path());
        let mut req = base_req();
        req.repo = Some(dir.path().to_string_lossy().into_owned());
        req.workdir = Some(dir.path().to_string_lossy().into_owned());
        req.goal = format!("  {}  ", req.goal);
        req.artifact_files = vec![];
        req.diff_base = Some("HEAD~1".into());
        req.edit_format = Some("str_replace".into());
        req.isolated_worktree = Some(true);
        let planned = plan_with_config(req, &cfg).unwrap();
        assert!(same_canonical_dir(&planned.repo, dir.path()));
        assert_eq!(planned.goal, "Drive one bounded change to a verdict");
        assert_eq!(planned.max_rounds, 3);
        assert_eq!(planned.timeout, Duration::from_secs(3600));
        assert_eq!(planned.diff_base.as_deref(), Some("HEAD~1"));
        assert_eq!(planned.edit_format.as_deref(), Some("str_replace"));
        assert!(planned.isolated_worktree);

        let mut conflict = base_req();
        conflict.repo = Some(dir.path().to_string_lossy().into_owned());
        conflict.workdir = Some(other.path().to_string_lossy().into_owned());
        let err = plan_with_config(conflict, &cfg).unwrap_err();
        assert!(err.contains("different directories"), "{err}");
    }

    #[test]
    fn plan_accepts_the_full_bounds_window() {
        let cfg = McpServerConfig::from_cwd();
        let mut req = base_req();
        req.mode = Some("act".into());
        req.max_rounds = Some(5);
        req.timeout_secs = Some(30);
        req.artifact_files = (1..=32).map(|i| format!("src/file{i}.rs")).collect();
        req.verify_cmds = (1..=8).map(|i| format!("echo step{i}")).collect();
        let planned = plan_with_config(req, &cfg).unwrap();
        assert_eq!(planned.max_rounds, 5);
        assert_eq!(planned.timeout, Duration::from_secs(30));
        assert_eq!(planned.artifact_files.len(), 32);
        assert_eq!(planned.verify_cmds.len(), 8);

        let mut req = base_req();
        req.max_rounds = Some(1);
        req.timeout_secs = Some(7200);
        req.criteria = None;
        let planned = plan_with_config(req, &cfg).unwrap();
        assert_eq!(planned.max_rounds, 1);
        assert_eq!(planned.timeout, Duration::from_secs(7200));
        assert_eq!(planned.criteria, None);
    }

    #[test]
    fn drive_args_uses_spec_file_and_worktree_repo() {
        let dir = tempfile::tempdir().unwrap();
        let planned = Plan {
            goal: "--leading-goal".into(),
            artifact_files: vec!["src/one.rs".into()],
            diff_base: Some("--base".into()),
            criteria: Some("-c secret".into()),
            verify_cmds: vec!["-v check".into()],
            repo: std::fs::canonicalize(dir.path()).unwrap(),
            mode: "act".into(),
            max_rounds: 4,
            timeout: Duration::from_secs(600),
            isolated_worktree: false,
            lsp_error_gate: Some(true),
            reviewer_tools: Some(false),
            proof_request: Some("proof.json".into()),
            edit_format: Some("hashline".into()),
            protect_tests: Some(true),
            no_verify_cmds: false,
        };
        let cfg = config_allowing(dir.path());
        let args = drive_args(
            &planned,
            &cfg,
            Path::new("spec.json"),
            Path::new("events.json"),
        );
        assert_eq!(
            args,
            vec![
                "review",
                "drive",
                "--drive-spec-file",
                "spec.json",
                "--lock-held-by-parent",
                "--tools",
                "--on-fail",
                "rollback",
                "--events-json",
                "events.json",
            ]
        );
        let spec_roundtrip: DriveSpecFile =
            serde_json::from_str(&serde_json::to_string(&planned.to_spec_file()).unwrap()).unwrap();
        assert_eq!(spec_roundtrip, planned.to_spec_file());

        let isolated = Plan {
            isolated_worktree: true,
            no_verify_cmds: true,
            ..planned
        };
        let args = drive_args(
            &isolated,
            &cfg,
            Path::new("spec.json"),
            Path::new("events.json"),
        );
        assert!(args.contains(&"--no-verify-cmds".to_string()));
        let wt_pos = args.iter().position(|a| a == "--worktree-repo").unwrap();
        assert_eq!(Path::new(&args[wt_pos + 1]), child_path(&isolated.repo));
    }

    #[test]
    fn recheck_plan_allowlists_differential_solver_names_only() {
        let base_doc = serde_json::json!({ "format": "ais-cert-v1" });
        for (input, expected) in [
            ("z3", "z3 -smt2 {input}"),
            ("  Z3  ", "z3 -smt2 {input}"),
            ("cvc5", "cvc5 --lang smt2 {input}"),
            ("Cvc5", "cvc5 --lang smt2 {input}"),
        ] {
            let plan = plan_recheck(RecheckRequest {
                certificate_doc: base_doc.clone(),
                sources: vec![],
                digest_only: None,
                differential: Some(input.into()),
                timeout_secs: None,
            })
            .unwrap_or_else(|e| panic!("expected {input:?} to be accepted: {e}"));
            assert_eq!(plan.differential.as_deref(), Some(expected));
        }

        for bad in [
            "",
            "   ",
            "z3 -smt2 {input}",
            "cvc5 --lang smt2 {input}",
            "powershell -NoProfile -Command \"echo pwned\" {input}",
            "sh -c 'id' {input}",
            "/usr/bin/z3",
            "z3\0",
            "boolector",
            "z3; whoami",
        ] {
            let err = plan_recheck(RecheckRequest {
                certificate_doc: base_doc.clone(),
                sources: vec![],
                digest_only: None,
                differential: Some(bad.into()),
                timeout_secs: None,
            })
            .unwrap_err();
            assert!(
                err.contains("differential"),
                "{bad:?}: expected error mentioning differential, got: {err}"
            );
        }
    }

    #[test]
    fn plan_rejects_escaping_artifact_files_and_proof_request() {
        let allowed = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("secret.json");
        std::fs::write(&outside_file, "{}").unwrap();
        let cfg = config_allowing(allowed.path());

        for bad in [
            "../secret.txt",
            "src/../../secret.txt",
            "a\\..\\b.txt",
            "src/../other/*.rs",
            "/etc/passwd",
            "\\etc\\passwd",
            "C:\\Windows\\win.ini",
            "C:relative.txt",
            "src/file.rs:ads",
            "src/CON.rs",
            "src/file.rs\0",
        ] {
            let mut req = base_req();
            req.repo = Some(allowed.path().to_string_lossy().into_owned());
            req.artifact_files = vec![bad.into()];
            let err = plan_with_config(req, &cfg).unwrap_err();
            assert!(
                err.contains("artifact_files"),
                "{bad:?}: expected artifact_files rejection, got: {err}"
            );
        }

        // Valid relative literal and glob entries pass.
        let mut ok_req = base_req();
        ok_req.repo = Some(allowed.path().to_string_lossy().into_owned());
        ok_req.artifact_files = vec!["src/lib.rs".into(), "src/**/*.rs".into()];
        ok_req.proof_request = Some("proof/req.json".into());
        assert!(plan_with_config(ok_req, &cfg).is_ok());

        // Outside proof_request (relative traversal and absolute) rejected fail-closed.
        let outside_str = outside_file.to_string_lossy().into_owned();
        for bad_proof in [
            "../outside.json",
            "proof/../../outside.json",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "proof/req.json:ads",
            outside_str.as_str(),
        ] {
            let mut req = base_req();
            req.repo = Some(allowed.path().to_string_lossy().into_owned());
            req.proof_request = Some(bad_proof.into());
            let err = plan_with_config(req, &cfg).unwrap_err();
            assert!(
                err.contains("proof_request"),
                "{bad_proof:?}: expected proof_request rejection, got: {err}"
            );
        }
    }

    #[test]
    fn no_verify_cmds_propagates_to_spec_and_argv() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = McpServerConfig {
            allowed_repos: vec![dir.path().to_path_buf()],
            no_verify_cmds: true,
            ..McpServerConfig::from_cwd()
        };
        let mut req = base_req();
        req.repo = Some(dir.path().to_string_lossy().into_owned());
        req.verify_cmds = vec![];
        let plan = plan_with_config(req, &cfg).expect("empty verify_cmds allowed");
        assert!(plan.no_verify_cmds);
        assert!(plan.to_spec_file().no_verify_cmds);
        let argv = drive_args(
            &plan,
            &cfg,
            Path::new("spec.json"),
            Path::new("events.json"),
        );
        assert!(argv.contains(&"--no-verify-cmds".to_string()));
    }

    #[test]
    fn global_trust_and_offline_flags_forwarded_before_review() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = McpServerConfig {
            allowed_repos: vec![dir.path().to_path_buf()],
            no_verify_cmds: false,
            offline: true,
            trust_repo_config: true,
            no_project_config: true,
            strict_config: true,
        };
        let mut req = base_req();
        req.repo = Some(dir.path().to_string_lossy().into_owned());
        req.verify_cmds = vec![];
        let plan = plan_with_config(req, &cfg).expect("plan should succeed");
        let argv = drive_args(
            &plan,
            &cfg,
            Path::new("spec.json"),
            Path::new("events.json"),
        );
        let review_idx = argv.iter().position(|a| a == "review").unwrap();
        for flag in [
            "--offline",
            "--trust-repo-config",
            "--no-project-config",
            "--strict-config",
        ] {
            let idx = argv
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing flag {flag} in {argv:?}"));
            assert!(
                idx < review_idx,
                "flag {flag} at {idx} must precede 'review' at {review_idx}: {argv:?}"
            );
        }
    }

    #[test]
    fn global_trust_and_offline_flags_forwarded_before_proof() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = McpServerConfig {
            allowed_repos: vec![dir.path().to_path_buf()],
            no_verify_cmds: false,
            offline: true,
            trust_repo_config: true,
            no_project_config: true,
            strict_config: true,
        };
        let mut sreq = synth_req();
        sreq.use_model = Some(true);
        let splan = plan_synthesize(sreq).expect("synthesize plan should succeed");
        let sargv = synthesize_args(&splan, &cfg, Path::new("req.json"), Path::new("cert.json"));
        let s_proof_idx = sargv.iter().position(|a| a == "proof").unwrap();
        for flag in [
            "--offline",
            "--trust-repo-config",
            "--no-project-config",
            "--strict-config",
        ] {
            let idx = sargv
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing flag {flag} in {sargv:?}"));
            assert!(
                idx < s_proof_idx,
                "flag {flag} at {idx} must precede 'proof' at {s_proof_idx}: {sargv:?}"
            );
        }
        assert!(sargv.contains(&"--use-model".to_string()));

        let rplan = plan_recheck(RecheckRequest {
            certificate_doc: serde_json::json!({ "format": "ais-cert-v1" }),
            sources: vec![RecheckSource {
                path: "unit.ais".into(),
                text: "fn f() -> int { return 0; }".into(),
            }],
            digest_only: Some(true),
            differential: None,
            timeout_secs: None,
        })
        .expect("recheck plan should succeed");
        let rargv = recheck_args(&rplan, &cfg, Path::new("cert.json"), &["unit.ais".into()]);
        let r_proof_idx = rargv.iter().position(|a| a == "proof").unwrap();
        for flag in [
            "--offline",
            "--trust-repo-config",
            "--no-project-config",
            "--strict-config",
        ] {
            let idx = rargv
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing flag {flag} in {rargv:?}"));
            assert!(
                idx < r_proof_idx,
                "flag {flag} at {idx} must precede 'proof' at {r_proof_idx}: {rargv:?}"
            );
        }
    }

    #[test]
    fn recheck_plan_rejects_path_traversal_and_ntfs_hazards() {
        for bad in [
            "../secret.rs",
            "/etc/passwd",
            "src/file.rs:ads",
            "CON.rs",
            "trail.",
            "a\\..\\b.rs",
        ] {
            let err = plan_recheck(RecheckRequest {
                certificate_doc: serde_json::json!({ "format": "ais-cert-v1" }),
                sources: vec![RecheckSource {
                    path: bad.into(),
                    text: "fn f() {}".into(),
                }],
                digest_only: None,
                differential: None,
                timeout_secs: None,
            })
            .unwrap_err();
            assert!(err.contains("rejected"), "{bad}: {err}");
        }
    }

    #[test]
    fn summarize_passes_only_on_exit_zero_with_a_passed_finish() {
        let passed_events = serde_json::json!([
            {"type": "round_started", "round": 1, "max_rounds": 3},
            {"type": "verdict", "round": 1, "passed": true, "summary": "clean"},
            {"type": "budget", "rounds_used": 1, "rounds_max": 3, "tools_used": 2, "tools_max": 18},
            {"type": "finished", "verdict": "PASSED"},
        ]);
        let summary = summarize(Some(0), &passed_events, "");
        assert_eq!(summary["exit_code"], serde_json::json!(0));
        assert_eq!(summary["passed"], serde_json::json!(true));
        assert_eq!(summary["rounds_used"], serde_json::json!(1));
        assert_eq!(summary["rounds_max"], serde_json::json!(3));
        assert_eq!(summary["events"], passed_events);
        assert_eq!(summary["stderr_tail"], serde_json::json!(""));

        let summary = summarize(Some(1), &passed_events, "boom");
        assert_eq!(summary["exit_code"], serde_json::json!(1));
        assert_eq!(summary["passed"], serde_json::json!(false));
        assert_eq!(summary["stderr_tail"], serde_json::json!("boom"));

        let failed_events = serde_json::json!([
            {"type": "budget", "rounds_used": 3, "rounds_max": 3, "tools_used": 9, "tools_max": 18},
            {"type": "finished", "verdict": "FAILED"},
        ]);
        let summary = summarize(Some(0), &failed_events, "findings remain");
        assert_eq!(summary["passed"], serde_json::json!(false));
        assert_eq!(summary["rounds_used"], serde_json::json!(3));
        assert_eq!(summary["rounds_max"], serde_json::json!(3));
    }

    #[test]
    fn summarize_nulls_rounds_without_a_budget_event() {
        let no_budget = serde_json::json!([
            {"type": "round_started", "round": 1, "max_rounds": 3},
            {"type": "finished", "verdict": "PASSED"},
        ]);
        let summary = summarize(Some(0), &no_budget, "");
        assert_eq!(summary["passed"], serde_json::json!(true));
        assert_eq!(summary["rounds_used"], serde_json::Value::Null);
        assert_eq!(summary["rounds_max"], serde_json::Value::Null);

        let summary = summarize(None, &serde_json::json!(null), "");
        assert_eq!(summary["exit_code"], serde_json::Value::Null);
        assert_eq!(summary["passed"], serde_json::json!(false));
        assert_eq!(summary["rounds_used"], serde_json::Value::Null);
        assert_eq!(summary["rounds_max"], serde_json::Value::Null);
    }

    #[test]
    fn summarize_tails_stderr_at_4096_chars() {
        let head = "a".repeat(904);
        let tail = "b".repeat(4096);
        let stderr = format!("{head}{tail}");
        let summary = summarize(Some(0), &serde_json::json!([]), &stderr);
        let got = summary["stderr_tail"].as_str().unwrap();
        assert_eq!(got.chars().count(), 4096);
        assert!(got.chars().all(|c| c == 'b'));

        let summary = summarize(Some(0), &serde_json::json!([]), "short");
        assert_eq!(summary["stderr_tail"], serde_json::json!("short"));
    }

    fn result_text(result: &CallToolResult) -> String {
        let mut texts = Vec::new();
        for block in &result.content {
            if let ContentBlock::Text(text) = block {
                texts.push(text.text.clone());
            }
        }
        texts.join("\n")
    }

    /// Verifies repo confinement, no_verify_cmds, real
    /// cross-process RepoLock contention, RAII temp cleanup, env scrubbing,
    /// and grandchild process-tree termination on timeout.
    #[tokio::test]
    async fn mcp_rejects_unlisted_repo_enforces_cross_proc_lock_cleans_temp_and_kills_grandchildren(
    ) {
        let _env_guard = ENV_MUTEX.lock().await;

        let allowed_dir = tempfile::tempdir().unwrap();
        let unlisted_dir = tempfile::tempdir().unwrap();
        let shim_dir = tempfile::tempdir().unwrap();

        let cfg = McpServerConfig {
            allowed_repos: vec![allowed_dir.path().to_path_buf()],
            no_verify_cmds: true,
            ..McpServerConfig::from_cwd()
        };

        // (a) Unlisted repo rejected before lock acquisition or spawn.
        let mut req = base_req();
        req.repo = Some(unlisted_dir.path().to_string_lossy().into_owned());
        req.verify_cmds = vec![];
        let err = plan_with_config(req, &cfg).unwrap_err();
        assert!(err.contains("outside"), "expected confinement error: {err}");
        assert!(
            !unlisted_dir.path().join(".polymorph").exists(),
            "must not touch .polymorph in unlisted repo"
        );

        // no_verify_cmds rejects non-empty verify_cmds.
        let mut req = base_req();
        req.repo = Some(allowed_dir.path().to_string_lossy().into_owned());
        req.verify_cmds = vec!["echo nope".into()];
        let err = plan_with_config(req, &cfg).unwrap_err();
        assert!(
            err.contains("no-verify-cmds"),
            "expected no_verify_cmds error: {err}"
        );

        // (b) Real cross-process RepoLock contention returns immediate lock-busy error.
        let exe = std::env::current_exe().unwrap();
        let mut holder = Command::new(&exe)
            .args([
                "--exact",
                "tests::helper_hold_repo_lock_until_stdin_eof",
                "--nocapture",
            ])
            .env(LOCK_HOLDER_ENV, allowed_dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn lock holder");
        let mut holder_out = BufReader::new(holder.stdout.take().unwrap());
        let mut line = String::new();
        let mut seen = String::new();
        let mut locked = false;
        while holder_out.read_line(&mut line).expect("read holder stdout") > 0 {
            seen.push_str(&line);
            if line.trim() == "LOCKED" {
                locked = true;
                break;
            }
            line.clear();
        }
        assert!(locked, "holder failed to acquire lock; stdout:\n{seen}");

        let mut locked_req = base_req();
        locked_req.repo = Some(allowed_dir.path().to_string_lossy().into_owned());
        locked_req.verify_cmds = vec![];
        let locked_plan = plan_with_config(locked_req, &cfg).unwrap();
        let busy = run_drive(&locked_plan, &cfg).await.unwrap();
        assert_eq!(busy.is_error, Some(true));
        let busy_text = result_text(&busy);
        assert!(
            busy_text.contains("exit code 3") && busy_text.contains("drive.lock"),
            "expected actionable lock-busy error, got: {busy_text}"
        );

        // Release holder process and wait for clean exit.
        drop(holder.stdin.take());
        let holder_status = holder.wait().expect("reap lock holder");
        assert!(holder_status.success());

        // (c) Fake POLYMORPH_BIN spawns a sleeping grandchild, writes its PID
        //     and observed spec/events paths, checks secret env scrubbing, then
        //     blocks until timeout. After timeout, grandchild must be dead and
        //     temp files must be gone.
        let shim_src = r#"
use std::env;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("--grandchild") {
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let self_exe = env::current_exe().unwrap();
    let child = Command::new(self_exe)
        .arg("--grandchild")
        .spawn()
        .expect("spawn grandchild");
    if let Ok(pid_file) = env::var("POLYMORPH_MCP_TEST_PID_FILE") {
        fs::write(pid_file, child.id().to_string()).unwrap();
    }
    if let Ok(paths_file) = env::var("POLYMORPH_MCP_TEST_PATHS_FILE") {
        let mut spec = String::new();
        let mut events = String::new();
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--drive-spec-file" && i + 1 < args.len() {
                spec = args[i + 1].clone();
            } else if args[i] == "--events-json" && i + 1 < args.len() {
                events = args[i + 1].clone();
            }
            i += 1;
        }
        let secret_seen = env::var_os("POLYMORPH_MCP_TEST_API_KEY").is_some();
        fs::write(paths_file, format!("{spec}\n{events}\nsecret_seen={secret_seen}\n")).unwrap();
    }
    thread::sleep(Duration::from_secs(60));
}
"#;
        let shim_bin = compile_test_shim(shim_dir.path(), "timeout_shim", shim_src);
        let pid_file = shim_dir.path().join("grandchild.pid");
        let paths_file = shim_dir.path().join("paths.txt");

        let _g_bin = EnvVarGuard::set("POLYMORPH_BIN", &shim_bin);
        let _g_pid = EnvVarGuard::set("POLYMORPH_MCP_TEST_PID_FILE", &pid_file);
        let _g_paths = EnvVarGuard::set("POLYMORPH_MCP_TEST_PATHS_FILE", &paths_file);
        let _g_secret = EnvVarGuard::set("POLYMORPH_MCP_TEST_API_KEY", "test-only-dummy");

        let timeout_plan = Plan {
            goal: "trigger timeout".into(),
            artifact_files: vec!["a.rs".into()],
            diff_base: None,
            criteria: None,
            verify_cmds: vec![],
            repo: std::fs::canonicalize(allowed_dir.path()).unwrap(),
            mode: "act".into(),
            max_rounds: 1,
            timeout: Duration::from_secs(2),
            isolated_worktree: false,
            lsp_error_gate: None,
            reviewer_tools: None,
            proof_request: None,
            edit_format: None,
            protect_tests: None,
            no_verify_cmds: false,
        };
        let timeout_res = run_drive(&timeout_plan, &cfg).await.unwrap();
        assert_eq!(timeout_res.is_error, Some(true));
        let text = result_text(&timeout_res);
        assert!(text.contains("timed out"), "expected timeout error: {text}");

        let pid_str = std::fs::read_to_string(&pid_file).expect("grandchild pid written");
        let grandchild_pid: u32 = pid_str.trim().parse().expect("parse grandchild pid");
        assert!(
            wait_until_pid_dead(grandchild_pid, Duration::from_secs(5)),
            "grandchild PID {grandchild_pid} survived timeout"
        );

        let recorded = std::fs::read_to_string(&paths_file).expect("recorded paths written");
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines.len(), 3, "unexpected paths record: {recorded}");
        assert!(
            !Path::new(lines[0]).exists(),
            "spec file leaked: {}",
            lines[0]
        );
        assert!(
            !Path::new(lines[1]).exists(),
            "events file leaked: {}",
            lines[1]
        );
        if let Some(parent) = Path::new(lines[0]).parent() {
            assert!(
                !parent.exists(),
                "scratch tempdir leaked: {}",
                parent.display()
            );
        }
        assert_eq!(
            lines[2], "secret_seen=false",
            "secret env var leaked into child process"
        );
    }

    /// Verifies that leading-hyphen goal, criteria, verify_cmds, and
    /// diff_base travel strictly via `--drive-spec-file`, never in child argv,
    /// and that temporary spec/events files are deleted after completion.
    #[tokio::test]
    async fn mcp_drive_accepts_leading_hyphen_goal_criteria_and_diff_base_without_argv_leak() {
        let _env_guard = ENV_MUTEX.lock().await;

        let repo_dir = tempfile::tempdir().unwrap();
        let shim_dir = tempfile::tempdir().unwrap();
        let shim_src = r##"
use std::env;
use std::fs;

fn main() {
    let args: Vec<String> = env::args().collect();
    let argv_out = env::var("POLYMORPH_MCP_TEST_ARGV_FILE").unwrap();
    let spec_out = env::var("POLYMORPH_MCP_TEST_SPEC_COPY").unwrap();
    fs::write(argv_out, args[1..].join("\n")).unwrap();

    let mut spec_path = None;
    let mut events_path = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--drive-spec-file" && i + 1 < args.len() {
            spec_path = Some(args[i + 1].clone());
        } else if args[i] == "--events-json" && i + 1 < args.len() {
            events_path = Some(args[i + 1].clone());
        }
        i += 1;
    }
    let spec_path = spec_path.expect("missing --drive-spec-file");
    let events_path = events_path.expect("missing --events-json");
    let spec_text = fs::read_to_string(&spec_path).expect("read spec file");
    fs::write(spec_out, format!("{spec_path}\n{events_path}\n---\n{spec_text}")).unwrap();
    fs::write(
        events_path,
        r#"[{"type":"budget","rounds_used":1,"rounds_max":2},{"type":"finished","verdict":"PASSED"}]"#,
    )
    .unwrap();
}
"##;
        let shim_bin = compile_test_shim(shim_dir.path(), "spec_shim", shim_src);
        let argv_file = shim_dir.path().join("argv.txt");
        let spec_copy_file = shim_dir.path().join("spec-copy.txt");

        let _g_bin = EnvVarGuard::set("POLYMORPH_BIN", &shim_bin);
        let _g_argv = EnvVarGuard::set("POLYMORPH_MCP_TEST_ARGV_FILE", &argv_file);
        let _g_spec = EnvVarGuard::set("POLYMORPH_MCP_TEST_SPEC_COPY", &spec_copy_file);

        let cfg = config_allowing(repo_dir.path());
        let req = DriveRequest {
            goal: "--leading-hyphen-goal".into(),
            artifact_files: vec![],
            diff_base: Some("--base-ref".into()),
            criteria: Some("-c secret-criteria".into()),
            verify_cmds: vec!["-v --check".into()],
            repo: Some(repo_dir.path().to_string_lossy().into_owned()),
            workdir: None,
            mode: Some("act".into()),
            max_rounds: Some(2),
            timeout_secs: Some(60),
            isolated_worktree: Some(true),
            lsp_error_gate: Some(true),
            reviewer_tools: Some(true),
            proof_request: Some("req.json".into()),
            edit_format: Some("auto".into()),
            protect_tests: Some(true),
        };
        let planned = plan_with_config(req, &cfg).expect("leading-hyphen plan valid");
        let result = run_drive(&planned, &cfg).await.unwrap();
        assert_eq!(result.is_error, Some(false), "{result:?}");

        let argv_dump = std::fs::read_to_string(&argv_file).unwrap();
        for forbidden in [
            "--leading-hyphen-goal",
            "-c secret-criteria",
            "-v --check",
            "--base-ref",
        ] {
            assert!(
                !argv_dump.contains(forbidden),
                "sensitive field {forbidden:?} leaked into child argv:\n{argv_dump}"
            );
        }
        assert!(argv_dump.contains("--drive-spec-file"));
        assert!(argv_dump.contains("--lock-held-by-parent"));
        assert!(argv_dump.contains("--worktree-repo"));

        let spec_dump = std::fs::read_to_string(&spec_copy_file).unwrap();
        let (header, json_body) = spec_dump.split_once("\n---\n").unwrap();
        let header_lines: Vec<&str> = header.lines().collect();
        assert!(!Path::new(header_lines[0]).exists(), "spec file leaked");
        assert!(!Path::new(header_lines[1]).exists(), "events file leaked");

        let parsed: DriveSpecFile = serde_json::from_str(json_body).expect("parse captured spec");
        assert_eq!(parsed.goal, "--leading-hyphen-goal");
        assert_eq!(parsed.criteria.as_deref(), Some("-c secret-criteria"));
        assert_eq!(parsed.verify_cmds, vec!["-v --check"]);
        assert_eq!(parsed.diff_base.as_deref(), Some("--base-ref"));
        assert!(parsed.artifact_files.is_empty());
        assert_eq!(parsed.mode, "act");
        assert_eq!(parsed.max_rounds, 2);
        assert!(parsed.isolated_worktree);
        assert_eq!(parsed.lsp_error_gate, Some(true));
        assert_eq!(parsed.reviewer_tools, Some(true));
        assert_eq!(parsed.proof_request.as_deref(), Some("req.json"));
        assert_eq!(parsed.edit_format.as_deref(), Some("auto"));
        assert_eq!(parsed.protect_tests, Some(true));
    }

    #[tokio::test]
    async fn serves_the_drive_and_synthesize_tools_over_loopback() {
        let (a, b) = tokio::io::duplex(65536);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let server_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleServer, _, _>::new(ar, aw);
        let client_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleClient, _, _>::new(br, bw);
        let (server, client) = tokio::join!(
            rmcp::serve_server(PolymorphServer::new(), server_t),
            rmcp::ServiceExt::serve((), client_t)
        );
        let _server = server.unwrap();
        let client = client.unwrap();

        let listed = client.list_tools(None).await.unwrap();
        assert_eq!(listed.tools.len(), 3, "three tools: {listed:?}");
        let drive = listed
            .tools
            .iter()
            .find(|t| t.name.as_ref() == "drive")
            .expect("drive tool");
        let synthesise = listed
            .tools
            .iter()
            .find(|t| t.name.as_ref() == "synthesize_invariants")
            .expect("synthesize_invariants tool");
        let recheck = listed
            .tools
            .iter()
            .find(|t| t.name.as_ref() == "recheck_certificate")
            .expect("recheck_certificate tool");

        let synth_schema = serde_json::Value::Object(synthesise.input_schema.as_ref().clone());
        assert!(synth_schema["properties"]["source_text"].is_object());
        assert!(synth_schema["properties"]["use_model"].is_object());
        assert!(synth_schema["properties"]["include_full_certificate"].is_object());
        assert!(synth_schema["properties"]["backend"].is_object());

        let recheck_schema = serde_json::Value::Object(recheck.input_schema.as_ref().clone());
        assert!(recheck_schema["properties"]["certificate_doc"].is_object());
        assert!(recheck_schema["properties"]["sources"].is_object());
        assert!(recheck_schema["properties"]["digest_only"].is_object());
        assert!(recheck_schema["properties"]["differential"].is_object());

        let description = drive.description.as_deref().unwrap_or_default();
        assert!(description.contains("review drive"), "{description}");
        let drive_schema = serde_json::Value::Object(drive.input_schema.as_ref().clone());
        assert!(drive_schema["properties"]["goal"].is_object());
        assert!(drive_schema["properties"]["artifact_files"].is_object());
        assert!(drive_schema["properties"]["diff_base"].is_object());
        assert!(drive_schema["properties"]["workdir"].is_object());
        assert!(drive_schema["properties"]["isolated_worktree"].is_object());

        // Invalid input is refused at the tool boundary, naming the field.
        let mut params = rmcp::model::CallToolRequestParams::new("drive".to_string());
        let arguments = serde_json::json!({
            "goal": "   ",
            "artifact_files": ["crates/polymorph-mcp/src/lib.rs"],
        });
        params.arguments = arguments.as_object().cloned();
        match client.call_tool(params).await {
            Ok(result) => {
                assert_eq!(result.is_error, Some(true));
                let text = result_text(&result);
                assert!(text.contains("goal"), "must name the field: {text}");
            }
            Err(e) => {
                let msg = e.to_string();
                assert!(
                    msg.contains("goal") || msg.contains("param"),
                    "must name the refusal: {msg}"
                );
            }
        }
    }

    /// End-to-end offline check: with `offline: true` on the MCP server,
    /// `synthesize_invariants(use_model: true)` must refuse a non-loopback user
    /// provider without sending any outbound proxy request.
    #[tokio::test]
    #[ignore = "needs the built polymorph binary; run with --ignored"]
    async fn synthesize_invariants_offline_denies_non_loopback_egress() {
        let _env_guard = ENV_MUTEX.lock().await;

        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local proxy listener");
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_url = format!("http://{proxy_addr}");
        let hit_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hit_clone = Arc::clone(&hit_flag);
        let proxy_task = tokio::spawn(async move {
            if proxy_listener.accept().await.is_ok() {
                hit_clone.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let fake_home = tempfile::tempdir().unwrap();
        let cfg_dir = fake_home.path().join(".config").join("polymorph");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("config.toml"),
            r#"
[[providers]]
id = "cloud"
kind = "openai-compat"
base_url = "https://non-loopback.invalid/v1"
api_key_env = "POLYMORPH_TEST_UNUSED_KEY"

[roles]
plan = ["cloud::test-model"]
review = ["cloud::test-model"]
"#,
        )
        .unwrap();

        let _g_userprofile = EnvVarGuard::set("USERPROFILE", fake_home.path());
        let _g_home = EnvVarGuard::set("HOME", fake_home.path());
        let _g_https_proxy = EnvVarGuard::set("HTTPS_PROXY", &proxy_url);
        let _g_http_proxy = EnvVarGuard::set("HTTP_PROXY", &proxy_url);

        let cfg = McpServerConfig {
            allowed_repos: vec![fake_home.path().to_path_buf()],
            no_verify_cmds: false,
            offline: true,
            trust_repo_config: false,
            no_project_config: false,
            strict_config: false,
        };
        let (a, b) = tokio::io::duplex(262144);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let server_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleServer, _, _>::new(ar, aw);
        let client_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleClient, _, _>::new(br, bw);
        let (server, client) = tokio::join!(
            rmcp::serve_server(PolymorphServer::with_config(cfg), server_t),
            rmcp::ServiceExt::serve((), client_t)
        );
        let _server = server.unwrap();
        let client = client.unwrap();

        let program = "fn sum(n: int) -> int
  requires n >= 0
  ensures result == n * (n + 1) / 2
{
  var r: int = 0;
  var i: int = 0;
  while (i < n)
  {
    i = i + 1;
    r = r + i;
  }
  return r;
}
";
        let mut params =
            rmcp::model::CallToolRequestParams::new("synthesize_invariants".to_string());
        params.arguments = Some(
            serde_json::json!({
                "source_text": program,
                "use_model": true,
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let result = client.call_tool(params).await.expect("tool call");
        assert_eq!(result.is_error, Some(true), "{result:?}");
        let text = result_text(&result);
        assert!(
            text.contains("offline") || text.contains("loopback"),
            "expected offline refusal, got: {text}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !hit_flag.load(std::sync::atomic::Ordering::SeqCst),
            "offline synthesize_invariants must not send egress through HTTPS_PROXY"
        );
        proxy_task.abort();
    }

    /// End-to-end over loopback: the real binary synthesizes, the certificate
    /// comes back inside the response, and a false property returns isError.
    /// Ignored by default because it needs the sibling `polymorph` binary.
    #[tokio::test]
    #[ignore = "needs the built polymorph binary; run with --ignored"]
    async fn synthesize_invariants_end_to_end_over_loopback() {
        let (a, b) = tokio::io::duplex(262144);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let server_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleServer, _, _>::new(ar, aw);
        let client_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleClient, _, _>::new(br, bw);
        let (server, client) = tokio::join!(
            rmcp::serve_server(PolymorphServer::new(), server_t),
            rmcp::ServiceExt::serve((), client_t)
        );
        let _server = server.unwrap();
        let client = client.unwrap();

        let program = "fn sum(n: int) -> int
  requires n >= 0
  ensures result == n * (n + 1) / 2
{
  var r: int = 0;
  var i: int = 0;
  while (i < n)
  {
    i = i + 1;
    r = r + i;
  }
  return r;
}
";
        let mut params =
            rmcp::model::CallToolRequestParams::new("synthesize_invariants".to_string());
        params.arguments = Some(
            serde_json::json!({ "source_text": program })
                .as_object()
                .cloned()
                .unwrap(),
        );
        let result = client.call_tool(params).await.expect("tool call");
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let text = result_text(&result);
        let response: serde_json::Value = serde_json::from_str(&text).expect("response json");
        assert_eq!(response["verdict"], "proved", "{text}");
        assert_eq!(response["certificate"]["format"], "ais-cert-v1", "{text}");
        assert_eq!(
            response["certificate_doc"]["format"], "ais-cert-v1",
            "{text}"
        );

        // Recheck the returned certificate_doc against the original source.
        let mut recheck_params =
            rmcp::model::CallToolRequestParams::new("recheck_certificate".to_string());
        recheck_params.arguments = Some(
            serde_json::json!({
                "certificate_doc": response["certificate_doc"],
                "sources": [{ "path": "unit.ais", "text": program }],
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let recheck_res = client
            .call_tool(recheck_params)
            .await
            .expect("recheck call");
        assert_eq!(recheck_res.is_error, Some(false), "{recheck_res:?}");
        let recheck_json: serde_json::Value =
            serde_json::from_str(&result_text(&recheck_res)).expect("recheck json");
        assert_eq!(recheck_json["ok"], true, "{recheck_json}");

        // A false property must come back as an error verdict with a class.
        let mut params =
            rmcp::model::CallToolRequestParams::new("synthesize_invariants".to_string());
        params.arguments = Some(
            serde_json::json!({ "source_text": program, "property_expr": "result == 2 * n" })
                .as_object()
                .cloned()
                .unwrap(),
        );
        let result = client.call_tool(params).await.expect("tool call");
        assert_eq!(result.is_error, Some(true), "{result:?}");
        let text = result_text(&result);
        let response: serde_json::Value = serde_json::from_str(&text).expect("response json");
        assert_eq!(response["verdict"], "disproved", "{text}");
        assert_eq!(response["failure"]["needs_human"], true, "{text}");

        // `property_kind: "refinement"` must return expressiveness_ceiling instead
        // of failing at the MCP validation boundary.
        let mut refine_params =
            rmcp::model::CallToolRequestParams::new("synthesize_invariants".to_string());
        refine_params.arguments = Some(
            serde_json::json!({
                "source_text": program,
                "property_kind": "refinement",
                "property_expr": "result == n * (n + 1) / 2",
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let refine_res = client
            .call_tool(refine_params)
            .await
            .expect("refinement call should not fail with JSON-RPC error");
        assert_eq!(refine_res.is_error, Some(true), "{refine_res:?}");
        let refine_text = result_text(&refine_res);
        let refine_json: serde_json::Value =
            serde_json::from_str(&refine_text).expect("refinement response json");
        assert_eq!(
            refine_json["failure"]["class"], "expressiveness_ceiling",
            "{refine_text}"
        );
        assert_eq!(refine_json["failure"]["needs_human"], true, "{refine_text}");

        let leaked = Path::new(env!("CARGO_MANIFEST_DIR")).join(".polymorph");
        assert!(
            !leaked.exists(),
            "proof child left {} behind; its working directory must be the scratch tempdir",
            leaked.display()
        );
    }

    #[tokio::test]
    #[ignore = "needs the built polymorph binary and verus; run with --ignored"]
    async fn verus_synthesize_and_recheck_end_to_end_over_loopback() {
        if let Err(e) = polymorph_ais::verus_backend::VerusBackend::resolve() {
            if std::env::var_os("POLYMORPH_REQUIRE_VERUS").is_some() {
                panic!("POLYMORPH_REQUIRE_VERUS is set but no `verus` resolved: {e}");
            }
            eprintln!("SKIPPED verus_synthesize_and_recheck_end_to_end_over_loopback: {e}");
            return;
        }
        let (a, b) = tokio::io::duplex(262144);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let server_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleServer, _, _>::new(ar, aw);
        let client_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleClient, _, _>::new(br, bw);
        let (server, client) = tokio::join!(
            rmcp::serve_server(PolymorphServer::new(), server_t),
            rmcp::ServiceExt::serve((), client_t)
        );
        let _server = server.unwrap();
        let client = client.unwrap();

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
        let mut params =
            rmcp::model::CallToolRequestParams::new("synthesize_invariants".to_string());
        params.arguments = Some(
            serde_json::json!({
                "source_text": src,
                "language": "rust",
                "backend": "verus",
                "entry": "sum_to",
                "solver_timeout_s": 30,
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let result = client.call_tool(params).await.expect("verus synth call");
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let response: serde_json::Value =
            serde_json::from_str(&result_text(&result)).expect("verus response json");
        assert_eq!(response["verdict"], "proved", "{response}");
        assert_eq!(
            response["certificate_doc"]["format"], "ais-cert-v2",
            "{response}"
        );

        let mut recheck_params =
            rmcp::model::CallToolRequestParams::new("recheck_certificate".to_string());
        recheck_params.arguments = Some(
            serde_json::json!({
                "certificate_doc": response["certificate_doc"],
                "sources": [{ "path": "unit.rs", "text": src }],
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let recheck_res = client
            .call_tool(recheck_params)
            .await
            .expect("verus recheck call");
        assert_eq!(recheck_res.is_error, Some(false), "{recheck_res:?}");
        let recheck_json: serde_json::Value =
            serde_json::from_str(&result_text(&recheck_res)).expect("verus recheck json");
        assert_eq!(recheck_json["ok"], true, "{recheck_json}");
    }

    #[tokio::test]
    #[ignore = "needs the built polymorph binary and cbmc; run with --ignored"]
    async fn cbmc_synthesize_and_recheck_end_to_end_over_loopback() {
        if let Err(e) = polymorph_ais::cbmc_backend::CbmcBackend::resolve() {
            if std::env::var_os("POLYMORPH_REQUIRE_CBMC").is_some() {
                panic!("POLYMORPH_REQUIRE_CBMC is set but no `cbmc` resolved: {e}");
            }
            eprintln!("SKIPPED cbmc_synthesize_and_recheck_end_to_end_over_loopback: {e}");
            return;
        }
        let (a, b) = tokio::io::duplex(262144);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let server_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleServer, _, _>::new(ar, aw);
        let client_t =
            rmcp::transport::async_rw::AsyncRwTransport::<rmcp::RoleClient, _, _>::new(br, bw);
        let (server, client) = tokio::join!(
            rmcp::serve_server(PolymorphServer::new(), server_t),
            rmcp::ServiceExt::serve((), client_t)
        );
        let _server = server.unwrap();
        let client = client.unwrap();

        let src = r#"#include <assert.h>
int check_sum(int x, int y) {
    __CPROVER_assume(x >= 0 && x <= 100);
    __CPROVER_assume(y >= 0 && y <= 100);
    int r = x + y;
    assert(r >= 0 && r <= 200);
    return r;
}
"#;
        let mut params =
            rmcp::model::CallToolRequestParams::new("synthesize_invariants".to_string());
        params.arguments = Some(
            serde_json::json!({
                "source_text": src,
                "language": "c",
                "backend": "cbmc",
                "entry": "check_sum",
                "property_kind": "safety",
                "property_expr": "assertions",
                "solver_timeout_s": 30,
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let result = client.call_tool(params).await.expect("cbmc synth call");
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let response: serde_json::Value =
            serde_json::from_str(&result_text(&result)).expect("cbmc response json");
        assert_eq!(response["verdict"], "proved", "{response}");
        assert_eq!(
            response["certificate_doc"]["format"], "ais-cert-v2",
            "{response}"
        );

        let mut recheck_params =
            rmcp::model::CallToolRequestParams::new("recheck_certificate".to_string());
        recheck_params.arguments = Some(
            serde_json::json!({
                "certificate_doc": response["certificate_doc"],
                "sources": [{ "path": "unit.c", "text": src }],
            })
            .as_object()
            .cloned()
            .unwrap(),
        );
        let recheck_res = client
            .call_tool(recheck_params)
            .await
            .expect("cbmc recheck call");
        assert_eq!(recheck_res.is_error, Some(false), "{recheck_res:?}");
        let recheck_json: serde_json::Value =
            serde_json::from_str(&result_text(&recheck_res)).expect("cbmc recheck json");
        assert_eq!(recheck_json["ok"], true, "{recheck_json}");
    }
}

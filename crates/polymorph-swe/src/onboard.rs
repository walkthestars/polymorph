//! Local-first onboarding (`polymorph init`) and read-only zero-token preflight
//! diagnostics (`polymorph doctor`).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, ValueEnum};
use polymorph_ais::solver::{follow_shim, run_sandboxed, which, Checker, SolverSpec};
use polymorph_ais::{CbmcBackend, ProofBackend, VerusBackend};
use polymorph_core::config::{
    default_paths, load_layered, validate_provider_urls, CliOverrides, ConfigError, ConfigPaths,
    NetworkEgress, PolymorphConfig, ProjectConfigTrust, ProviderEntry, TrustOptions,
};
use polymorph_core::env_scrub::EnvScrubPolicy;
use polymorph_core::git_safe::run_git_std;
use polymorph_core::proc_tree::OutputLimit;
use polymorph_llm::catalog::Catalog;
use polymorph_llm::ollama_native::{DEFAULT_OLLAMA_BASE_URL, DEFAULT_OLLAMA_NUM_CTX};
use polymorph_llm::{build_offline_http_client, is_native_ollama_url, validate_offline_url};
use polymorph_tools::registry::v1_registry_for;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tempfile::NamedTempFile;

/// Schema version emitted by `polymorph doctor --json`.
pub const DOCTOR_SCHEMA_VERSION: &str = "doctor-v1";

/// Recommended Ollama context window written by `polymorph init`.
pub const INIT_OLLAMA_NUM_CTX: u32 = 32_768;

/// Recommended sampling temperature written by `polymorph init`.
pub const INIT_OLLAMA_TEMPERATURE: f64 = 0.2;

/// Default model placed in `Modelfile.polymorph` when `--model` is omitted.
const DEFAULT_MODELFILE_BASE: &str = "qwen2.5-coder:14b";

/// Timeout for local HTTP probes during `polymorph doctor`.
const OLLAMA_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for `git` and solver version probes during `polymorph doctor`.
const TOOL_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum directory depth scanned when detecting C/C++ source files.
const CPP_SCAN_MAX_DEPTH: usize = 2;

/// Client integration targets supported by `polymorph init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitClient {
    Claude,
    Cursor,
    Codex,
    Ollama,
}

/// Language preset hints supported by `polymorph init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitPreset {
    Python,
    Ts,
    Rust,
    #[value(name = "cpp-cmake")]
    CppCmake,
    Generic,
}

/// Configuration target scope for `polymorph init`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum InitScope {
    #[default]
    Project,
    User,
}

/// Arguments for `polymorph init`.
#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Target client(s) to configure (comma-separated or repeatable).
    #[arg(long, value_enum, value_delimiter = ',')]
    pub client: Vec<InitClient>,

    /// Ollama base URL (prefer native URL without `/v1`).
    #[arg(long, default_value = DEFAULT_OLLAMA_BASE_URL)]
    pub ollama_url: String,

    /// Optional Ollama model name to pin in config and `Modelfile.polymorph`.
    #[arg(long)]
    pub model: Option<String>,

    /// Optional language preset for verify commands and LSP hints.
    #[arg(long, value_enum)]
    pub preset: Option<InitPreset>,

    /// Write configuration at project or user scope.
    #[arg(long, value_enum, default_value_t = InitScope::Project)]
    pub scope: InitScope,

    /// Print a unified diff of planned changes without writing any files.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub dry_run: bool,

    /// Accept all generated/merged changes without prompting.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub yes: bool,
}

/// Arguments for `polymorph doctor`.
#[derive(Debug, Clone, Default, Args)]
pub struct DoctorArgs {
    /// Emit machine-readable `doctor-v1` JSON to stdout.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub json: bool,

    /// Probe the default local Ollama endpoint even if not explicitly configured.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub check_ollama: bool,

    /// Repository root to inspect (defaults to the current working directory).
    #[arg(long)]
    pub repo: Option<PathBuf>,
}

/// Severity status for a single doctor check or the overall report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

/// One diagnostic check entry inside a `doctor-v1` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub id: String,
    pub status: DoctorStatus,
    pub message: String,
    pub details: Value,
}

/// Complete `doctor-v1` preflight report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub schema_version: String,
    pub overall: DoctorStatus,
    pub checks: Vec<DoctorCheck>,
}

/// One planned (or applied) file change computed by `polymorph init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedWrite {
    pub path: PathBuf,
    pub changed: bool,
    pub diff: String,
    pub new_content: String,
}

/// Outcome returned by [`run_init_with_roots`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitReport {
    pub dry_run: bool,
    pub writes: Vec<PlannedWrite>,
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
}

/// Run `polymorph init` using the current directory and user config/home directories.
pub async fn run_init(args: InitArgs, offline: bool) -> anyhow::Result<()> {
    let repo_root = std::env::current_dir()?;
    let user_cfg_dir = resolve_user_config_dir();
    let home_dir = resolve_home_dir();
    let report = run_init_with_roots(&args, offline, &repo_root, &user_cfg_dir, &home_dir)?;

    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
    for write in &report.writes {
        if write.changed {
            if args.dry_run {
                println!("would update {}", write.path.display());
            } else {
                println!("updated {}", write.path.display());
            }
            if !write.diff.is_empty() {
                print!("{}", write.diff);
            }
        } else {
            println!("unchanged {}", write.path.display());
        }
    }
    for note in &report.notes {
        println!("note: {note}");
    }
    Ok(())
}

/// Run `polymorph init` against explicit roots so tests never touch the real home directory.
pub fn run_init_with_roots(
    args: &InitArgs,
    offline: bool,
    repo_root: &Path,
    user_config_dir: &Path,
    home_dir: &Path,
) -> anyhow::Result<InitReport> {
    use std::io::IsTerminal;
    run_init_with_roots_interactive(
        args,
        offline,
        repo_root,
        user_config_dir,
        home_dir,
        std::io::stdin().is_terminal(),
    )
}

fn run_init_with_roots_interactive(
    args: &InitArgs,
    offline: bool,
    repo_root: &Path,
    user_config_dir: &Path,
    home_dir: &Path,
    stdin_is_tty: bool,
) -> anyhow::Result<InitReport> {
    let ollama_url = args.ollama_url.trim().trim_end_matches('/').to_string();
    let mut warnings = Vec::new();
    let mut notes = Vec::new();

    if offline {
        validate_offline_url(&ollama_url).map_err(|msg| anyhow::anyhow!(msg))?;
    } else if !ollama_url.is_empty() {
        let parsed = url::Url::parse(&ollama_url)
            .map_err(|e| anyhow::anyhow!("invalid --ollama-url '{ollama_url}': {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            anyhow::bail!(
                "invalid --ollama-url '{ollama_url}': only http:// and https:// schemes are supported"
            );
        }
        if parsed.scheme() == "http" && !polymorph_core::config::is_loopback_url(&parsed) {
            warnings.push(format!(
                "plain HTTP Ollama URL '{ollama_url}' is non-loopback; prefer https:// or a loopback address"
            ));
        }
    }

    if is_v1_endpoint(&ollama_url) {
        let native = strip_v1_suffix(&ollama_url);
        warnings.push(format!(
            "Ollama URL '{ollama_url}' uses OpenAI-compat `/v1`; prefer native '{native}' for explicit `num_ctx` and structured JSON schema output"
        ));
    }

    let clients = effective_clients(args);
    let mut staged: BTreeMap<PathBuf, (Option<String>, String)> = BTreeMap::new();
    let mut private_paths: Vec<PathBuf> = Vec::new();

    for client in &clients {
        match client {
            InitClient::Claude => {
                let (path, mcp_args) = match args.scope {
                    InitScope::Project => (
                        repo_root.join(".mcp.json"),
                        vec![
                            "mcp".to_string(),
                            "--allow-repo".to_string(),
                            ".".to_string(),
                        ],
                    ),
                    InitScope::User => (home_dir.join(".claude.json"), vec!["mcp".to_string()]),
                };
                stage_update(&mut staged, &path, |existing| {
                    merge_json_mcp_server(existing, &mcp_args)
                })?;
                if args.scope == InitScope::User {
                    private_paths.push(path);
                }
            }
            InitClient::Cursor => {
                let (path, mcp_args) = match args.scope {
                    InitScope::Project => (
                        repo_root.join(".cursor").join("mcp.json"),
                        vec![
                            "mcp".to_string(),
                            "--allow-repo".to_string(),
                            ".".to_string(),
                        ],
                    ),
                    InitScope::User => (
                        home_dir.join(".cursor").join("mcp.json"),
                        vec!["mcp".to_string()],
                    ),
                };
                stage_update(&mut staged, &path, |existing| {
                    merge_json_mcp_server(existing, &mcp_args)
                })?;
                if args.scope == InitScope::User {
                    private_paths.push(path);
                }
            }
            InitClient::Codex => {
                let (path, mcp_args) = match args.scope {
                    InitScope::Project => (
                        repo_root.join(".codex").join("config.toml"),
                        vec![
                            "mcp".to_string(),
                            "--allow-repo".to_string(),
                            ".".to_string(),
                        ],
                    ),
                    InitScope::User => (
                        home_dir.join(".codex").join("config.toml"),
                        vec!["mcp".to_string()],
                    ),
                };
                stage_update(&mut staged, &path, |existing| {
                    merge_codex_mcp_toml(existing, &mcp_args)
                })?;
                if args.scope == InitScope::User {
                    private_paths.push(path);
                }
            }
            InitClient::Ollama => {
                let cfg_path = polymorph_config_path(args.scope, repo_root, user_config_dir);
                let model = args
                    .model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                stage_update(&mut staged, &cfg_path, |existing| {
                    merge_ollama_config_toml(existing, &ollama_url, model)
                })?;
                if args.scope == InitScope::User {
                    private_paths.push(cfg_path);
                }

                let modelfile_path =
                    modelfile_path_for_scope(args.scope, repo_root, user_config_dir);
                let base_model = bare_ollama_model_name(model.unwrap_or(DEFAULT_MODELFILE_BASE));
                let content = render_modelfile(&base_model);
                stage_update(&mut staged, &modelfile_path, |_| Ok(content.clone()))?;
                let action_word = if args.dry_run { "planned" } else { "written" };
                notes.push(format!(
                    "optional Modelfile {action_word} at {} (build with `ollama create polymorph -f {}`)",
                    modelfile_path.display(),
                    modelfile_path.display()
                ));
            }
        }
    }

    if let Some(preset) = args.preset {
        let cfg_path = polymorph_config_path(args.scope, repo_root, user_config_dir);
        let hint = preset_hint(preset);
        stage_update(&mut staged, &cfg_path, |existing| {
            merge_preset_config_toml(existing, &hint)
        })?;
        if args.scope == InitScope::User && !private_paths.contains(&cfg_path) {
            private_paths.push(cfg_path);
        }
        notes.push(hint.note.to_string());
    }

    if args.scope == InitScope::Project
        && staged.contains_key(&repo_root.join(".polymorph").join("config.toml"))
    {
        notes.push(
            "project config .polymorph/config.toml is untrusted by default; run `polymorph trust add` to activate providers, roles, verify_cmds, and lsp_servers, or re-run with `--scope user`"
                .to_string(),
        );
    }

    let mut pending_changes = 0usize;
    let mut planned = Vec::with_capacity(staged.len());
    for (path, (original, new_content)) in staged {
        let old_str = original.as_deref().unwrap_or("");
        let changed = original.as_deref() != Some(new_content.as_str());
        if changed {
            pending_changes += 1;
        }
        let diff = if changed {
            unified_diff(&path, old_str, &new_content)
        } else {
            String::new()
        };
        planned.push(PlannedWrite {
            path,
            changed,
            diff,
            new_content,
        });
    }

    if !args.dry_run && !args.yes && pending_changes > 0 {
        if !stdin_is_tty {
            anyhow::bail!(
                "refusing to write {pending_changes} file(s) without --yes in non-interactive mode (pass --dry-run to preview or --yes to apply)"
            );
        }
        for w in &planned {
            if w.changed {
                eprintln!("planned update {}", w.path.display());
                if !w.diff.is_empty() {
                    eprint!("{}", w.diff);
                }
            }
        }
        eprint!("Apply {pending_changes} change(s)? [y/N]: ");
        use std::io::Write;
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        let trimmed = answer.trim().to_ascii_lowercase();
        if trimmed != "y" && trimmed != "yes" {
            anyhow::bail!("aborted by user; no files were written");
        }
    }

    if !args.dry_run {
        for w in &planned {
            if w.changed {
                let is_private = private_paths.contains(&w.path);
                write_file_atomic(&w.path, w.new_content.as_bytes(), is_private)?;
            }
        }
    }

    Ok(InitReport {
        dry_run: args.dry_run,
        writes: planned,
        notes,
        warnings,
    })
}

/// Run `polymorph doctor`, printing text or `doctor-v1` JSON and returning exit code 1 on fail.
pub async fn run_doctor(
    args: DoctorArgs,
    trust_opts: &TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<()> {
    let paths = match &args.repo {
        Some(repo) => ConfigPaths::for_repo(repo),
        None => ConfigPaths::default_for_cwd(),
    };
    let report = run_doctor_with_paths(&args, &paths, trust_opts, cli_offline).await?;

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for check in &report.checks {
            let badge = match check.status {
                DoctorStatus::Pass => "PASS",
                DoctorStatus::Warn => "WARN",
                DoctorStatus::Fail => "FAIL",
            };
            println!("[{badge}] {}: {}", check.id, check.message);
        }
        let overall = match report.overall {
            DoctorStatus::Pass => "pass",
            DoctorStatus::Warn => "warn",
            DoctorStatus::Fail => "fail",
        };
        println!("overall: {overall}");
    }

    if report.overall == DoctorStatus::Fail {
        let strict_violation = report
            .checks
            .iter()
            .any(|c| c.details.get("strict_violation").and_then(Value::as_bool) == Some(true));
        if strict_violation {
            return Err(crate::CliExit::new(
                crate::CliExit::USAGE_OR_STRICT_CONFIG,
                "strict config rejected untrusted project keys",
            )
            .into());
        }
        return Err(crate::CliExit::new(1, "doctor found failing checks").into());
    }
    Ok(())
}

/// Run all 8 `doctor-v1` checks against explicit [`ConfigPaths`].
///
/// Read-only and zero-token: never mutates files or invokes model inference.
pub async fn run_doctor_with_paths(
    args: &DoctorArgs,
    paths: &ConfigPaths,
    trust_opts: &TrustOptions,
    cli_offline: bool,
) -> anyhow::Result<DoctorReport> {
    let repo_root = args
        .repo
        .clone()
        .or_else(|| paths.repo_root.clone())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let (trust_check, config, repo_trusted) = check_config_trust(paths, trust_opts);
    let effective_offline =
        cli_offline || config.policy.network_egress == NetworkEgress::LocalhostOnly;

    let offline_check = check_config_offline(&config, effective_offline);
    let ollama_check = check_provider_ollama(&config, args.check_ollama, effective_offline).await;
    let catalog_check = check_catalog_offline(paths);
    let git_check = check_tools_git(&repo_root, &config, repo_trusted);
    let lsp_check = check_lsp_readiness(&repo_root, &config);
    let verify_check = check_verify_cmds(&config);
    let proof_check = check_proof_backends();

    let checks = vec![
        trust_check,
        offline_check,
        ollama_check,
        catalog_check,
        git_check,
        lsp_check,
        verify_check,
        proof_check,
    ];

    let overall = checks
        .iter()
        .map(|c| c.status)
        .max()
        .unwrap_or(DoctorStatus::Pass);

    Ok(DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION.to_string(),
        overall,
        checks,
    })
}

fn check_config_trust(
    paths: &ConfigPaths,
    trust_opts: &TrustOptions,
) -> (DoctorCheck, PolymorphConfig, bool) {
    match load_layered(paths, &CliOverrides::default(), trust_opts) {
        Ok(loaded) => {
            let repo_trusted = matches!(
                loaded.trust,
                ProjectConfigTrust::TrustedByRecord | ProjectConfigTrust::TrustedByCliFlag
            );
            let (status, message) = if loaded.stripped_keys.is_empty() {
                (
                    DoctorStatus::Pass,
                    format!("project config trust: {}", trust_label(loaded.trust)),
                )
            } else {
                (
                    DoctorStatus::Warn,
                    format!(
                        "project config trust: {}; stripped {} untrusted key(s): {}",
                        trust_label(loaded.trust),
                        loaded.stripped_keys.len(),
                        loaded.stripped_keys.join(", ")
                    ),
                )
            };
            let check = DoctorCheck {
                id: "config.trust".to_string(),
                status,
                message,
                details: json!({
                    "trust": trust_label(loaded.trust),
                    "stripped_keys": loaded.stripped_keys,
                    "config_sha256": loaded.config_sha256,
                    "policy_digest": loaded.policy_digest,
                }),
            };
            (check, loaded.config, repo_trusted)
        }
        Err(err) => {
            if let Some(ConfigError::StrictConfigViolation { stripped_keys }) =
                err.downcast_ref::<ConfigError>()
            {
                let mut lenient = trust_opts.clone();
                lenient.strict_config = false;
                let fallback_cfg = load_layered(paths, &CliOverrides::default(), &lenient)
                    .map(|l| l.config)
                    .unwrap_or_default();
                let check = DoctorCheck {
                    id: "config.trust".to_string(),
                    status: DoctorStatus::Fail,
                    message: format!(
                        "strict config rejected {} untrusted key(s): {}",
                        stripped_keys.len(),
                        stripped_keys.join(", ")
                    ),
                    details: json!({
                        "trust": "untrusted",
                        "strict_violation": true,
                        "stripped_keys": stripped_keys,
                    }),
                };
                return (check, fallback_cfg, false);
            }
            let check = DoctorCheck {
                id: "config.trust".to_string(),
                status: DoctorStatus::Fail,
                message: format!("failed to load layered config: {err}"),
                details: json!({
                    "error": err.to_string(),
                }),
            };
            (check, PolymorphConfig::default(), false)
        }
    }
}

fn check_config_offline(config: &PolymorphConfig, effective_offline: bool) -> DoctorCheck {
    let mut violations = Vec::new();
    let mut warnings = Vec::new();

    if effective_offline {
        for provider in &config.providers {
            let trimmed = provider.base_url.trim();
            if trimmed.is_empty() {
                if !provider.id.eq_ignore_ascii_case("ollama") {
                    violations.push(format!(
                        "provider '{}': offline mode denies provider without an explicit loopback base_url",
                        provider.id
                    ));
                }
                continue;
            }
            if let Err(err) = validate_offline_url(trimmed) {
                violations.push(format!("provider '{}': {err}", provider.id));
            }
        }
        let web_url = config.web.base_url.trim();
        if !web_url.is_empty() {
            if let Err(err) = validate_offline_url(web_url) {
                violations.push(format!("[web] base_url: {err}"));
            }
        }
    } else if let Err(err) =
        validate_provider_urls(&config.providers, config.policy.allow_insecure_http)
    {
        warnings.push(err.to_string());
    }

    let (status, message) = if !violations.is_empty() {
        (
            DoctorStatus::Fail,
            format!(
                "offline policy violated by {} endpoint(s)",
                violations.len()
            ),
        )
    } else if !warnings.is_empty() {
        (DoctorStatus::Warn, warnings.join("; "))
    } else if effective_offline {
        (
            DoctorStatus::Pass,
            "offline mode active; all configured endpoints are loopback-only and web tools are disabled".to_string(),
        )
    } else {
        (
            DoctorStatus::Pass,
            "online egress permitted; configured provider URLs valid".to_string(),
        )
    };

    DoctorCheck {
        id: "config.offline".to_string(),
        status,
        message,
        details: json!({
            "offline_enforced": effective_offline,
            "network_egress": format!("{:?}", config.policy.network_egress).to_lowercase(),
            "web_base_url": config.web.base_url,
            "web_disabled": effective_offline,
            "violations": violations,
            "warnings": warnings,
        }),
    }
}

async fn check_provider_ollama(
    config: &PolymorphConfig,
    force_check: bool,
    effective_offline: bool,
) -> DoctorCheck {
    let ollama_providers: Vec<&ProviderEntry> = config
        .providers
        .iter()
        .filter(|p| is_ollama_provider(p))
        .collect();

    if ollama_providers.is_empty() && !force_check {
        return DoctorCheck {
            id: "provider.ollama".to_string(),
            status: DoctorStatus::Pass,
            message: "no Ollama provider configured (skipped)".to_string(),
            details: json!({ "configured": false }),
        };
    }

    let default_entry = ProviderEntry {
        id: "ollama".to_string(),
        base_url: DEFAULT_OLLAMA_BASE_URL.to_string(),
        ..ProviderEntry::default()
    };
    let targets: Vec<&ProviderEntry> = if ollama_providers.is_empty() {
        vec![&default_entry]
    } else {
        ollama_providers
    };

    let mut warnings = Vec::new();
    let mut failures = Vec::new();
    let mut probed = Vec::new();

    let local_tool_count = v1_registry_for(true, config.agent.local_extra_tools).len();
    if local_tool_count > 6 {
        warnings.push(format!(
            "local tool count is {local_tool_count} (> 6; `local_extra_tools = true` inflates local prompt schemas)"
        ));
    }

    let client = if effective_offline {
        build_offline_http_client()
    } else {
        reqwest::Client::builder()
            .build()
            .map_err(|e| anyhow::anyhow!("failed to build HTTP client: {e}"))
    };
    let client = match client {
        Ok(c) => c,
        Err(err) => {
            return DoctorCheck {
                id: "provider.ollama".to_string(),
                status: DoctorStatus::Fail,
                message: err.to_string(),
                details: json!({ "error": err.to_string() }),
            };
        }
    };

    for provider in targets {
        let raw_url = if provider.base_url.trim().is_empty() {
            DEFAULT_OLLAMA_BASE_URL.to_string()
        } else {
            provider.base_url.trim().trim_end_matches('/').to_string()
        };

        let uses_v1 = is_v1_endpoint(&raw_url);
        let native_base = if uses_v1 {
            let stripped = strip_v1_suffix(&raw_url);
            warnings.push(format!(
                "provider '{}' uses OpenAI-compat `/v1` endpoint '{raw_url}' (low stock num_ctx); recommend native '{stripped}'",
                provider.id
            ));
            stripped
        } else {
            raw_url.clone()
        };

        if effective_offline {
            if let Err(err) = validate_offline_url(&native_base) {
                failures.push(format!("provider '{}': {err}", provider.id));
                probed.push(json!({
                    "id": provider.id,
                    "base_url": raw_url,
                    "native_base": native_base,
                    "uses_v1": uses_v1,
                    "reachable": false,
                    "offline_rejected": err,
                }));
                continue;
            }
        }

        let tags_url = format!("{native_base}/api/tags");
        let tags_resp = client
            .get(&tags_url)
            .timeout(OLLAMA_PROBE_TIMEOUT)
            .send()
            .await;

        let available_models: Vec<String> = match tags_resp {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(body) => parse_ollama_tag_names(&body),
                Err(err) => {
                    warnings.push(format!(
                        "provider '{}': invalid JSON from {tags_url}: {err}",
                        provider.id
                    ));
                    probed.push(json!({
                        "id": provider.id,
                        "base_url": raw_url,
                        "native_base": native_base,
                        "uses_v1": uses_v1,
                        "reachable": true,
                        "tags_error": err.to_string(),
                    }));
                    continue;
                }
            },
            Ok(resp) => {
                let code = resp.status().as_u16();
                warnings.push(format!(
                    "provider '{}': {tags_url} returned HTTP {code}",
                    provider.id
                ));
                probed.push(json!({
                    "id": provider.id,
                    "base_url": raw_url,
                    "native_base": native_base,
                    "uses_v1": uses_v1,
                    "reachable": false,
                    "http_status": code,
                }));
                continue;
            }
            Err(err) => {
                warnings.push(format!(
                    "provider '{}': Ollama unreachable at {native_base}: {err}",
                    provider.id
                ));
                probed.push(json!({
                    "id": provider.id,
                    "base_url": raw_url,
                    "native_base": native_base,
                    "uses_v1": uses_v1,
                    "reachable": false,
                    "error": err.to_string(),
                }));
                continue;
            }
        };

        let configured_num_ctx = provider.num_ctx.unwrap_or(DEFAULT_OLLAMA_NUM_CTX);
        let mut model_reports = Vec::new();
        let show_url = format!("{native_base}/api/show");

        let role_prefix = format!("{}::", provider.id);
        let mut models_to_check: Vec<String> = Vec::new();
        for m in provider.models.iter().chain(
            config
                .roles
                .values()
                .flat_map(|chain| chain.iter())
                .filter(|m| m.starts_with(&role_prefix)),
        ) {
            if !models_to_check.contains(m) {
                models_to_check.push(m.clone());
            }
        }

        for model in &models_to_check {
            let bare = bare_ollama_model_name(model);
            let present = model_present_in_tags(&bare, &available_models);
            if !present {
                warnings.push(format!(
                    "provider '{}': configured model '{bare}' not found in /api/tags",
                    provider.id
                ));
            }

            let mut context_ceiling = None;
            let show_resp = client
                .post(&show_url)
                .timeout(OLLAMA_PROBE_TIMEOUT)
                .json(&json!({ "name": bare }))
                .send()
                .await;

            if let Ok(resp) = show_resp {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<Value>().await {
                        context_ceiling = extract_context_length(&body);
                    }
                }
            }

            if let Some(ceiling) = context_ceiling {
                if u64::from(configured_num_ctx) > ceiling {
                    warnings.push(format!(
                        "provider '{}' model '{bare}': configured num_ctx={configured_num_ctx} exceeds model context_length ceiling {ceiling} (VRAM/truncation risk)",
                        provider.id
                    ));
                } else if configured_num_ctx > INIT_OLLAMA_NUM_CTX {
                    warnings.push(format!(
                        "provider '{}' model '{bare}': num_ctx={configured_num_ctx} is high and may increase VRAM pressure",
                        provider.id
                    ));
                }
            } else if configured_num_ctx > INIT_OLLAMA_NUM_CTX {
                warnings.push(format!(
                    "provider '{}' model '{bare}': num_ctx={configured_num_ctx} is high and may increase VRAM pressure",
                    provider.id
                ));
            }

            model_reports.push(json!({
                "model": bare,
                "available": present,
                "configured_num_ctx": configured_num_ctx,
                "context_length_ceiling": context_ceiling,
            }));
        }

        probed.push(json!({
            "id": provider.id,
            "base_url": raw_url,
            "native_base": native_base,
            "uses_v1": uses_v1,
            "reachable": true,
            "available_models": available_models,
            "configured_num_ctx": configured_num_ctx,
            "models": model_reports,
        }));
    }

    let (status, message) = if !failures.is_empty() {
        (DoctorStatus::Fail, failures.join("; "))
    } else if !warnings.is_empty() {
        (DoctorStatus::Warn, warnings.join("; "))
    } else {
        (
            DoctorStatus::Pass,
            format!("Ollama reachable; local tool count={local_tool_count}"),
        )
    };

    DoctorCheck {
        id: "provider.ollama".to_string(),
        status,
        message,
        details: json!({
            "configured": true,
            "local_tool_count": local_tool_count,
            "local_extra_tools": config.agent.local_extra_tools,
            "providers": probed,
            "warnings": warnings,
            "failures": failures,
        }),
    }
}

fn check_catalog_offline(paths: &ConfigPaths) -> DoctorCheck {
    let fallback = Catalog::fallback();
    let cache_path = paths
        .user_config
        .parent()
        .map(|d| d.join("models.dev.json"));
    let cache_status = match &cache_path {
        Some(p) if p.exists() => match Catalog::load(Some(p)) {
            Ok(cat) => Ok((cat.len(), true)),
            Err(err) => Err(err.to_string()),
        },
        _ => Ok((fallback.len(), false)),
    };

    if fallback.is_empty() {
        return DoctorCheck {
            id: "catalog.offline".to_string(),
            status: DoctorStatus::Fail,
            message: "embedded fallback catalog is empty".to_string(),
            details: json!({ "fallback_models": 0 }),
        };
    }

    match cache_status {
        Ok((merged_count, cache_present)) => DoctorCheck {
            id: "catalog.offline".to_string(),
            status: DoctorStatus::Pass,
            message: format!(
                "embedded catalog loaded ({} models; cache_present={cache_present})",
                fallback.len()
            ),
            details: json!({
                "fallback_models": fallback.len(),
                "merged_models": merged_count,
                "cache_present": cache_present,
            }),
        },
        Err(err) => DoctorCheck {
            id: "catalog.offline".to_string(),
            status: DoctorStatus::Warn,
            message: format!(
                "embedded fallback catalog loaded ({} models), but cache failed to load: {err}",
                fallback.len()
            ),
            details: json!({
                "fallback_models": fallback.len(),
                "cache_present": true,
                "cache_error": err,
            }),
        },
    }
}

fn check_tools_git(repo_root: &Path, config: &PolymorphConfig, repo_trusted: bool) -> DoctorCheck {
    let env_policy: EnvScrubPolicy = config.env_scrub_policy();
    let ver_out = run_git_std(
        None,
        &["--version"],
        true,
        &env_policy,
        TOOL_PROBE_TIMEOUT,
        OutputLimit::default(),
    );

    let git_version = match ver_out {
        Ok(out) if out.status.is_some_and(|s| s.success()) && !out.timed_out => {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        }
        Ok(out) => {
            return DoctorCheck {
                id: "tools.git".to_string(),
                status: DoctorStatus::Fail,
                message: format!(
                    "git --version failed (timed_out={}, status={:?})",
                    out.timed_out, out.status
                ),
                details: json!({
                    "git_available": false,
                    "timed_out": out.timed_out,
                    "stderr": String::from_utf8_lossy(&out.stderr).trim(),
                }),
            };
        }
        Err(err) => {
            return DoctorCheck {
                id: "tools.git".to_string(),
                status: DoctorStatus::Fail,
                message: format!("git is not available: {err}"),
                details: json!({
                    "git_available": false,
                    "error": err.to_string(),
                }),
            };
        }
    };

    let wt_out = run_git_std(
        Some(repo_root),
        &["rev-parse", "--is-inside-work-tree"],
        repo_trusted,
        &env_policy,
        TOOL_PROBE_TIMEOUT,
        OutputLimit::default(),
    );

    let inside_worktree = wt_out.as_ref().ok().is_some_and(|out| {
        out.status.is_some_and(|s| s.success())
            && !out.timed_out
            && String::from_utf8_lossy(&out.stdout).trim() == "true"
    });

    if !inside_worktree {
        return DoctorCheck {
            id: "tools.git".to_string(),
            status: DoctorStatus::Warn,
            message: format!("{git_version}; target directory is not a git worktree"),
            details: json!({
                "git_available": true,
                "git_version": git_version,
                "inside_worktree": false,
            }),
        };
    }

    let status_out = run_git_std(
        Some(repo_root),
        &["status", "--short"],
        repo_trusted,
        &env_policy,
        TOOL_PROBE_TIMEOUT,
        OutputLimit::default(),
    );
    let dirty_files = status_out
        .ok()
        .filter(|out| out.status.is_some_and(|s| s.success()) && !out.timed_out)
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count()
        });

    DoctorCheck {
        id: "tools.git".to_string(),
        status: DoctorStatus::Pass,
        message: match dirty_files {
            Some(0) => format!("{git_version}; clean git worktree"),
            Some(n) => format!("{git_version}; git worktree ({n} changed path(s))"),
            None => format!("{git_version}; git worktree detected"),
        },
        details: json!({
            "git_available": true,
            "git_version": git_version,
            "inside_worktree": true,
            "dirty_files": dirty_files,
        }),
    }
}

fn check_lsp_readiness(repo_root: &Path, config: &PolymorphConfig) -> DoctorCheck {
    let mut warnings = Vec::new();
    let mut server_reports = Vec::new();
    let mut clangd_configured = false;

    for server in &config.lsp_servers {
        let cmd = server.cmd.trim();
        let found = resolve_command_on_path(cmd);
        if found.is_none() {
            warnings.push(format!(
                "LSP server '{}' command '{cmd}' not found on PATH",
                server.id
            ));
        }
        if cmd.to_ascii_lowercase().contains("clangd")
            || server
                .languages
                .iter()
                .any(|l| matches!(l.to_ascii_lowercase().as_str(), "c" | "cpp" | "c++"))
        {
            clangd_configured = true;
        }
        server_reports.push(json!({
            "id": server.id,
            "cmd": cmd,
            "available": found.is_some(),
        }));
    }

    let is_cpp_project = clangd_configured || detect_cpp_project(repo_root);
    let has_compile_commands = repo_root.join("compile_commands.json").is_file()
        || repo_root
            .join("build")
            .join("compile_commands.json")
            .is_file();
    if is_cpp_project && !has_compile_commands {
        warnings.push(
            "missing compile_commands.json for C/C++ or clangd project (generate with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`)"
                .to_string(),
        );
    }

    let path_dirs = collect_path_dirs();
    let mut missing_local_bins = Vec::new();
    for rel in [".venv/bin", ".venv/Scripts", "node_modules/.bin"] {
        let candidate = repo_root.join(rel);
        if candidate.is_dir() && !dir_in_path(&candidate, &path_dirs) {
            missing_local_bins.push(rel.to_string());
            warnings.push(format!(
                "project tool directory '{rel}' exists but is not on PATH"
            ));
        }
    }

    let status = if warnings.is_empty() {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };
    let message = if warnings.is_empty() {
        "LSP environment ready".to_string()
    } else {
        warnings.join("; ")
    };

    DoctorCheck {
        id: "lsp.readiness".to_string(),
        status,
        message,
        details: json!({
            "servers": server_reports,
            "is_cpp_project": is_cpp_project,
            "has_compile_commands": has_compile_commands,
            "missing_local_bins_on_path": missing_local_bins,
            "warnings": warnings,
        }),
    }
}

fn check_verify_cmds(config: &PolymorphConfig) -> DoctorCheck {
    if config.agent.verify_cmds.is_empty() {
        return DoctorCheck {
            id: "verify.cmds".to_string(),
            status: DoctorStatus::Pass,
            message: "no verify_cmds configured".to_string(),
            details: json!({ "commands": [] }),
        };
    }

    let mut warnings = Vec::new();
    let mut reports = Vec::new();

    for cmd in &config.agent.verify_cmds {
        let exe = extract_command_executable(cmd);
        let available = exe
            .as_deref()
            .is_some_and(|e| resolve_command_on_path(e).is_some());
        if let Some(ref e) = exe {
            if !available {
                warnings.push(format!(
                    "verify command executable '{e}' not found on PATH (from `{cmd}`)"
                ));
            }
        }
        let watch_reason = detect_watch_mode_command(cmd);
        if let Some(reason) = watch_reason {
            warnings.push(format!(
                "verify command `{cmd}` appears to run in watch/dev mode ({reason})"
            ));
        }
        reports.push(json!({
            "command": cmd,
            "executable": exe,
            "available": available,
            "watch_mode": watch_reason,
        }));
    }

    let status = if warnings.is_empty() {
        DoctorStatus::Pass
    } else {
        DoctorStatus::Warn
    };
    let message = if warnings.is_empty() {
        format!(
            "all {} verify command(s) available and non-interactive",
            config.agent.verify_cmds.len()
        )
    } else {
        warnings.join("; ")
    };

    DoctorCheck {
        id: "verify.cmds".to_string(),
        status,
        message,
        details: json!({
            "commands": reports,
            "warnings": warnings,
        }),
    }
}

fn check_proof_backends() -> DoctorCheck {
    let mut missing = Vec::new();
    let mut backends = serde_json::Map::new();

    // z3
    match Checker::resolve(SolverSpec::z3(TOOL_PROBE_TIMEOUT)) {
        Ok(checker) => {
            backends.insert(
                "z3".to_string(),
                json!({
                    "available": true,
                    "version": checker.version,
                }),
            );
        }
        Err(err) => {
            missing.push("z3");
            backends.insert(
                "z3".to_string(),
                json!({
                    "available": false,
                    "detail": err,
                }),
            );
        }
    }

    // cvc5 (follow launcher shim before probing)
    match which("cvc5") {
        Some(raw_path) => {
            let bin = follow_shim(&raw_path);
            let version = probe_version_flag(&bin, "--version");
            backends.insert(
                "cvc5".to_string(),
                json!({
                    "available": true,
                    "version": version,
                }),
            );
        }
        None => {
            missing.push("cvc5");
            backends.insert(
                "cvc5".to_string(),
                json!({
                    "available": false,
                    "detail": "cvc5 executable was not found on PATH",
                }),
            );
        }
    }

    // verus (+ pinned rustc toolchain_id)
    match VerusBackend::resolve() {
        Ok(verus) => {
            let pin = verus.toolchain_pin();
            backends.insert(
                "verus".to_string(),
                json!({
                    "available": true,
                    "version": pin.version,
                    "toolchain_id": pin.toolchain_id,
                    "components": pin.components.len(),
                }),
            );
        }
        Err(err) => {
            missing.push("verus");
            backends.insert(
                "verus".to_string(),
                json!({
                    "available": false,
                    "detail": err,
                }),
            );
        }
    }

    // cbmc (follows shim inside CbmcBackend::resolve)
    match CbmcBackend::resolve() {
        Ok(cbmc) => {
            backends.insert(
                "cbmc".to_string(),
                json!({
                    "available": true,
                    "version": cbmc.version(),
                }),
            );
        }
        Err(err) => {
            missing.push("cbmc");
            backends.insert(
                "cbmc".to_string(),
                json!({
                    "available": false,
                    "detail": err,
                }),
            );
        }
    }

    let (status, message) = if missing.is_empty() {
        (
            DoctorStatus::Pass,
            "all proof backends available (z3, cvc5, verus, cbmc)".to_string(),
        )
    } else {
        (
            DoctorStatus::Warn,
            format!(
                "optional proof backend(s) unavailable: {}",
                missing.join(", ")
            ),
        )
    };

    DoctorCheck {
        id: "proof.backends".to_string(),
        status,
        message,
        details: json!({
            "missing": missing,
            "backends": Value::Object(backends),
        }),
    }
}

// ---------------------------------------------------------------------------
// Init merge & rendering helpers
// ---------------------------------------------------------------------------

struct PresetHint {
    verify_cmds: &'static [&'static str],
    lsp: Option<PresetLsp>,
    note: &'static str,
}

struct PresetLsp {
    id: &'static str,
    cmd: &'static str,
    args: &'static [&'static str],
    languages: &'static [&'static str],
}

fn preset_hint(preset: InitPreset) -> PresetHint {
    match preset {
        InitPreset::Python => PresetHint {
            verify_cmds: &["python -m pytest"],
            lsp: Some(PresetLsp {
                id: "python",
                cmd: "pyright-langserver",
                args: &["--stdio"],
                languages: &["python"],
            }),
            note: "python preset configured (ensure `.venv/bin` or `.venv/Scripts` is on PATH)",
        },
        InitPreset::Ts => PresetHint {
            verify_cmds: &["npx tsc --noEmit", "npx vitest run"],
            lsp: Some(PresetLsp {
                id: "typescript",
                cmd: "typescript-language-server",
                args: &["--stdio"],
                languages: &["typescript", "javascript"],
            }),
            note: "ts preset configured with non-watch `npx vitest run` (ensure `node_modules/.bin` is on PATH if needed)",
        },
        InitPreset::Rust => PresetHint {
            verify_cmds: &["cargo check --all-targets", "cargo test"],
            lsp: Some(PresetLsp {
                id: "rust",
                cmd: "rust-analyzer",
                args: &[],
                languages: &["rust"],
            }),
            note: "rust preset configured with `cargo check --all-targets` and `cargo test`",
        },
        InitPreset::CppCmake => PresetHint {
            verify_cmds: &[
                "cmake --build build",
                "ctest --test-dir build --output-on-failure",
            ],
            lsp: Some(PresetLsp {
                id: "cpp",
                cmd: "clangd",
                args: &[],
                languages: &["c", "cpp"],
            }),
            note: "cpp-cmake preset configured (generate compile_commands.json with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`)",
        },
        InitPreset::Generic => PresetHint {
            verify_cmds: &[],
            lsp: None,
            note: "generic preset configured; add non-watch `[agent] verify_cmds` manually as needed",
        },
    }
}

fn effective_clients(args: &InitArgs) -> Vec<InitClient> {
    let mut out = Vec::new();
    for client in &args.client {
        if !out.contains(client) {
            out.push(*client);
        }
    }
    if (out.is_empty() && args.preset.is_none())
        || (args.model.is_some() && !out.contains(&InitClient::Ollama))
    {
        out.push(InitClient::Ollama);
    }
    out
}

fn polymorph_config_path(scope: InitScope, repo_root: &Path, user_config_dir: &Path) -> PathBuf {
    match scope {
        InitScope::Project => repo_root.join(".polymorph").join("config.toml"),
        InitScope::User => user_config_dir.join("config.toml"),
    }
}

fn modelfile_path_for_scope(scope: InitScope, repo_root: &Path, user_config_dir: &Path) -> PathBuf {
    match scope {
        InitScope::Project => repo_root.join(".polymorph").join("Modelfile.polymorph"),
        InitScope::User => user_config_dir.join("Modelfile.polymorph"),
    }
}

fn stage_update<F>(
    staged: &mut BTreeMap<PathBuf, (Option<String>, String)>,
    path: &Path,
    updater: F,
) -> anyhow::Result<()>
where
    F: FnOnce(Option<&str>) -> anyhow::Result<String>,
{
    if let Some((_, current)) = staged.get_mut(path) {
        let updated = updater(Some(current.as_str()))?;
        *current = normalize_lf(&updated);
    } else {
        let original = if path.exists() {
            Some(normalize_lf(&std::fs::read_to_string(path).map_err(
                |e| anyhow::anyhow!("failed to read {}: {e}", path.display()),
            )?))
        } else {
            None
        };
        let updated = updater(original.as_deref())?;
        staged.insert(path.to_path_buf(), (original, normalize_lf(&updated)));
    }
    Ok(())
}

fn merge_json_mcp_server(existing: Option<&str>, mcp_args: &[String]) -> anyhow::Result<String> {
    let mut root: Value = match existing {
        Some(text) if !text.trim().is_empty() => serde_json::from_str(text)
            .map_err(|e| anyhow::anyhow!("existing JSON MCP config is invalid: {e}"))?,
        _ => json!({}),
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("existing JSON MCP config root must be an object"))?;
    let servers = obj
        .entry("mcpServers".to_string())
        .or_insert_with(|| json!({}));
    let servers_obj = servers
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("`mcpServers` must be a JSON object"))?;
    servers_obj.insert(
        "polymorph".to_string(),
        json!({
            "command": "polymorph",
            "args": mcp_args,
        }),
    );
    let mut out = serde_json::to_string_pretty(&root)?;
    out.push('\n');
    Ok(out)
}

fn merge_codex_mcp_toml(existing: Option<&str>, mcp_args: &[String]) -> anyhow::Result<String> {
    let mut table = parse_toml_table(existing)?;
    let servers = table
        .entry("mcp_servers".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let servers_tbl = servers
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("`mcp_servers` must be a TOML table"))?;
    let mut entry = toml::map::Map::new();
    entry.insert(
        "command".to_string(),
        toml::Value::String("polymorph".to_string()),
    );
    entry.insert(
        "args".to_string(),
        toml::Value::Array(
            mcp_args
                .iter()
                .map(|a| toml::Value::String(a.clone()))
                .collect(),
        ),
    );
    servers_tbl.insert("polymorph".to_string(), toml::Value::Table(entry));
    serialize_toml_table(&table)
}

fn merge_ollama_config_toml(
    existing: Option<&str>,
    ollama_url: &str,
    model: Option<&str>,
) -> anyhow::Result<String> {
    let mut table = parse_toml_table(existing)?;

    let providers_val = table
        .entry("providers".to_string())
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let providers = providers_val
        .as_array_mut()
        .ok_or_else(|| anyhow::anyhow!("`providers` must be a TOML array of tables"))?;

    let mut found_idx = None;
    for (idx, item) in providers.iter().enumerate() {
        if item
            .as_table()
            .and_then(|t| t.get("id"))
            .and_then(toml::Value::as_str)
            .is_some_and(|id| id == "ollama")
        {
            found_idx = Some(idx);
            break;
        }
    }

    let entry_tbl = match found_idx {
        Some(idx) => providers[idx]
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("`providers[{idx}]` must be a TOML table"))?,
        None => {
            providers.push(toml::Value::Table(toml::map::Map::new()));
            providers
                .last_mut()
                .and_then(toml::Value::as_table_mut)
                .expect("just pushed table")
        }
    };

    let qualified_model = model.map(|m| {
        if m.starts_with("ollama::") {
            m.to_string()
        } else {
            format!("ollama::{m}")
        }
    });

    entry_tbl.insert("id".to_string(), toml::Value::String("ollama".to_string()));
    entry_tbl.insert(
        "base_url".to_string(),
        toml::Value::String(ollama_url.to_string()),
    );
    entry_tbl.insert(
        "num_ctx".to_string(),
        toml::Value::Integer(i64::from(INIT_OLLAMA_NUM_CTX)),
    );
    entry_tbl.insert(
        "temperature".to_string(),
        toml::Value::Float(INIT_OLLAMA_TEMPERATURE),
    );
    if let Some(ref qualified) = qualified_model {
        entry_tbl.insert(
            "models".to_string(),
            toml::Value::Array(vec![toml::Value::String(qualified.clone())]),
        );
    }

    let agent_val = table
        .entry("agent".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let agent_tbl = agent_val
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("`[agent]` must be a TOML table"))?;
    agent_tbl.insert(
        "edit_format".to_string(),
        toml::Value::String("auto".to_string()),
    );

    if let Some(qualified) = qualified_model {
        let roles_val = table
            .entry("roles".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        let roles_tbl = roles_val
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("`[roles]` must be a TOML table"))?;
        for role_key in ["default", "act", "plan", "review"] {
            roles_tbl.insert(
                role_key.to_string(),
                toml::Value::Array(vec![toml::Value::String(qualified.clone())]),
            );
        }
    }

    let perms_val = table
        .entry("permissions".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let perms_tbl = perms_val
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("`[permissions]` must be a TOML table"))?;
    if !perms_tbl.contains_key("allow") {
        perms_tbl.insert(
            "allow".to_string(),
            toml::Value::Array(
                ["read", "grep", "glob", "write", "edit", "bash"]
                    .into_iter()
                    .map(|t| toml::Value::String(t.to_string()))
                    .collect(),
            ),
        );
    }

    serialize_toml_table(&table)
}

fn merge_preset_config_toml(existing: Option<&str>, hint: &PresetHint) -> anyhow::Result<String> {
    let mut table = parse_toml_table(existing)?;

    if !hint.verify_cmds.is_empty() {
        let agent_val = table
            .entry("agent".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        let agent_tbl = agent_val
            .as_table_mut()
            .ok_or_else(|| anyhow::anyhow!("`[agent]` must be a TOML table"))?;
        agent_tbl.insert(
            "verify_cmds".to_string(),
            toml::Value::Array(
                hint.verify_cmds
                    .iter()
                    .map(|c| toml::Value::String((*c).to_string()))
                    .collect(),
            ),
        );
    }

    if let Some(lsp) = &hint.lsp {
        let servers_val = table
            .entry("lsp_servers".to_string())
            .or_insert_with(|| toml::Value::Array(Vec::new()));
        let servers = servers_val
            .as_array_mut()
            .ok_or_else(|| anyhow::anyhow!("`lsp_servers` must be a TOML array of tables"))?;

        let mut found_idx = None;
        for (idx, item) in servers.iter().enumerate() {
            if item
                .as_table()
                .and_then(|t| t.get("id"))
                .and_then(toml::Value::as_str)
                .is_some_and(|id| id == lsp.id)
            {
                found_idx = Some(idx);
                break;
            }
        }
        let entry = match found_idx {
            Some(idx) => servers[idx]
                .as_table_mut()
                .ok_or_else(|| anyhow::anyhow!("`lsp_servers[{idx}]` must be a TOML table"))?,
            None => {
                servers.push(toml::Value::Table(toml::map::Map::new()));
                servers
                    .last_mut()
                    .and_then(toml::Value::as_table_mut)
                    .expect("just pushed table")
            }
        };
        entry.insert("id".to_string(), toml::Value::String(lsp.id.to_string()));
        entry.insert("cmd".to_string(), toml::Value::String(lsp.cmd.to_string()));
        entry.insert(
            "args".to_string(),
            toml::Value::Array(
                lsp.args
                    .iter()
                    .map(|a| toml::Value::String((*a).to_string()))
                    .collect(),
            ),
        );
        entry.insert(
            "languages".to_string(),
            toml::Value::Array(
                lsp.languages
                    .iter()
                    .map(|l| toml::Value::String((*l).to_string()))
                    .collect(),
            ),
        );
    }

    serialize_toml_table(&table)
}

fn parse_toml_table(existing: Option<&str>) -> anyhow::Result<toml::map::Map<String, toml::Value>> {
    match existing {
        Some(text) if !text.trim().is_empty() => toml::from_str::<toml::Value>(text)
            .map_err(|e| anyhow::anyhow!("existing TOML config is invalid: {e}"))?
            .as_table()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("existing TOML config root must be a table")),
        _ => Ok(toml::map::Map::new()),
    }
}

fn serialize_toml_table(table: &toml::map::Map<String, toml::Value>) -> anyhow::Result<String> {
    let mut out = toml::to_string_pretty(&toml::Value::Table(table.clone()))
        .map_err(|e| anyhow::anyhow!("failed to serialize TOML config: {e}"))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(normalize_lf(&out))
}

fn render_modelfile(base_model: &str) -> String {
    format!(
        "FROM {base_model}\nPARAMETER num_ctx {INIT_OLLAMA_NUM_CTX}\nPARAMETER temperature {INIT_OLLAMA_TEMPERATURE}\n"
    )
}

fn write_file_atomic(path: &Path, bytes: &[u8], private_perms: bool) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| anyhow::anyhow!("failed to create directory {}: {e}", parent.display()))?;
    let mut tmp = NamedTempFile::new_in(parent)
        .map_err(|e| anyhow::anyhow!("failed to create temp file in {}: {e}", parent.display()))?;
    tmp.write_all(bytes)
        .map_err(|e| anyhow::anyhow!("failed to write temp file for {}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| anyhow::anyhow!("failed to sync temp file for {}: {e}", path.display()))?;
    if private_perms {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o600))?;
        }
    }
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("failed to persist {}: {}", path.display(), e.error))?;
    Ok(())
}

fn unified_diff(path: &Path, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    if old_lines == new_lines {
        return String::new();
    }
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < old_lines.len() - prefix
        && suffix < new_lines.len() - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let name = path.display();
    let mut out = format!("--- a/{name}\n+++ b/{name}\n");
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        if old_lines.is_empty() { 0 } else { 1 },
        old_lines.len(),
        if new_lines.is_empty() { 0 } else { 1 },
        new_lines.len()
    ));
    for line in &old_lines[..prefix] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[prefix..old_lines.len() - suffix] {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in &new_lines[prefix..new_lines.len() - suffix] {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    for line in &old_lines[old_lines.len() - suffix..] {
        out.push(' ');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn normalize_lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

// ---------------------------------------------------------------------------
// Doctor inspection helpers
// ---------------------------------------------------------------------------

fn trust_label(trust: ProjectConfigTrust) -> &'static str {
    match trust {
        ProjectConfigTrust::Absent => "absent",
        ProjectConfigTrust::Untrusted => "untrusted",
        ProjectConfigTrust::TrustedByRecord => "trusted_by_record",
        ProjectConfigTrust::TrustedByCliFlag => "trusted_by_cli_flag",
    }
}

fn is_ollama_provider(provider: &ProviderEntry) -> bool {
    if provider.id.eq_ignore_ascii_case("ollama") {
        return true;
    }
    if is_native_ollama_url(&provider.base_url) {
        return true;
    }
    if let Ok(parsed) = url::Url::parse(provider.base_url.trim()) {
        if parsed.port() == Some(11434) {
            return true;
        }
    }
    provider.models.iter().any(|m| m.starts_with("ollama::"))
}

fn is_v1_endpoint(raw_url: &str) -> bool {
    url::Url::parse(raw_url.trim()).is_ok_and(|parsed| {
        parsed
            .path()
            .trim_end_matches('/')
            .to_ascii_lowercase()
            .ends_with("/v1")
    })
}

fn strip_v1_suffix(raw_url: &str) -> String {
    let trimmed = raw_url.trim().trim_end_matches('/');
    if let Ok(mut parsed) = url::Url::parse(trimmed) {
        let new_path = {
            let path = parsed.path().trim_end_matches('/');
            if path.len() >= 3 && path[path.len() - 3..].eq_ignore_ascii_case("/v1") {
                Some(path[..path.len() - 3].trim_end_matches('/').to_string())
            } else {
                None
            }
        };
        if let Some(np) = new_path {
            parsed.set_path(&np);
            return parsed.to_string().trim_end_matches('/').to_string();
        }
    }
    trimmed.to_string()
}

fn bare_ollama_model_name(model: &str) -> String {
    let trimmed = model.trim();
    trimmed
        .split_once("::")
        .map(|(_, bare)| bare)
        .unwrap_or(trimmed)
        .to_string()
}

fn parse_ollama_tag_names(body: &Value) -> Vec<String> {
    body.get("models")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    m.get("name")
                        .or_else(|| m.get("model"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default()
}

fn model_present_in_tags(model: &str, tags: &[String]) -> bool {
    if tags.iter().any(|t| t == model) {
        return true;
    }
    if !model.contains(':') {
        let latest = format!("{model}:latest");
        return tags.iter().any(|t| t == &latest);
    }
    false
}

fn extract_context_length(show_body: &Value) -> Option<u64> {
    let info = show_body.get("model_info")?.as_object()?;
    info.iter()
        .filter(|(k, _)| k.ends_with(".context_length"))
        .filter_map(|(_, v)| v.as_u64())
        .max()
}

fn detect_cpp_project(root: &Path) -> bool {
    if root.join("CMakeLists.txt").is_file() {
        return true;
    }
    scan_dir_for_cpp(root, 0)
}

fn scan_dir_for_cpp(dir: &Path, depth: usize) -> bool {
    if depth > CPP_SCAN_MAX_DEPTH {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if matches!(
                name,
                ".git" | "target" | "node_modules" | "build" | ".venv" | ".polymorph"
            ) {
                continue;
            }
            if name == "CMakeLists.txt" {
                return true;
            }
        }
        if path.is_file() {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "c" | "cc" | "cpp" | "cxx" | "h" | "hpp"
                ) {
                    return true;
                }
            }
        } else if path.is_dir() && depth < CPP_SCAN_MAX_DEPTH && scan_dir_for_cpp(&path, depth + 1)
        {
            return true;
        }
    }
    false
}

fn collect_path_dirs() -> Vec<PathBuf> {
    let Some(path_os) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    std::env::split_paths(&path_os)
        .filter(|p| !p.as_os_str().is_empty())
        .map(normalize_dir_for_compare)
        .collect()
}

fn dir_in_path(dir: &Path, path_dirs: &[PathBuf]) -> bool {
    let target = normalize_dir_for_compare(dir.to_path_buf());
    path_dirs.iter().any(|entry| paths_equal(entry, &target))
}

fn normalize_dir_for_compare(dir: PathBuf) -> PathBuf {
    std::fs::canonicalize(&dir).unwrap_or(dir)
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    let a_lossy = a.to_string_lossy();
    let b_lossy = b.to_string_lossy();
    if cfg!(windows) {
        let sa = a_lossy.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        let sb = b_lossy.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        sa == sb
    } else {
        let sa = a_lossy.trim_end_matches('/');
        let sb = b_lossy.trim_end_matches('/');
        sa == sb
    }
}

fn resolve_command_on_path(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    let direct = Path::new(trimmed);
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    which(trimmed)
}

fn extract_command_executable(cmd: &str) -> Option<String> {
    let tokens = tokenize_command(cmd);
    for token in tokens {
        // Skip leading KEY=VALUE env assignments on POSIX-style commands.
        if token.contains('=') && !token.starts_with('/') && !token.starts_with('.') {
            let (k, _) = token.split_once('=').unwrap();
            if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
        }
        return Some(token);
    }
    None
}

fn tokenize_command(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in cmd.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => cur.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn detect_watch_mode_command(cmd: &str) -> Option<&'static str> {
    let tokens: Vec<String> = tokenize_command(cmd)
        .into_iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if tokens.is_empty() {
        return None;
    }

    let first_base = basename_lower(&tokens[0]);
    let runner_idx = match first_base {
        "npx" | "pnpm" | "yarn" | "bun" | "bunx" => {
            if tokens.len() >= 2 && tokens[1] == "exec" {
                2
            } else {
                1
            }
        }
        "npm" if tokens.get(1).is_some_and(|t| t == "exec") => 2,
        _ => 0,
    };

    let tool = tokens.get(runner_idx).map(|s| basename_lower(s));
    let rest = if runner_idx < tokens.len() {
        &tokens[runner_idx + 1..]
    } else {
        &[]
    };

    // vitest without `run` (or explicitly passing `--watch`)
    if tool == Some("vitest") {
        let has_watch_flag = rest.iter().any(|t| t == "--watch" || t == "-w");
        let has_run = rest.iter().any(|t| t == "run");
        if has_watch_flag || !has_run {
            return Some("vitest defaults to watch mode; use `vitest run`");
        }
    }

    // jest --watch / --watchAll
    if tool == Some("jest")
        && rest
            .iter()
            .any(|t| t == "--watch" || t == "--watchall" || t.starts_with("--watch="))
    {
        return Some("jest watch mode never exits");
    }

    // npm/pnpm/yarn/bun dev servers
    if matches!(first_base, "npm" | "pnpm" | "yarn" | "bun") {
        if tokens.get(1).is_some_and(|t| t == "run") && tokens.get(2).is_some_and(|t| t == "dev") {
            return Some("dev script runs indefinitely");
        }
        if matches!(first_base, "pnpm" | "yarn" | "bun")
            && tokens.get(1).is_some_and(|t| t == "dev")
        {
            return Some("dev script runs indefinitely");
        }
    }

    // cargo watch
    if first_base == "cargo" && tokens.get(1).is_some_and(|t| t == "watch") {
        return Some("cargo watch never exits");
    }

    // tsc --watch / -w
    if tool == Some("tsc") && rest.iter().any(|t| t == "--watch" || t == "-w") {
        return Some("tsc watch mode never exits");
    }

    // pytest-watch / ptw / nodemon
    if matches!(tool, Some("pytest-watch" | "ptw" | "nodemon")) {
        return Some("file watcher never exits");
    }

    None
}

fn basename_lower(token: &str) -> &str {
    let stripped = token.rsplit(['/', '\\']).next().unwrap_or(token);
    stripped
        .strip_suffix(".exe")
        .or_else(|| stripped.strip_suffix(".cmd"))
        .or_else(|| stripped.strip_suffix(".bat"))
        .unwrap_or(stripped)
}

fn probe_version_flag(binary: &Path, flag: &str) -> Option<String> {
    let probe_dir = tempfile::Builder::new()
        .prefix("polymorph-doc-ver-")
        .tempdir()
        .ok()?;
    let out = run_sandboxed(
        binary,
        &[flag.to_string()],
        probe_dir.path(),
        TOOL_PROBE_TIMEOUT,
    )
    .ok()?;
    if out.timed_out || out.exit_code != Some(0) {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().next().map(|l| l.trim().to_string())
}

fn resolve_user_config_dir() -> PathBuf {
    default_paths()
        .0
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_home_dir().join(".config").join("polymorph"))
}

fn resolve_home_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn init_dry_run_writes_zero_files_and_prints_diff() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let user_cfg = tmp.path().join("user_cfg");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&repo).unwrap();

        let args = InitArgs {
            client: vec![InitClient::Claude, InitClient::Ollama],
            ollama_url: DEFAULT_OLLAMA_BASE_URL.to_string(),
            model: Some("qwen2.5-coder:14b".to_string()),
            preset: Some(InitPreset::Rust),
            scope: InitScope::Project,
            dry_run: true,
            yes: true,
        };

        let report = run_init_with_roots(&args, true, &repo, &user_cfg, &home).unwrap();
        assert!(report.dry_run);
        assert!(report.writes.iter().any(|w| w.changed));
        assert!(report
            .writes
            .iter()
            .any(|w| w.diff.contains("--- a/") && w.diff.contains("+++ b/")));
        assert!(report
            .writes
            .iter()
            .any(|w| w.diff.contains("num_ctx = 32768")));
        assert!(!repo.join(".mcp.json").exists());
        assert!(!repo.join(".polymorph").join("config.toml").exists());
        assert!(!repo.join(".polymorph").join("Modelfile.polymorph").exists());
    }

    #[test]
    fn init_creates_files_and_is_idempotent_on_second_run() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let user_cfg = tmp.path().join("user_cfg");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&repo).unwrap();

        let args = InitArgs {
            client: vec![
                InitClient::Claude,
                InitClient::Cursor,
                InitClient::Codex,
                InitClient::Ollama,
            ],
            ollama_url: DEFAULT_OLLAMA_BASE_URL.to_string(),
            model: Some("qwen2.5-coder:14b".to_string()),
            preset: Some(InitPreset::Ts),
            scope: InitScope::Project,
            dry_run: false,
            yes: true,
        };

        let first = run_init_with_roots(&args, true, &repo, &user_cfg, &home).unwrap();
        assert!(!first.writes.is_empty());
        assert!(first.writes.iter().all(|w| w.changed));

        // Capture exact bytes written.
        let snapshot: BTreeMap<PathBuf, Vec<u8>> = first
            .writes
            .iter()
            .map(|w| (w.path.clone(), std::fs::read(&w.path).unwrap()))
            .collect();

        assert!(repo.join(".mcp.json").is_file());
        assert!(repo.join(".cursor").join("mcp.json").is_file());
        assert!(repo.join(".codex").join("config.toml").is_file());
        assert!(repo
            .join(".polymorph")
            .join("Modelfile.polymorph")
            .is_file());
        let cfg_text =
            std::fs::read_to_string(repo.join(".polymorph").join("config.toml")).unwrap();
        assert!(cfg_text.contains("num_ctx = 32768"));
        assert!(cfg_text.contains("temperature = 0.2"));
        assert!(cfg_text.contains("edit_format = \"auto\""));
        assert!(cfg_text.contains("npx vitest run"));

        // Second run must be completely idempotent (unchanged, identical bytes).
        let second = run_init_with_roots(&args, true, &repo, &user_cfg, &home).unwrap();
        assert!(
            second.writes.iter().all(|w| !w.changed),
            "expected all writes unchanged on second run, got: {:?}",
            second
                .writes
                .iter()
                .filter(|w| w.changed)
                .map(|w| &w.path)
                .collect::<Vec<_>>()
        );
        for (path, before) in snapshot {
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn init_offline_refuses_non_loopback_ollama_url() {
        let tmp = tempfile::tempdir().unwrap();
        let args = InitArgs {
            client: vec![InitClient::Ollama],
            ollama_url: "https://example.com:11434".to_string(),
            model: Some("llama3".to_string()),
            preset: None,
            scope: InitScope::User,
            dry_run: true,
            yes: true,
        };
        let err = run_init_with_roots(&args, true, tmp.path(), tmp.path(), tmp.path()).unwrap_err();
        assert!(
            err.to_string().contains("non-loopback"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn init_refuses_to_write_without_yes_in_non_interactive_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let user_cfg = tmp.path().join("user_cfg");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&repo).unwrap();

        let args = InitArgs {
            client: vec![InitClient::Claude, InitClient::Ollama],
            ollama_url: DEFAULT_OLLAMA_BASE_URL.to_string(),
            model: Some("ollama::qwen2.5-coder:14b".to_string()),
            preset: Some(InitPreset::Rust),
            scope: InitScope::Project,
            dry_run: false,
            yes: false,
        };
        let err = run_init_with_roots_interactive(&args, true, &repo, &user_cfg, &home, false)
            .expect_err("non-interactive init without --yes must refuse writes");
        assert!(
            err.to_string().contains("--yes") && err.to_string().contains("--dry-run"),
            "unexpected error: {err}"
        );
        assert!(!repo.join(".mcp.json").exists());
        assert!(!repo.join(".polymorph").join("config.toml").exists());
        assert!(!repo.join(".polymorph").join("Modelfile.polymorph").exists());

        // Dry-run strips `ollama::` prefix in Modelfile and says `planned`, not `written`.
        let mut dry = args;
        dry.dry_run = true;
        let report =
            run_init_with_roots_interactive(&dry, true, &repo, &user_cfg, &home, false).unwrap();
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("planned at") && !n.contains("written at")),
            "expected planned note in {:?}",
            report.notes
        );
        let modelfile = report
            .writes
            .iter()
            .find(|w| w.path.ends_with("Modelfile.polymorph"))
            .unwrap();
        assert!(
            modelfile.new_content.contains("FROM qwen2.5-coder:14b")
                && !modelfile.new_content.contains("FROM ollama::"),
            "Modelfile must strip provider prefix: {}",
            modelfile.new_content
        );
    }

    #[test]
    fn doctor_catalog_offline_uses_models_dev_json_filename() {
        let tmp = tempfile::tempdir().unwrap();
        let user_cfg = tmp.path().join("config.toml");
        let cache_file = tmp.path().join("models.dev.json");
        std::fs::write(&cache_file, "{ invalid json").unwrap();
        let paths = ConfigPaths {
            user_config: user_cfg,
            project_config: tmp.path().join("proj.toml"),
            user_policy: None,
            system_policy: None,
            trust_store: None,
            repo_root: None,
        };
        let check = check_catalog_offline(&paths);
        assert_eq!(check.id, "catalog.offline");
        assert_eq!(
            check.status,
            DoctorStatus::Warn,
            "corrupted models.dev.json must trigger warning: {check:?}"
        );
    }

    #[tokio::test]
    async fn doctor_config_offline_fails_on_non_loopback_endpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let user_cfg = tmp.path().join("user.toml");
        let proj_cfg = repo.join(".polymorph").join("config.toml");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(
            &user_cfg,
            r#"
[[providers]]
id = "cloud"
base_url = "https://api.example.com/v1"
models = ["gpt-test"]
"#,
        )
        .unwrap();

        let paths = ConfigPaths {
            user_config: user_cfg,
            project_config: proj_cfg,
            user_policy: None,
            system_policy: None,
            trust_store: None,
            repo_root: Some(repo.clone()),
        };
        let args = DoctorArgs {
            json: true,
            check_ollama: false,
            repo: Some(repo),
        };
        let report = run_doctor_with_paths(&args, &paths, &TrustOptions::default(), true)
            .await
            .unwrap();
        assert_eq!(report.schema_version, "doctor-v1");
        assert_eq!(report.overall, DoctorStatus::Fail);
        let offline = report
            .checks
            .iter()
            .find(|c| c.id == "config.offline")
            .unwrap();
        assert_eq!(offline.status, DoctorStatus::Fail);
        assert!(offline.details["violations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("non-loopback")));
    }

    #[tokio::test]
    async fn doctor_flags_ollama_ctx_ceiling_v1_warning_missing_compile_commands_venv_path_and_watch_mode_verify(
    ) {
        let mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/api/tags"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "models": [
                    { "name": "qwen2.5-coder:14b" }
                ]
            })))
            .mount(&mock)
            .await;

        Mock::given(method("POST"))
            .and(path("/api/show"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "model_info": {
                    "llama.context_length": 8192
                }
            })))
            .mount(&mock)
            .await;

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join(".venv").join("bin")).unwrap();
        std::fs::create_dir_all(repo.join(".venv").join("Scripts")).unwrap();
        std::fs::create_dir_all(repo.join("node_modules").join(".bin")).unwrap();
        std::fs::write(
            repo.join("CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.20)\nproject(sample)\n",
        )
        .unwrap();

        let user_cfg = tmp.path().join("config.toml");
        let proj_cfg = repo.join(".polymorph").join("config.toml");
        let v1_url = format!("{}/v1", mock.uri());
        std::fs::write(
            &user_cfg,
            format!(
                r#"
[[providers]]
id = "ollama"
base_url = "{v1_url}"
models = ["qwen2.5-coder:14b"]
num_ctx = 32768

[agent]
local_extra_tools = true
verify_cmds = ["vitest", "jest --watch", "npm run dev"]

[[lsp_servers]]
id = "cpp"
cmd = "clangd"
languages = ["cpp"]
"#
            ),
        )
        .unwrap();

        let paths = ConfigPaths {
            user_config: user_cfg,
            project_config: proj_cfg,
            user_policy: None,
            system_policy: None,
            trust_store: None,
            repo_root: Some(repo.clone()),
        };
        let args = DoctorArgs {
            json: true,
            check_ollama: true,
            repo: Some(repo),
        };

        let report = run_doctor_with_paths(&args, &paths, &TrustOptions::default(), true)
            .await
            .unwrap();

        assert_eq!(report.schema_version, "doctor-v1");
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "config.trust",
                "config.offline",
                "provider.ollama",
                "catalog.offline",
                "tools.git",
                "lsp.readiness",
                "verify.cmds",
                "proof.backends",
            ]
        );

        // 1. Ollama warnings: /v1 endpoint, num_ctx ceiling exceeded, local tool count > 6
        let ollama = report
            .checks
            .iter()
            .find(|c| c.id == "provider.ollama")
            .unwrap();
        assert_eq!(ollama.status, DoctorStatus::Warn);
        assert!(
            ollama.message.contains("/v1"),
            "expected /v1 warning in: {}",
            ollama.message
        );
        assert!(
            ollama.message.contains("32768") && ollama.message.contains("8192"),
            "expected num_ctx ceiling warning in: {}",
            ollama.message
        );
        assert!(
            ollama.message.contains("local tool count") && ollama.message.contains("23"),
            "expected local tool count warning in: {}",
            ollama.message
        );

        // 2. LSP warnings: missing compile_commands.json + .venv/bin, .venv/Scripts, node_modules/.bin not on PATH
        let lsp = report
            .checks
            .iter()
            .find(|c| c.id == "lsp.readiness")
            .unwrap();
        assert_eq!(lsp.status, DoctorStatus::Warn);
        assert!(
            lsp.message.contains("compile_commands.json"),
            "expected compile_commands.json warning in: {}",
            lsp.message
        );
        for rel in [".venv/bin", ".venv/Scripts", "node_modules/.bin"] {
            assert!(
                lsp.message.contains(rel),
                "expected '{rel}' PATH warning in: {}",
                lsp.message
            );
        }

        // 3. Verify command watch-mode warnings: vitest, jest --watch, npm run dev
        let verify = report
            .checks
            .iter()
            .find(|c| c.id == "verify.cmds")
            .unwrap();
        assert_eq!(verify.status, DoctorStatus::Warn);
        for watch_cmd in ["vitest", "jest --watch", "npm run dev"] {
            assert!(
                verify.message.contains(watch_cmd),
                "expected watch-mode warning for '{watch_cmd}' in: {}",
                verify.message
            );
        }
        let cmds_arr = verify.details["commands"].as_array().unwrap();
        assert_eq!(cmds_arr.len(), 3);
        for entry in cmds_arr {
            assert!(
                entry["watch_mode"].is_string(),
                "expected watch_mode reason on {entry}"
            );
        }
    }

    #[test]
    fn init_ollama_config_resolves_provider_and_warns_about_project_trust() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let user_cfg_dir = tmp.path().join("user_cfg");
        let home = tmp.path().join("home");
        std::fs::create_dir_all(&repo).unwrap();

        let user_args = InitArgs {
            client: vec![InitClient::Ollama],
            ollama_url: "http://127.0.0.1:11435".to_string(),
            model: Some("qwen2.5-coder:14b".to_string()),
            preset: None,
            scope: InitScope::User,
            dry_run: false,
            yes: true,
        };
        run_init_with_roots(&user_args, true, &repo, &user_cfg_dir, &home).unwrap();
        let cfg_text = std::fs::read_to_string(user_cfg_dir.join("config.toml")).unwrap();
        let cfg: PolymorphConfig = toml::from_str(&cfg_text).unwrap();
        let role_model = &cfg.roles.get("default").unwrap()[0];
        assert_eq!(role_model, "ollama::qwen2.5-coder:14b");

        let matched = polymorph_llm::find_provider_for_model(&cfg.providers, role_model)
            .expect("init-generated Ollama provider must match init-generated role model");
        assert_eq!(matched.base_url, "http://127.0.0.1:11435");
        assert_eq!(matched.num_ctx, Some(INIT_OLLAMA_NUM_CTX));
        assert_eq!(matched.temperature, Some(INIT_OLLAMA_TEMPERATURE));

        assert_eq!(
            polymorph_core::config::qualify_model(&cfg.providers, "qwen2.5-coder:14b"),
            "ollama::qwen2.5-coder:14b"
        );
        let router = polymorph_llm::RoleRouter::from_config(&cfg);
        assert_eq!(
            router.chain(polymorph_core::Role::Default),
            &["ollama::qwen2.5-coder:14b".to_string()]
        );
        assert_eq!(
            router.chain(polymorph_core::Role::Act),
            &["ollama::qwen2.5-coder:14b".to_string()]
        );
        assert_eq!(
            router.chain(polymorph_core::Role::Plan),
            &["ollama::qwen2.5-coder:14b".to_string()]
        );
        assert_eq!(
            router.chain(polymorph_core::Role::Review),
            &["ollama::qwen2.5-coder:14b".to_string()]
        );
        assert_eq!(
            cfg.permissions.allow,
            vec!["read", "grep", "glob", "write", "edit", "bash"]
        );

        let proj_args = InitArgs {
            scope: InitScope::Project,
            dry_run: true,
            ..user_args
        };
        let proj_report =
            run_init_with_roots(&proj_args, true, &repo, &user_cfg_dir, &home).unwrap();
        assert!(
            proj_report
                .notes
                .iter()
                .any(|n| n.contains("polymorph trust add") && n.contains("--scope user")),
            "project-scope init must warn about untrusted project config: {:?}",
            proj_report.notes
        );
    }

    #[tokio::test]
    async fn doctor_config_offline_fails_on_empty_base_url_cloud_provider_but_allows_ollama() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let user_cfg = tmp.path().join("user.toml");
        let proj_cfg = repo.join(".polymorph").join("config.toml");
        std::fs::create_dir_all(&repo).unwrap();

        std::fs::write(
            &user_cfg,
            "[[providers]]\nid = \"openai\"\napi_key_env = \"OPENAI_API_KEY\"\n",
        )
        .unwrap();
        let paths = ConfigPaths {
            user_config: user_cfg.clone(),
            project_config: proj_cfg.clone(),
            user_policy: None,
            system_policy: None,
            trust_store: None,
            repo_root: Some(repo.clone()),
        };
        let args = DoctorArgs {
            json: true,
            check_ollama: false,
            repo: Some(repo.clone()),
        };
        let report = run_doctor_with_paths(&args, &paths, &TrustOptions::default(), true)
            .await
            .unwrap();
        let offline = report
            .checks
            .iter()
            .find(|c| c.id == "config.offline")
            .unwrap();
        assert_eq!(
            offline.status,
            DoctorStatus::Fail,
            "empty base_url cloud provider must fail offline doctor: {offline:?}"
        );

        std::fs::write(&user_cfg, "[[providers]]\nid = \"ollama\"\n").unwrap();
        let report_ollama = run_doctor_with_paths(&args, &paths, &TrustOptions::default(), true)
            .await
            .unwrap();
        let offline_ollama = report_ollama
            .checks
            .iter()
            .find(|c| c.id == "config.offline")
            .unwrap();
        assert_eq!(
            offline_ollama.status,
            DoctorStatus::Pass,
            "empty base_url ollama defaults to loopback and must pass offline doctor: {offline_ollama:?}"
        );
    }

    #[tokio::test]
    async fn doctor_strict_config_returns_exit_code_2_and_strips_provider_prefix_for_v1_tags() {
        assert_eq!(
            bare_ollama_model_name("openai::qwen2.5-coder:14b"),
            "qwen2.5-coder:14b"
        );
        assert_eq!(
            bare_ollama_model_name("ollama::qwen2.5-coder:14b"),
            "qwen2.5-coder:14b"
        );
        assert_eq!(bare_ollama_model_name("custom::llama3:8b"), "llama3:8b");

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let proj_dir = repo.join(".polymorph");
        std::fs::create_dir_all(&proj_dir).unwrap();
        std::fs::write(
            proj_dir.join("config.toml"),
            "[roles]\ndefault = [\"ollama::qwen2.5-coder:14b\"]\n",
        )
        .unwrap();

        let args = DoctorArgs {
            json: true,
            check_ollama: false,
            repo: Some(repo),
        };
        let err = run_doctor(
            args,
            &TrustOptions {
                strict_config: true,
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap_err();
        let exit = err
            .downcast_ref::<crate::CliExit>()
            .expect("doctor --strict-config must return CliExit");
        assert_eq!(exit.code, crate::CliExit::USAGE_OR_STRICT_CONFIG);
    }
}

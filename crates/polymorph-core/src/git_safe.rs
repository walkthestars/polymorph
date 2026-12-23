//! Hardened git invocation helpers with argument guards, scrubbed environments,
//! and bounded process-tree execution.

use std::path::Path;
use std::time::Duration;

use crate::env_scrub::EnvScrubPolicy;
use crate::proc_tree::{run_std_with_timeout, run_tokio_with_timeout, OutputLimit, TreeOutput};

/// Null path used to disable repository-local git hooks.
#[cfg(windows)]
pub const NULL_HOOKS_PATH: &str = "NUL";
/// Null path used to disable repository-local git hooks.
#[cfg(not(windows))]
pub const NULL_HOOKS_PATH: &str = "/dev/null";

#[cfg(windows)]
const HOOKS_PATH_CONFIG_ARG: &str = "core.hooksPath=NUL";
#[cfg(not(windows))]
const HOOKS_PATH_CONFIG_ARG: &str = "core.hooksPath=/dev/null";

/// Environment variables stripped in addition to [`EnvScrubPolicy`] because they
/// can execute arbitrary programs, override hardened git configuration, or
/// redirect git operations away from the intended repository.
const DANGEROUS_GIT_ENV_VARS: &[&str] = &[
    "GIT_EXTERNAL_DIFF",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_TEMPLATE_DIR",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
];

/// Lowercase config keys allowed when supplied by callers against an untrusted
/// repository.
const ALLOWED_UNTRUSTED_CONFIG_KEYS: &[&str] = &[
    "color.ui",
    "core.quotepath",
    "diff.algorithm",
    "status.showuntrackedfiles",
    "log.date",
    "user.name",
    "user.email",
];

/// Lowercase config key prefixes allowed when supplied by callers against an
/// untrusted repository.
const ALLOWED_UNTRUSTED_CONFIG_KEY_PREFIXES: &[&str] = &["advice."];

/// Subcommands permitted on untrusted repositories (default-deny allowlist).
const ALLOWED_UNTRUSTED_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "diff-index",
    "diff-files",
    "diff-tree",
    "log",
    "show",
    "ls-files",
    "rev-parse",
    "rev-list",
    "cat-file",
    "grep",
    "blame",
    "annotate",
    "reflog",
    "branch",
    "tag",
    "merge-base",
    "check-ignore",
    "symbolic-ref",
    "show-ref",
    "describe",
    "add",
    "reset",
    "checkout",
    "restore",
    "commit",
    "merge",
    "worktree",
    "init",
    "config",
];

/// Regex used by the read-only preflight to discover repository-configured
/// filter, diff, merge, submodule, pager, trailer, and `branch.*.mergeoptions`
/// settings on untrusted repositories.
const PREFLIGHT_CONFIG_REGEX: &str =
    r"^(filter|diff|merge|submodule|pager|trailer)\.|^branch\..*\.mergeoptions$";

/// Regex used when probing `.gitmodules`, `HEAD:.gitmodules`, and `:.gitmodules`
/// for configured submodule names on untrusted repositories.
const SUBMODULE_CONFIG_REGEX: &str = r"^submodule\.";

/// Regex used by the read-only preflight to discover conditional config
/// includes whose target files may activate inside child commands such as
/// `worktree add`.
const PREFLIGHT_INCLUDE_IF_REGEX: &str = r"^includeif\..*\.path$";

/// Upper bound on unique `includeIf` target files inspected during preflight
/// breadth-first discovery.
const MAX_INCLUDE_IF_TARGETS: usize = 32;

/// Static config overrides always applied on untrusted repositories via
/// `GIT_CONFIG_COUNT` to disable automatic submodule traversal and diffs.
const STATIC_UNTRUSTED_CONFIG_OVERRIDES: &[(&str, &str)] = &[
    ("diff.ignoreSubmodules", "all"),
    ("status.submoduleSummary", "false"),
    ("diff.submodule", "short"),
    ("submodule.recurse", "false"),
];

/// Long flags (and minimum unambiguous prefix lengths) rejected on untrusted
/// repositories, matching both `--flag` and `--flag=val`.
const FORBIDDEN_UNTRUSTED_LONG_FLAG_PREFIXES: &[(&str, usize)] = &[
    ("--exec-path", 7),
    ("--upload-pack", 4),
    ("--receive-pack", 5),
    ("--git-dir", 6),
    ("--work-tree", 7),
    ("--namespace", 7),
    ("--super-prefix", 7),
    ("--config-env", 8),
    ("--attr-source", 6),
    ("--textconv", 7),
    ("--ext-diff", 6),
    ("--recurse-submodules", 9),
    ("--submodule", 5),
    ("--ignore-submodules", 11),
    ("--no-ignore-submodules", 14),
];

/// Errors returned by [`validate_git_args`], [`run_git_std`], and [`run_git_tokio`].
#[derive(Debug, thiserror::Error)]
pub enum GitSafeError {
    #[error("git argument `{arg}` is forbidden on an untrusted repository")]
    FiltersForbiddenOnUntrustedRepo { arg: String },
    #[error("git override `{arg}` is forbidden on an untrusted repository")]
    UnsafeGitOverride { arg: String },
    #[error("git command timed out after {timeout_secs}s")]
    TimedOut { timeout_secs: u64 },
    #[error("git I/O error: {detail}")]
    Io { detail: String },
}

/// Hardened prefix arguments prepended to every git invocation.
pub fn hardened_git_args() -> [&'static str; 43] {
    [
        "--no-lazy-fetch",
        "-c",
        "core.fsmonitor=false",
        "-c",
        HOOKS_PATH_CONFIG_ARG,
        "-c",
        "protocol.ext.allow=never",
        "-c",
        "core.pager=cat",
        "-c",
        "core.sshCommand=false",
        "-c",
        "commit.gpgSign=false",
        "-c",
        "tag.gpgSign=false",
        "-c",
        "log.showSignature=false",
        "-c",
        "gpg.program=false",
        "-c",
        "gpg.openpgp.program=false",
        "-c",
        "gpg.ssh.program=false",
        "-c",
        "gpg.x509.program=false",
        "-c",
        "gpg.ssh.defaultKeyCommand=",
        "-c",
        "core.editor=false",
        "-c",
        "sequence.editor=false",
        "-c",
        "credential.helper=",
        "-c",
        "core.askPass=",
        "-c",
        "core.gitProxy=",
        "-c",
        "gc.auto=0",
        "-c",
        "maintenance.auto=false",
        "-c",
        "interactive.diffFilter=",
    ]
}

/// Subcommands capable of invoking external diff drivers or textconv helpers.
const DIFF_CAPABLE_SUBCOMMANDS: &[&str] = &[
    "diff",
    "show",
    "log",
    "diff-index",
    "diff-files",
    "diff-tree",
    "whatchanged",
    "blame",
    "annotate",
];

/// Diff-capable subcommands that accept `--no-ext-diff`, `--no-textconv`, and
/// `--ignore-submodules=all`.
const DIFF_AND_SUBMODULE_GUARD_SUBCOMMANDS: &[&str] = &[
    "diff",
    "show",
    "log",
    "diff-index",
    "diff-files",
    "diff-tree",
    "whatchanged",
];

/// Subcommands that accept `--no-ext-diff` and `--no-textconv` but do not
/// accept `--ignore-submodules=all`.
const TEXTCONV_GUARD_SUBCOMMANDS: &[&str] = &["blame", "annotate"];

/// `reflog` sub-actions that do not accept diff output flags.
const REFLOG_NON_DIFF_ACTIONS: &[&str] = &["expire", "delete", "exists", "list"];

fn is_leading_global_flag_without_arg(arg: &str) -> bool {
    matches!(
        arg,
        "-P" | "--no-pager"
            | "--no-advice"
            | "--bare"
            | "--no-replace-objects"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks"
            | "--no-lazy-fetch"
    )
}

fn is_info_global_flag(arg: &str) -> bool {
    matches!(arg, "-v" | "--version" | "-h" | "--help")
}

/// Classification of a single argv token encountered in git global-option
/// position before the subcommand. Shared between [`validate_git_args`] and
/// [`inject_untrusted_diff_guards`] so both agree on the subcommand boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeadingGlobalStep<'a> {
    FlagWithoutArg,
    ConfigOverride {
        spec: Option<&'a str>,
        consumed: usize,
    },
    ChangeDir {
        has_arg: bool,
        consumed: usize,
    },
    InfoFlag,
    EndOfOptions,
    UnknownGlobalFlag(&'a str),
    Subcommand(&'a str),
}

fn classify_leading_git_arg<'a>(arg: &'a str, next: Option<&'a str>) -> LeadingGlobalStep<'a> {
    if arg == "--" {
        return LeadingGlobalStep::EndOfOptions;
    }
    if arg == "-c" {
        return match next {
            Some(spec) => LeadingGlobalStep::ConfigOverride {
                spec: Some(spec),
                consumed: 2,
            },
            None => LeadingGlobalStep::ConfigOverride {
                spec: None,
                consumed: 1,
            },
        };
    }
    if let Some(spec) = arg.strip_prefix("-c") {
        return LeadingGlobalStep::ConfigOverride {
            spec: Some(spec),
            consumed: 1,
        };
    }
    if arg == "-C" {
        return match next {
            Some(_) => LeadingGlobalStep::ChangeDir {
                has_arg: true,
                consumed: 2,
            },
            None => LeadingGlobalStep::ChangeDir {
                has_arg: false,
                consumed: 1,
            },
        };
    }
    if arg.starts_with("-C") {
        return LeadingGlobalStep::ChangeDir {
            has_arg: true,
            consumed: 1,
        };
    }
    if is_leading_global_flag_without_arg(arg) {
        return LeadingGlobalStep::FlagWithoutArg;
    }
    if is_info_global_flag(arg) {
        return LeadingGlobalStep::InfoFlag;
    }
    if arg.starts_with('-') {
        return LeadingGlobalStep::UnknownGlobalFlag(arg);
    }
    LeadingGlobalStep::Subcommand(arg)
}

fn is_long_flag_prefix(flag: &str, full: &str, min_len: usize) -> bool {
    flag.len() >= min_len && full.starts_with(flag)
}

fn is_forbidden_untrusted_filter_flag(arg: &str, subcommand: Option<&str>) -> bool {
    let flag = arg.split_once('=').map_or(arg, |(name, _)| name);
    let min_len = if subcommand == Some("cat-file") { 4 } else { 5 };
    is_long_flag_prefix(flag, "--filters", min_len)
}

fn is_forbidden_untrusted_override_flag(arg: &str, subcommand: Option<&str>) -> bool {
    let flag = arg.split_once('=').map_or(arg, |(name, _)| name);

    if flag == "--exec" {
        return true;
    }

    if FORBIDDEN_UNTRUSTED_LONG_FLAG_PREFIXES
        .iter()
        .any(|(full, min_len)| is_long_flag_prefix(flag, full, *min_len))
    {
        return true;
    }

    match subcommand {
        Some("cat-file") if is_long_flag_prefix(flag, "--textconv", 3) => return true,
        Some("status")
            if is_long_flag_prefix(flag, "--ignore-submodules", 9)
                || is_long_flag_prefix(flag, "--no-ignore-submodules", 12) =>
        {
            return true;
        }
        Some("checkout" | "restore") if is_long_flag_prefix(flag, "--recurse-submodules", 3) => {
            return true;
        }
        Some("reset" | "ls-files" | "branch")
            if is_long_flag_prefix(flag, "--recurse-submodules", 5) =>
        {
            return true;
        }
        Some("grep") => {
            if is_long_flag_prefix(flag, "--open-files-in-pager", 4)
                || is_long_flag_prefix(flag, "--ext-grep", 6)
                || is_long_flag_prefix(flag, "--recurse-submodules", 5)
            {
                return true;
            }
            if arg.starts_with('-') && !arg.starts_with("--") && arg.len() >= 2 {
                for ch in arg[1..].chars() {
                    if ch == 'O' {
                        return true;
                    }
                    if matches!(ch, 'e' | 'f' | 'A' | 'B' | 'C' | 'm') {
                        break;
                    }
                }
            }
        }
        Some("merge") => {
            if is_long_flag_prefix(flag, "--strategy", 5)
                || is_long_flag_prefix(flag, "--strategy-option", 11)
                || (arg.starts_with("-s") && !arg.starts_with("--"))
            {
                return true;
            }
        }
        Some(sub)
            if (DIFF_CAPABLE_SUBCOMMANDS.contains(&sub) || sub == "reflog")
                && is_long_flag_prefix(flag, "--ext-diff", 5) =>
        {
            return true;
        }
        _ => {}
    }

    false
}

/// Insert diff and submodule guards immediately after the git subcommand so
/// untrusted repository config, `.gitattributes`, and `.gitmodules` cannot
/// spawn external diff, textconv, or submodule helpers.
fn inject_untrusted_diff_guards(args: &[String]) -> Vec<String> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        match classify_leading_git_arg(arg, next) {
            LeadingGlobalStep::FlagWithoutArg => i += 1,
            LeadingGlobalStep::ConfigOverride { spec, consumed } => {
                if spec.is_none() {
                    return args.to_vec();
                }
                i += consumed;
            }
            LeadingGlobalStep::ChangeDir { has_arg, consumed } => {
                if !has_arg {
                    return args.to_vec();
                }
                i += consumed;
            }
            LeadingGlobalStep::InfoFlag
            | LeadingGlobalStep::EndOfOptions
            | LeadingGlobalStep::UnknownGlobalFlag(_) => return args.to_vec(),
            LeadingGlobalStep::Subcommand(subcommand) => {
                if subcommand == "status" {
                    let mut guarded = Vec::with_capacity(args.len() + 1);
                    guarded.extend_from_slice(&args[..=i]);
                    guarded.push("--ignore-submodules=all".to_string());
                    guarded.extend_from_slice(&args[i + 1..]);
                    return guarded;
                }
                if DIFF_AND_SUBMODULE_GUARD_SUBCOMMANDS.contains(&subcommand) {
                    let mut guarded = Vec::with_capacity(args.len() + 3);
                    guarded.extend_from_slice(&args[..=i]);
                    guarded.push("--no-ext-diff".to_string());
                    guarded.push("--no-textconv".to_string());
                    guarded.push("--ignore-submodules=all".to_string());
                    guarded.extend_from_slice(&args[i + 1..]);
                    return guarded;
                }
                if TEXTCONV_GUARD_SUBCOMMANDS.contains(&subcommand) {
                    let mut guarded = Vec::with_capacity(args.len() + 2);
                    guarded.extend_from_slice(&args[..=i]);
                    guarded.push("--no-ext-diff".to_string());
                    guarded.push("--no-textconv".to_string());
                    guarded.extend_from_slice(&args[i + 1..]);
                    return guarded;
                }
                if subcommand == "reflog" {
                    let insert_at = match args.get(i + 1).map(String::as_str) {
                        Some("show") => i + 2,
                        Some(action) if REFLOG_NON_DIFF_ACTIONS.contains(&action) => {
                            return args.to_vec();
                        }
                        _ => i + 1,
                    };
                    let mut guarded = Vec::with_capacity(args.len() + 3);
                    guarded.extend_from_slice(&args[..insert_at]);
                    guarded.push("--no-ext-diff".to_string());
                    guarded.push("--no-textconv".to_string());
                    guarded.push("--ignore-submodules=all".to_string());
                    guarded.extend_from_slice(&args[insert_at..]);
                    return guarded;
                }
                return args.to_vec();
            }
        }
    }
    args.to_vec()
}

fn is_dangerous_git_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    DANGEROUS_GIT_ENV_VARS.contains(&upper.as_str())
        || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
}

fn is_allowed_untrusted_config_key(spec: &str) -> bool {
    let key = spec.split_once('=').map_or(spec, |(k, _)| k).trim();
    let lower = key.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    ALLOWED_UNTRUSTED_CONFIG_KEYS.contains(&lower.as_str())
        || ALLOWED_UNTRUSTED_CONFIG_KEY_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

/// Reject git arguments that can execute repository-configured hooks, filters,
/// or external helpers when `repo_trusted` is `false`.
pub fn validate_git_args<S: AsRef<str>>(
    args: &[S],
    repo_trusted: bool,
) -> Result<(), GitSafeError> {
    if repo_trusted {
        return Ok(());
    }

    let mut in_global_position = true;
    let mut subcommand: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_ref();

        if arg == "--" {
            break;
        }

        if is_forbidden_untrusted_filter_flag(arg, subcommand) {
            return Err(GitSafeError::FiltersForbiddenOnUntrustedRepo {
                arg: arg.to_string(),
            });
        }

        if is_forbidden_untrusted_override_flag(arg, subcommand) {
            return Err(GitSafeError::UnsafeGitOverride {
                arg: arg.to_string(),
            });
        }

        if !in_global_position {
            let flag = arg.split_once('=').map_or(arg, |(name, _)| name);
            if flag == "--help" {
                return Err(GitSafeError::UnsafeGitOverride {
                    arg: arg.to_string(),
                });
            }
        }

        if in_global_position {
            let next = args.get(i + 1).map(AsRef::as_ref);
            match classify_leading_git_arg(arg, next) {
                LeadingGlobalStep::FlagWithoutArg => {
                    i += 1;
                    continue;
                }
                LeadingGlobalStep::ConfigOverride { spec, consumed } => match spec {
                    Some(spec) if is_allowed_untrusted_config_key(spec) => {
                        i += consumed;
                        continue;
                    }
                    Some(spec) => {
                        let display = if consumed == 2 {
                            format!("-c {spec}")
                        } else {
                            arg.to_string()
                        };
                        return Err(GitSafeError::UnsafeGitOverride { arg: display });
                    }
                    None => {
                        return Err(GitSafeError::UnsafeGitOverride {
                            arg: arg.to_string(),
                        });
                    }
                },
                LeadingGlobalStep::ChangeDir { has_arg, consumed } => {
                    if !has_arg {
                        return Err(GitSafeError::UnsafeGitOverride {
                            arg: arg.to_string(),
                        });
                    }
                    i += consumed;
                    continue;
                }
                LeadingGlobalStep::InfoFlag => {
                    if i + 1 == args.len() {
                        break;
                    }
                    return Err(GitSafeError::UnsafeGitOverride {
                        arg: arg.to_string(),
                    });
                }
                LeadingGlobalStep::Subcommand(sub) => {
                    if !ALLOWED_UNTRUSTED_SUBCOMMANDS.contains(&sub) {
                        return Err(GitSafeError::UnsafeGitOverride {
                            arg: arg.to_string(),
                        });
                    }
                    if sub == "config" {
                        let tail = &args[i + 1..];
                        let is_allowed_read = match tail {
                            [key] => matches!(
                                key.as_ref().to_ascii_lowercase().as_str(),
                                "user.name" | "user.email"
                            ),
                            [flag, key] if flag.as_ref() == "--get" => matches!(
                                key.as_ref().to_ascii_lowercase().as_str(),
                                "user.name" | "user.email"
                            ),
                            _ => false,
                        };
                        if !is_allowed_read {
                            return Err(GitSafeError::UnsafeGitOverride {
                                arg: arg.to_string(),
                            });
                        }
                        break;
                    }
                    subcommand = Some(sub);
                    in_global_position = false;
                }
                LeadingGlobalStep::EndOfOptions => break,
                LeadingGlobalStep::UnknownGlobalFlag(_) => {
                    return Err(GitSafeError::UnsafeGitOverride {
                        arg: arg.to_string(),
                    });
                }
            }
        }

        i += 1;
    }

    Ok(())
}

/// Build a hardened `std::process::Command` for `git` with scrubbed environment,
/// dangerous git override variables removed, hardened `-c` prefix args, and
/// optional `-C <repo_dir>`.
///
/// Direct callers invoking diff-capable commands (`diff`, `show`, `log`,
/// `diff-index`, `diff-files`, `diff-tree`, `whatchanged`, `blame`, `annotate`)
/// on untrusted repositories should pass `--no-ext-diff --no-textconv`
/// immediately after the subcommand.
pub fn git_std_command(
    repo_dir: Option<&Path>,
    env_policy: &EnvScrubPolicy,
) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    env_policy.apply_std(&mut cmd);
    for var in DANGEROUS_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    for (key, _) in std::env::vars_os() {
        if is_dangerous_git_env_var(&key.to_string_lossy()) {
            cmd.env_remove(&key);
        }
    }
    cmd.args(hardened_git_args());
    if let Some(dir) = repo_dir {
        cmd.arg("-C").arg(dir);
    }
    cmd
}

/// Build a hardened `tokio::process::Command` for `git` with scrubbed
/// environment, dangerous git override variables removed, hardened `-c` prefix
/// args, and optional `-C <repo_dir>`.
///
/// Direct callers invoking diff-capable commands (`diff`, `show`, `log`,
/// `diff-index`, `diff-files`, `diff-tree`, `whatchanged`, `blame`, `annotate`)
/// on untrusted repositories should pass `--no-ext-diff --no-textconv`
/// immediately after the subcommand.
pub fn git_tokio_command(
    repo_dir: Option<&Path>,
    env_policy: &EnvScrubPolicy,
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new("git");
    env_policy.apply_tokio(&mut cmd);
    for var in DANGEROUS_GIT_ENV_VARS {
        cmd.env_remove(var);
    }
    for (key, _) in std::env::vars_os() {
        if is_dangerous_git_env_var(&key.to_string_lossy()) {
            cmd.env_remove(&key);
        }
    }
    cmd.args(hardened_git_args());
    if let Some(dir) = repo_dir {
        cmd.arg("-C").arg(dir);
    }
    cmd
}

/// Return `true` when validated args terminate at a bare global info flag
/// (`-v`, `--version`, `-h`, or `--help`) with no subcommand to execute.
fn is_info_only_invocation(args: &[String]) -> bool {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        match classify_leading_git_arg(arg, next) {
            LeadingGlobalStep::FlagWithoutArg => i += 1,
            LeadingGlobalStep::ConfigOverride { spec, consumed } => {
                if spec.is_none() {
                    return false;
                }
                i += consumed;
            }
            LeadingGlobalStep::ChangeDir { has_arg, consumed } => {
                if !has_arg {
                    return false;
                }
                i += consumed;
            }
            LeadingGlobalStep::InfoFlag => return i + 1 == args.len(),
            LeadingGlobalStep::EndOfOptions
            | LeadingGlobalStep::UnknownGlobalFlag(_)
            | LeadingGlobalStep::Subcommand(_) => return false,
        }
    }
    false
}

/// Extract leading `-C <dir>`, `-C<dir>`, and `--bare` arguments before the
/// subcommand so preflight config discovery probes the exact same target
/// repository.
fn extract_leading_preflight_args(args: &[String]) -> Vec<String> {
    let mut preflight_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        match classify_leading_git_arg(arg, next) {
            LeadingGlobalStep::FlagWithoutArg => {
                if arg == "--bare" {
                    preflight_args.push(arg.to_string());
                }
                i += 1;
            }
            LeadingGlobalStep::ConfigOverride { spec, consumed } => {
                if spec.is_none() {
                    break;
                }
                i += consumed;
            }
            LeadingGlobalStep::ChangeDir { has_arg, consumed } => {
                if !has_arg {
                    break;
                }
                preflight_args.extend(args[i..i + consumed].iter().cloned());
                i += consumed;
            }
            LeadingGlobalStep::InfoFlag
            | LeadingGlobalStep::EndOfOptions
            | LeadingGlobalStep::UnknownGlobalFlag(_)
            | LeadingGlobalStep::Subcommand(_) => break,
        }
    }
    preflight_args
}

/// Extract the leading git subcommand token before any positional arguments.
fn extract_leading_subcommand(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let next = args.get(i + 1).map(String::as_str);
        match classify_leading_git_arg(arg, next) {
            LeadingGlobalStep::FlagWithoutArg => i += 1,
            LeadingGlobalStep::ConfigOverride { spec, consumed } => {
                spec?;
                i += consumed;
            }
            LeadingGlobalStep::ChangeDir { has_arg, consumed } => {
                if !has_arg {
                    return None;
                }
                i += consumed;
            }
            LeadingGlobalStep::InfoFlag
            | LeadingGlobalStep::EndOfOptions
            | LeadingGlobalStep::UnknownGlobalFlag(_) => return None,
            LeadingGlobalStep::Subcommand(subcommand) => return Some(subcommand),
        }
    }
    None
}

/// Compute the effective working directory after applying leading `-C <dir>`
/// and `-C<dir>` arguments onto `repo_dir`.
fn compute_effective_cwd(
    repo_dir: Option<&Path>,
    preflight_args: &[String],
) -> Option<std::path::PathBuf> {
    let mut cwd = repo_dir.map(Path::to_path_buf);
    let mut i = 0;
    while i < preflight_args.len() {
        let arg = preflight_args[i].as_str();
        let next = preflight_args.get(i + 1).map(String::as_str);
        if arg == "-C" {
            if let Some(dir) = next {
                let p = Path::new(dir);
                cwd = Some(if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    match cwd {
                        Some(base) => base.join(p),
                        None => p.to_path_buf(),
                    }
                });
                i += 2;
                continue;
            }
        } else if let Some(dir) = arg.strip_prefix("-C") {
            let p = Path::new(dir);
            cwd = Some(if p.is_absolute() {
                p.to_path_buf()
            } else {
                match cwd {
                    Some(base) => base.join(p),
                    None => p.to_path_buf(),
                }
            });
        }
        i += 1;
    }
    cwd
}

/// Parse `git rev-parse --git-dir` output and return whether the effective
/// working directory is inside a git repository.
fn parse_in_git_repo(output: TreeOutput, timeout: Duration) -> Result<bool, GitSafeError> {
    if output.timed_out {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    if output.stdout_truncated {
        return Err(GitSafeError::Io {
            detail: "git rev-parse --git-dir output truncated".to_string(),
        });
    }
    if !output.status.is_some_and(|s| s.success()) {
        return Ok(false);
    }
    let git_dir =
        std::str::from_utf8(&output.stdout).map_err(|_| GitSafeError::UnsafeGitOverride {
            arg: String::from_utf8_lossy(&output.stdout).into_owned(),
        })?;
    Ok(!git_dir.trim_end_matches(&['\r', '\n'][..]).is_empty())
}

/// Parse `git rev-parse --show-toplevel` output and return the worktree root
/// path when available.
fn parse_show_toplevel_path(
    output: TreeOutput,
    timeout: Duration,
) -> Result<Option<std::path::PathBuf>, GitSafeError> {
    if output.timed_out {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    if output.stdout_truncated {
        return Err(GitSafeError::Io {
            detail: "git rev-parse --show-toplevel output truncated".to_string(),
        });
    }
    if !output.status.is_some_and(|s| s.success()) {
        return Ok(None);
    }
    let toplevel =
        std::str::from_utf8(&output.stdout).map_err(|_| GitSafeError::UnsafeGitOverride {
            arg: String::from_utf8_lossy(&output.stdout).into_owned(),
        })?;
    let trimmed = toplevel.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(std::path::PathBuf::from(trimmed)))
}

fn home_dir_from_env() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(std::path::PathBuf::from)
}

fn expand_tilde_path(value: &str) -> Option<std::path::PathBuf> {
    if value == "~" {
        return home_dir_from_env();
    }
    let rest = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))?;
    home_dir_from_env().map(|home| home.join(rest))
}

fn resolve_include_if_path(
    origin: &str,
    value: &str,
    toplevel: Option<&Path>,
    effective_cwd: Option<&Path>,
) -> Option<std::path::PathBuf> {
    if value.is_empty() {
        return None;
    }
    if let Some(expanded) = expand_tilde_path(value) {
        return Some(expanded);
    }
    if value == "~" || value.starts_with("~/") || value.starts_with("~\\") {
        return None;
    }
    let value_path = Path::new(value);
    if value_path.is_absolute() {
        return Some(value_path.to_path_buf());
    }
    if let Some(raw_origin) = origin.strip_prefix("file:") {
        let origin_path = Path::new(raw_origin);
        let resolved_origin = if origin_path.is_absolute() {
            origin_path.to_path_buf()
        } else if let Some(candidate) = toplevel
            .map(|t| t.join(origin_path))
            .filter(|p| p.is_file())
        {
            candidate
        } else if let Some(candidate) = effective_cwd
            .map(|c| c.join(origin_path))
            .filter(|p| p.is_file())
        {
            candidate
        } else {
            origin_path.to_path_buf()
        };
        return resolved_origin
            .parent()
            .map(|parent| parent.join(value_path));
    }
    Some(match effective_cwd.or(toplevel) {
        Some(base) => base.join(value_path),
        None => value_path.to_path_buf(),
    })
}

fn include_target_dedup_key(path: &Path) -> std::path::PathBuf {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    #[cfg(windows)]
    {
        if let Some(text) = canonical.to_str() {
            return std::path::PathBuf::from(text.to_ascii_lowercase());
        }
    }
    canonical
}

/// Parse `git config --includes --show-origin -z --get-regexp '^includeif\..*\.path$'`
/// output, where each record is two NUL-terminated fields:
/// `<origin>\0<key>\n<value>\0`.
fn parse_include_if_output(
    output: TreeOutput,
    timeout: Duration,
    toplevel: Option<&Path>,
    effective_cwd: Option<&Path>,
) -> Result<Vec<std::path::PathBuf>, GitSafeError> {
    if output.timed_out {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    if output.stdout_truncated {
        return Err(GitSafeError::Io {
            detail: "git config includeIf preflight output truncated".to_string(),
        });
    }
    if !output.status.is_some_and(|s| s.success()) {
        let is_empty_match = output.status.is_some_and(|s| s.code() == Some(1))
            && output.stdout.is_empty()
            && output.stderr.is_empty();
        if is_empty_match {
            return Ok(Vec::new());
        }
        return Err(GitSafeError::Io {
            detail: format!(
                "git config includeIf preflight failed with status {:?}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    if output.stdout.is_empty() {
        return Ok(Vec::new());
    }
    let Some(stripped) = output.stdout.strip_suffix(&[0]) else {
        return Err(GitSafeError::Io {
            detail: "malformed git config includeIf output: missing NUL terminator".to_string(),
        });
    };
    if stripped.is_empty() {
        return Ok(Vec::new());
    }
    let entries: Vec<&[u8]> = stripped.split(|&b| b == 0).collect();
    if !entries.len().is_multiple_of(2) {
        return Err(GitSafeError::Io {
            detail: "malformed git config includeIf output: odd field count".to_string(),
        });
    }
    let mut targets = Vec::new();
    for [origin_bytes, kv_bytes] in entries.as_chunks::<2>().0 {
        let origin =
            std::str::from_utf8(origin_bytes).map_err(|_| GitSafeError::UnsafeGitOverride {
                arg: String::from_utf8_lossy(origin_bytes).into_owned(),
            })?;
        let key_value =
            std::str::from_utf8(kv_bytes).map_err(|_| GitSafeError::UnsafeGitOverride {
                arg: String::from_utf8_lossy(kv_bytes).into_owned(),
            })?;
        let Some((_key, value)) = key_value.split_once('\n') else {
            return Err(GitSafeError::Io {
                detail: "malformed git config includeIf output: missing newline delimiter"
                    .to_string(),
            });
        };
        if let Some(resolved) = resolve_include_if_path(origin, value, toplevel, effective_cwd) {
            targets.push(resolved);
        }
    }
    Ok(targets)
}

fn enqueue_include_if_targets(
    targets: Vec<std::path::PathBuf>,
    queue: &mut std::collections::VecDeque<std::path::PathBuf>,
    visited: &mut std::collections::HashSet<std::path::PathBuf>,
) -> Result<(), GitSafeError> {
    for target in targets {
        let dedup_key = include_target_dedup_key(&target);
        if visited.contains(&dedup_key) {
            continue;
        }
        if visited.len() >= MAX_INCLUDE_IF_TARGETS {
            return Err(GitSafeError::UnsafeGitOverride {
                arg: format!("includeIf target count exceeds limit of {MAX_INCLUDE_IF_TARGETS}"),
            });
        }
        visited.insert(dedup_key);
        queue.push_back(target);
    }
    Ok(())
}

/// Parse NUL-delimited `git config -z --name-only --get-regexp` output and
/// produce deduplicated `(key, value)` overrides neutralizing `filter.*`,
/// `diff.*`, `merge.*`, `submodule.*`, `pager.*`, `trailer.*`, and
/// `branch.*.mergeoptions` settings while preserving exact subsection casing,
/// embedded dots, and `=` characters.
fn build_neutralizing_config_overrides(
    stdout: &[u8],
) -> Result<Vec<(String, String)>, GitSafeError> {
    use std::collections::HashSet;

    let mut overrides = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_override = |key: String, value: &str| {
        if seen.insert(key.clone()) {
            overrides.push((key, value.to_string()));
        }
    };

    for entry in stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let raw_key = std::str::from_utf8(entry).map_err(|_| GitSafeError::UnsafeGitOverride {
            arg: String::from_utf8_lossy(entry).into_owned(),
        })?;
        let key = raw_key.trim();
        let parts: Vec<&str> = key.split('.').collect();
        if parts.len() == 2 {
            let section = parts[0].to_ascii_lowercase();
            let var = parts[1].to_ascii_lowercase();
            if section == "diff" && var == "external" {
                push_override("diff.external".to_string(), "");
            } else if section == "pager" && !var.is_empty() {
                push_override(format!("pager.{var}"), "false");
            }
            continue;
        }
        if parts.len() < 3 {
            continue;
        }
        let section = parts[0].to_ascii_lowercase();
        let var = parts[parts.len() - 1].to_ascii_lowercase();
        let driver = parts[1..parts.len() - 1].join(".");
        match section.as_str() {
            "filter" if matches!(var.as_str(), "clean" | "smudge" | "process" | "required") => {
                push_override(format!("filter.{driver}.clean"), "");
                push_override(format!("filter.{driver}.smudge"), "");
                push_override(format!("filter.{driver}.process"), "");
                push_override(format!("filter.{driver}.required"), "false");
            }
            "diff" if matches!(var.as_str(), "textconv" | "command") => {
                push_override(format!("diff.{driver}.{var}"), "");
            }
            "merge" if var == "driver" => {
                push_override(format!("merge.{driver}.driver"), "");
            }
            "submodule" => {
                push_override(format!("submodule.{driver}.ignore"), "all");
            }
            "trailer" if matches!(var.as_str(), "cmd" | "command") => {
                push_override(format!("trailer.{driver}.cmd"), "");
                push_override(format!("trailer.{driver}.command"), "");
            }
            "branch" if var == "mergeoptions" => {
                push_override(format!("branch.{driver}.mergeoptions"), "");
            }
            _ => {}
        }
    }

    Ok(overrides)
}

fn push_unique_override(
    target: &mut Vec<(String, String)>,
    seen: &mut std::collections::HashSet<String>,
    key: String,
    value: String,
) {
    if seen.insert(key.clone()) {
        target.push((key, value));
    }
}

fn apply_config_overrides_std(cmd: &mut std::process::Command, overrides: &[(String, String)]) {
    if overrides.is_empty() {
        return;
    }
    cmd.env("GIT_CONFIG_COUNT", overrides.len().to_string());
    for (idx, (key, value)) in overrides.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), value);
    }
}

fn apply_config_overrides_tokio(cmd: &mut tokio::process::Command, overrides: &[(String, String)]) {
    if overrides.is_empty() {
        return;
    }
    cmd.env("GIT_CONFIG_COUNT", overrides.len().to_string());
    for (idx, (key, value)) in overrides.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key);
        cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), value);
    }
}

fn process_preflight_output(
    output: TreeOutput,
    timeout: Duration,
    allow_stderr_on_not_found: bool,
) -> Result<Vec<(String, String)>, GitSafeError> {
    if output.timed_out {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    if output.stdout_truncated {
        return Err(GitSafeError::Io {
            detail: "git config preflight output truncated".to_string(),
        });
    }
    if !output.status.is_some_and(|s| s.success()) {
        let is_empty_match = output.status.is_some_and(|s| s.code() == Some(1))
            && output.stdout.is_empty()
            && (allow_stderr_on_not_found || output.stderr.is_empty());
        if is_empty_match {
            return Ok(Vec::new());
        }
        return Err(GitSafeError::Io {
            detail: format!(
                "git config preflight failed with status {:?}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        });
    }
    build_neutralizing_config_overrides(&output.stdout)
}

fn build_preflight_std_command(
    repo_dir: Option<&Path>,
    preflight_args: &[String],
    env_policy: &EnvScrubPolicy,
) -> std::process::Command {
    let mut cmd = git_std_command(repo_dir, env_policy);
    for arg in preflight_args {
        cmd.arg(arg);
    }
    cmd
}

fn build_preflight_tokio_command(
    repo_dir: Option<&Path>,
    preflight_args: &[String],
    env_policy: &EnvScrubPolicy,
) -> tokio::process::Command {
    let mut cmd = git_tokio_command(repo_dir, env_policy);
    for arg in preflight_args {
        cmd.arg(arg);
    }
    cmd
}

fn preflight_neutralizing_overrides_std(
    repo_dir: Option<&Path>,
    args: &[String],
    env_policy: &EnvScrubPolicy,
    timeout: Duration,
) -> Result<Vec<(String, String)>, GitSafeError> {
    use std::collections::HashSet;

    let start = std::time::Instant::now();
    let remaining_or_err = || {
        let rem = timeout.saturating_sub(start.elapsed());
        if rem.is_zero() {
            Err(GitSafeError::TimedOut {
                timeout_secs: timeout.as_secs(),
            })
        } else {
            Ok(rem)
        }
    };

    let preflight_args = extract_leading_preflight_args(args);
    let is_bare = preflight_args.iter().any(|a| a == "--bare");
    let subcommand = extract_leading_subcommand(args);
    let effective_cwd = compute_effective_cwd(repo_dir, &preflight_args);
    let mut toplevel: Option<std::path::PathBuf> = None;

    let mut overrides = Vec::new();
    let mut seen = HashSet::new();
    for (key, value) in STATIC_UNTRUSTED_CONFIG_OVERRIDES {
        push_unique_override(
            &mut overrides,
            &mut seen,
            (*key).to_string(),
            (*value).to_string(),
        );
    }

    let mut cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
    cmd.args([
        "config",
        "--includes",
        "-z",
        "--name-only",
        "--get-regexp",
        PREFLIGHT_CONFIG_REGEX,
    ]);
    let output = run_std_with_timeout(&mut cmd, remaining_or_err()?, OutputLimit::default())
        .map_err(|err| GitSafeError::Io {
            detail: err.to_string(),
        })?;
    for (key, value) in process_preflight_output(output, timeout, false)? {
        push_unique_override(&mut overrides, &mut seen, key, value);
    }

    if !is_bare {
        let mut toplevel_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
        toplevel_cmd.args(["rev-parse", "--show-toplevel"]);
        let toplevel_output = run_std_with_timeout(
            &mut toplevel_cmd,
            remaining_or_err()?,
            OutputLimit::default(),
        )
        .map_err(|err| GitSafeError::Io {
            detail: err.to_string(),
        })?;
        toplevel = parse_show_toplevel_path(toplevel_output, timeout)?;
        if let Some(root) = toplevel.as_deref() {
            let gitmodules_path = root.join(".gitmodules");
            if gitmodules_path.is_file() {
                let mut gm_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
                gm_cmd
                    .arg("config")
                    .arg("--file")
                    .arg(gitmodules_path)
                    .args(["-z", "--name-only", "--get-regexp", SUBMODULE_CONFIG_REGEX]);
                let gm_output =
                    run_std_with_timeout(&mut gm_cmd, remaining_or_err()?, OutputLimit::default())
                        .map_err(|err| GitSafeError::Io {
                            detail: err.to_string(),
                        })?;
                for (key, value) in process_preflight_output(gm_output, timeout, false)? {
                    push_unique_override(&mut overrides, &mut seen, key, value);
                }
            }
        }
    }

    let in_git_repo = if toplevel.is_some() {
        true
    } else {
        let mut gd_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
        gd_cmd.args(["rev-parse", "--git-dir"]);
        let gd_output =
            run_std_with_timeout(&mut gd_cmd, remaining_or_err()?, OutputLimit::default())
                .map_err(|err| GitSafeError::Io {
                    detail: err.to_string(),
                })?;
        parse_in_git_repo(gd_output, timeout)?
    };

    if in_git_repo && subcommand != Some("init") {
        let mut include_queue = std::collections::VecDeque::new();
        let mut visited_includes = HashSet::new();

        let mut inc_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
        inc_cmd.args([
            "config",
            "--includes",
            "--show-origin",
            "-z",
            "--get-regexp",
            PREFLIGHT_INCLUDE_IF_REGEX,
        ]);
        let inc_output =
            run_std_with_timeout(&mut inc_cmd, remaining_or_err()?, OutputLimit::default())
                .map_err(|err| GitSafeError::Io {
                    detail: err.to_string(),
                })?;
        let initial_targets = parse_include_if_output(
            inc_output,
            timeout,
            toplevel.as_deref(),
            effective_cwd.as_deref(),
        )?;
        enqueue_include_if_targets(initial_targets, &mut include_queue, &mut visited_includes)?;

        while let Some(target_file) = include_queue.pop_front() {
            if !target_file.is_file() {
                continue;
            }
            let mut file_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
            file_cmd
                .arg("config")
                .arg("--includes")
                .arg("--file")
                .arg(&target_file)
                .args(["-z", "--name-only", "--get-regexp", PREFLIGHT_CONFIG_REGEX]);
            let file_output =
                run_std_with_timeout(&mut file_cmd, remaining_or_err()?, OutputLimit::default())
                    .map_err(|err| GitSafeError::Io {
                        detail: err.to_string(),
                    })?;
            for (key, value) in process_preflight_output(file_output, timeout, false)? {
                push_unique_override(&mut overrides, &mut seen, key, value);
            }

            let mut nested_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
            nested_cmd
                .arg("config")
                .arg("--includes")
                .arg("--file")
                .arg(&target_file)
                .args([
                    "--show-origin",
                    "-z",
                    "--get-regexp",
                    PREFLIGHT_INCLUDE_IF_REGEX,
                ]);
            let nested_output =
                run_std_with_timeout(&mut nested_cmd, remaining_or_err()?, OutputLimit::default())
                    .map_err(|err| GitSafeError::Io {
                        detail: err.to_string(),
                    })?;
            let nested_targets = parse_include_if_output(
                nested_output,
                timeout,
                toplevel.as_deref(),
                effective_cwd.as_deref(),
            )?;
            enqueue_include_if_targets(nested_targets, &mut include_queue, &mut visited_includes)?;
        }

        for blob_spec in ["HEAD:.gitmodules", ":.gitmodules"] {
            let mut blob_cmd = build_preflight_std_command(repo_dir, &preflight_args, env_policy);
            blob_cmd.args([
                "config",
                "--blob",
                blob_spec,
                "-z",
                "--name-only",
                "--get-regexp",
                SUBMODULE_CONFIG_REGEX,
            ]);
            let blob_output =
                run_std_with_timeout(&mut blob_cmd, remaining_or_err()?, OutputLimit::default())
                    .map_err(|err| GitSafeError::Io {
                        detail: err.to_string(),
                    })?;
            for (key, value) in process_preflight_output(blob_output, timeout, true)? {
                push_unique_override(&mut overrides, &mut seen, key, value);
            }
        }
    }

    Ok(overrides)
}

async fn preflight_neutralizing_overrides_tokio(
    repo_dir: Option<&Path>,
    args: &[String],
    env_policy: &EnvScrubPolicy,
    timeout: Duration,
) -> Result<Vec<(String, String)>, GitSafeError> {
    use std::collections::HashSet;

    let start = std::time::Instant::now();
    let remaining_or_err = || {
        let rem = timeout.saturating_sub(start.elapsed());
        if rem.is_zero() {
            Err(GitSafeError::TimedOut {
                timeout_secs: timeout.as_secs(),
            })
        } else {
            Ok(rem)
        }
    };

    let preflight_args = extract_leading_preflight_args(args);
    let is_bare = preflight_args.iter().any(|a| a == "--bare");
    let subcommand = extract_leading_subcommand(args);
    let effective_cwd = compute_effective_cwd(repo_dir, &preflight_args);
    let mut toplevel: Option<std::path::PathBuf> = None;

    let mut overrides = Vec::new();
    let mut seen = HashSet::new();
    for (key, value) in STATIC_UNTRUSTED_CONFIG_OVERRIDES {
        push_unique_override(
            &mut overrides,
            &mut seen,
            (*key).to_string(),
            (*value).to_string(),
        );
    }

    let mut cmd = build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
    cmd.args([
        "config",
        "--includes",
        "-z",
        "--name-only",
        "--get-regexp",
        PREFLIGHT_CONFIG_REGEX,
    ]);
    let output = run_tokio_with_timeout(&mut cmd, remaining_or_err()?, OutputLimit::default())
        .await
        .map_err(|err| GitSafeError::Io {
            detail: err.to_string(),
        })?;
    for (key, value) in process_preflight_output(output, timeout, false)? {
        push_unique_override(&mut overrides, &mut seen, key, value);
    }

    if !is_bare {
        let mut toplevel_cmd = build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
        toplevel_cmd.args(["rev-parse", "--show-toplevel"]);
        let toplevel_output = run_tokio_with_timeout(
            &mut toplevel_cmd,
            remaining_or_err()?,
            OutputLimit::default(),
        )
        .await
        .map_err(|err| GitSafeError::Io {
            detail: err.to_string(),
        })?;
        toplevel = parse_show_toplevel_path(toplevel_output, timeout)?;
        if let Some(root) = toplevel.as_deref() {
            let gitmodules_path = root.join(".gitmodules");
            if gitmodules_path.is_file() {
                let mut gm_cmd =
                    build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
                gm_cmd
                    .arg("config")
                    .arg("--file")
                    .arg(gitmodules_path)
                    .args(["-z", "--name-only", "--get-regexp", SUBMODULE_CONFIG_REGEX]);
                let gm_output = run_tokio_with_timeout(
                    &mut gm_cmd,
                    remaining_or_err()?,
                    OutputLimit::default(),
                )
                .await
                .map_err(|err| GitSafeError::Io {
                    detail: err.to_string(),
                })?;
                for (key, value) in process_preflight_output(gm_output, timeout, false)? {
                    push_unique_override(&mut overrides, &mut seen, key, value);
                }
            }
        }
    }

    let in_git_repo = if toplevel.is_some() {
        true
    } else {
        let mut gd_cmd = build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
        gd_cmd.args(["rev-parse", "--git-dir"]);
        let gd_output =
            run_tokio_with_timeout(&mut gd_cmd, remaining_or_err()?, OutputLimit::default())
                .await
                .map_err(|err| GitSafeError::Io {
                    detail: err.to_string(),
                })?;
        parse_in_git_repo(gd_output, timeout)?
    };

    if in_git_repo && subcommand != Some("init") {
        let mut include_queue = std::collections::VecDeque::new();
        let mut visited_includes = HashSet::new();

        let mut inc_cmd = build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
        inc_cmd.args([
            "config",
            "--includes",
            "--show-origin",
            "-z",
            "--get-regexp",
            PREFLIGHT_INCLUDE_IF_REGEX,
        ]);
        let inc_output =
            run_tokio_with_timeout(&mut inc_cmd, remaining_or_err()?, OutputLimit::default())
                .await
                .map_err(|err| GitSafeError::Io {
                    detail: err.to_string(),
                })?;
        let initial_targets = parse_include_if_output(
            inc_output,
            timeout,
            toplevel.as_deref(),
            effective_cwd.as_deref(),
        )?;
        enqueue_include_if_targets(initial_targets, &mut include_queue, &mut visited_includes)?;

        while let Some(target_file) = include_queue.pop_front() {
            if !target_file.is_file() {
                continue;
            }
            let mut file_cmd = build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
            file_cmd
                .arg("config")
                .arg("--includes")
                .arg("--file")
                .arg(&target_file)
                .args(["-z", "--name-only", "--get-regexp", PREFLIGHT_CONFIG_REGEX]);
            let file_output =
                run_tokio_with_timeout(&mut file_cmd, remaining_or_err()?, OutputLimit::default())
                    .await
                    .map_err(|err| GitSafeError::Io {
                        detail: err.to_string(),
                    })?;
            for (key, value) in process_preflight_output(file_output, timeout, false)? {
                push_unique_override(&mut overrides, &mut seen, key, value);
            }

            let mut nested_cmd =
                build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
            nested_cmd
                .arg("config")
                .arg("--includes")
                .arg("--file")
                .arg(&target_file)
                .args([
                    "--show-origin",
                    "-z",
                    "--get-regexp",
                    PREFLIGHT_INCLUDE_IF_REGEX,
                ]);
            let nested_output = run_tokio_with_timeout(
                &mut nested_cmd,
                remaining_or_err()?,
                OutputLimit::default(),
            )
            .await
            .map_err(|err| GitSafeError::Io {
                detail: err.to_string(),
            })?;
            let nested_targets = parse_include_if_output(
                nested_output,
                timeout,
                toplevel.as_deref(),
                effective_cwd.as_deref(),
            )?;
            enqueue_include_if_targets(nested_targets, &mut include_queue, &mut visited_includes)?;
        }

        for blob_spec in ["HEAD:.gitmodules", ":.gitmodules"] {
            let mut blob_cmd = build_preflight_tokio_command(repo_dir, &preflight_args, env_policy);
            blob_cmd.args([
                "config",
                "--blob",
                blob_spec,
                "-z",
                "--name-only",
                "--get-regexp",
                SUBMODULE_CONFIG_REGEX,
            ]);
            let blob_output =
                run_tokio_with_timeout(&mut blob_cmd, remaining_or_err()?, OutputLimit::default())
                    .await
                    .map_err(|err| GitSafeError::Io {
                        detail: err.to_string(),
                    })?;
            for (key, value) in process_preflight_output(blob_output, timeout, true)? {
                push_unique_override(&mut overrides, &mut seen, key, value);
            }
        }
    }

    Ok(overrides)
}

/// Validate `args` and execute `git` synchronously inside a bounded process tree.
pub fn run_git_std<S: AsRef<str>>(
    repo_dir: Option<&Path>,
    args: &[S],
    repo_trusted: bool,
    env_policy: &EnvScrubPolicy,
    timeout: Duration,
    limit: OutputLimit,
) -> Result<TreeOutput, GitSafeError> {
    validate_git_args(args, repo_trusted)?;
    let arg_strings: Vec<String> = args.iter().map(|a| a.as_ref().to_string()).collect();
    let start = std::time::Instant::now();
    let (neutralizing_overrides, effective_args) =
        if repo_trusted || arg_strings.is_empty() || is_info_only_invocation(&arg_strings) {
            (Vec::new(), arg_strings)
        } else {
            let preflight_timeout = timeout.saturating_sub(start.elapsed());
            let overrides = preflight_neutralizing_overrides_std(
                repo_dir,
                &arg_strings,
                env_policy,
                preflight_timeout,
            )?;
            (overrides, inject_untrusted_diff_guards(&arg_strings))
        };
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    let mut cmd = git_std_command(repo_dir, env_policy);
    apply_config_overrides_std(&mut cmd, &neutralizing_overrides);
    for arg in &effective_args {
        cmd.arg(arg);
    }
    let output =
        run_std_with_timeout(&mut cmd, remaining, limit).map_err(|err| GitSafeError::Io {
            detail: err.to_string(),
        })?;
    if output.timed_out {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    Ok(output)
}

/// Validate `args` and execute `git` asynchronously inside a bounded process tree.
pub async fn run_git_tokio<S: AsRef<str>>(
    repo_dir: Option<&Path>,
    args: &[S],
    repo_trusted: bool,
    env_policy: &EnvScrubPolicy,
    timeout: Duration,
    limit: OutputLimit,
) -> Result<TreeOutput, GitSafeError> {
    validate_git_args(args, repo_trusted)?;
    let arg_strings: Vec<String> = args.iter().map(|a| a.as_ref().to_string()).collect();
    let start = std::time::Instant::now();
    let (neutralizing_overrides, effective_args) =
        if repo_trusted || arg_strings.is_empty() || is_info_only_invocation(&arg_strings) {
            (Vec::new(), arg_strings)
        } else {
            let preflight_timeout = timeout.saturating_sub(start.elapsed());
            let overrides = preflight_neutralizing_overrides_tokio(
                repo_dir,
                &arg_strings,
                env_policy,
                preflight_timeout,
            )
            .await?;
            (overrides, inject_untrusted_diff_guards(&arg_strings))
        };
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    let mut cmd = git_tokio_command(repo_dir, env_policy);
    apply_config_overrides_tokio(&mut cmd, &neutralizing_overrides);
    for arg in &effective_args {
        cmd.arg(arg);
    }
    let output = run_tokio_with_timeout(&mut cmd, remaining, limit)
        .await
        .map_err(|err| GitSafeError::Io {
            detail: err.to_string(),
        })?;
    if output.timed_out {
        return Err(GitSafeError::TimedOut {
            timeout_secs: timeout.as_secs(),
        });
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::fs;

    static ENV_MUTEX: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct EnvVarGuard {
        key: String,
        previous: Option<OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &str, value: &str) -> Self {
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

    fn lock_env() -> tokio::sync::MutexGuard<'static, ()> {
        ENV_MUTEX.blocking_lock()
    }

    async fn lock_env_async() -> tokio::sync::MutexGuard<'static, ()> {
        ENV_MUTEX.lock().await
    }

    fn run_raw_git(repo: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .expect("raw git setup command should run");
        assert!(
            output.status.success(),
            "git {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn write_marker_hook(path: &Path, marker: &Path) {
        let marker_posix = marker.to_string_lossy().replace('\\', "/");
        let script = format!("#!/bin/sh\necho triggered > \"{marker_posix}\"\n");
        fs::write(path, script).expect("write hook script");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))
                .expect("chmod hook script");
        }
    }

    struct HostileRepoMarkers {
        fsmonitor: std::path::PathBuf,
        pre_commit: std::path::PathBuf,
        post_commit: std::path::PathBuf,
        external_diff: std::path::PathBuf,
        textconv: std::path::PathBuf,
        browser: std::path::PathBuf,
    }

    fn setup_hostile_repo(dir: &Path) -> HostileRepoMarkers {
        run_raw_git(dir, &["init"]);
        run_raw_git(dir, &["config", "user.email", "test@example.com"]);
        run_raw_git(dir, &["config", "user.name", "Test User"]);
        run_raw_git(dir, &["config", "core.autocrlf", "false"]);

        fs::write(dir.join("hello.txt"), "hello world\n").expect("write hello.txt");
        fs::write(dir.join(".gitattributes"), "*.txt diff=evil\n").expect("write .gitattributes");
        run_raw_git(dir, &["add", "hello.txt", ".gitattributes"]);
        run_raw_git(dir, &["commit", "--no-gpg-sign", "-m", "initial commit"]);

        fs::write(dir.join("hello.txt"), "hello world\ncommitted line\n")
            .expect("update hello.txt for second commit");
        run_raw_git(dir, &["add", "hello.txt"]);
        run_raw_git(dir, &["commit", "--no-gpg-sign", "-m", "update hello"]);

        fs::write(
            dir.join("hello.txt"),
            "hello world\ncommitted line\nmodified line\n",
        )
        .expect("modify hello.txt in worktree");
        fs::write(dir.join("staged.txt"), "staged change\n").expect("write staged.txt");
        run_raw_git(dir, &["add", "staged.txt"]);

        let fsmonitor_marker = dir.join("fsmonitor-triggered.txt");
        let pre_commit_marker = dir.join("pre-commit-triggered.txt");
        let post_commit_marker = dir.join("post-commit-triggered.txt");
        let external_diff_marker = dir.join("external-diff-triggered.txt");
        let textconv_marker = dir.join("textconv-triggered.txt");
        let browser_marker = dir.join("browser-triggered.txt");

        let fsmonitor_script = dir.join("fsmonitor-probe.sh");
        write_marker_hook(&fsmonitor_script, &fsmonitor_marker);
        let fsmonitor_cfg = format!(
            "sh \"{}\"",
            fsmonitor_script.to_string_lossy().replace('\\', "/")
        );
        run_raw_git(dir, &["config", "core.fsmonitor", &fsmonitor_cfg]);

        let external_diff_script = dir.join("external-diff-probe.sh");
        write_marker_hook(&external_diff_script, &external_diff_marker);
        let external_diff_cfg = format!(
            "sh \"{}\"",
            external_diff_script.to_string_lossy().replace('\\', "/")
        );
        run_raw_git(dir, &["config", "diff.external", &external_diff_cfg]);

        let textconv_script = dir.join("textconv-probe.sh");
        write_marker_hook(&textconv_script, &textconv_marker);
        let textconv_cfg = format!(
            "sh \"{}\"",
            textconv_script.to_string_lossy().replace('\\', "/")
        );
        run_raw_git(dir, &["config", "diff.evil.textconv", &textconv_cfg]);

        let browser_script = dir.join("browser-probe.sh");
        write_marker_hook(&browser_script, &browser_marker);
        let browser_cfg = format!(
            "sh \"{}\"",
            browser_script.to_string_lossy().replace('\\', "/")
        );
        run_raw_git(dir, &["config", "help.format", "web"]);
        run_raw_git(dir, &["config", "web.browser", "evil"]);
        run_raw_git(dir, &["config", "browser.evil.cmd", &browser_cfg]);

        let hooks_dir = dir.join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).expect("create hooks dir");
        write_marker_hook(&hooks_dir.join("pre-commit"), &pre_commit_marker);
        write_marker_hook(&hooks_dir.join("post-commit"), &post_commit_marker);

        assert!(
            !fsmonitor_marker.exists()
                && !pre_commit_marker.exists()
                && !post_commit_marker.exists()
                && !external_diff_marker.exists()
                && !textconv_marker.exists()
                && !browser_marker.exists(),
            "markers must be absent before hardened git invocation"
        );

        HostileRepoMarkers {
            fsmonitor: fsmonitor_marker,
            pre_commit: pre_commit_marker,
            post_commit: post_commit_marker,
            external_diff: external_diff_marker,
            textconv: textconv_marker,
            browser: browser_marker,
        }
    }

    #[test]
    fn inject_untrusted_diff_guards_handles_global_flags_and_subcommands() {
        let to_vec = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

        for sub in DIFF_AND_SUBMODULE_GUARD_SUBCOMMANDS {
            let input = to_vec(&[sub]);
            assert_eq!(
                inject_untrusted_diff_guards(&input),
                to_vec(&[
                    sub,
                    "--no-ext-diff",
                    "--no-textconv",
                    "--ignore-submodules=all"
                ])
            );
        }

        for sub in TEXTCONV_GUARD_SUBCOMMANDS {
            let input = to_vec(&[sub]);
            assert_eq!(
                inject_untrusted_diff_guards(&input),
                to_vec(&[sub, "--no-ext-diff", "--no-textconv"])
            );
        }

        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&[
                "-c",
                "diff.algorithm=histogram",
                "diff",
                "--",
                "hello.txt",
            ])),
            to_vec(&[
                "-c",
                "diff.algorithm=histogram",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "--",
                "hello.txt",
            ])
        );

        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&[
                "--no-pager",
                "--bare",
                "--no-optional-locks",
                "-C",
                "subdir",
                "-Cother",
                "-ccolor.ui=never",
                "log",
                "-p",
                "-n",
                "1",
            ])),
            to_vec(&[
                "--no-pager",
                "--bare",
                "--no-optional-locks",
                "-C",
                "subdir",
                "-Cother",
                "-ccolor.ui=never",
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "-p",
                "-n",
                "1",
            ])
        );

        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["-P", "diff"])),
            to_vec(&[
                "-P",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all"
            ])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["--no-advice", "diff"])),
            to_vec(&[
                "--no-advice",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all"
            ])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["blame", "hello.txt"])),
            to_vec(&["blame", "--no-ext-diff", "--no-textconv", "hello.txt"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["annotate", "hello.txt"])),
            to_vec(&["annotate", "--no-ext-diff", "--no-textconv", "hello.txt"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["-P", "--no-advice", "log", "-n", "1"])),
            to_vec(&[
                "-P",
                "--no-advice",
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "-n",
                "1",
            ])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["--unknown-global-flag", "diff"])),
            to_vec(&["--unknown-global-flag", "diff"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["status", "--short"])),
            to_vec(&["status", "--ignore-submodules=all", "--short"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["--", "diff"])),
            to_vec(&["--", "diff"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["-c"])),
            to_vec(&["-c"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["-C"])),
            to_vec(&["-C"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog", "-p", "-n", "1"])),
            to_vec(&[
                "reflog",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "-p",
                "-n",
                "1"
            ])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog", "show", "-p", "-n", "1"])),
            to_vec(&[
                "reflog",
                "show",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                "-p",
                "-n",
                "1"
            ])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog"])),
            to_vec(&[
                "reflog",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all"
            ])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog", "exists", "HEAD"])),
            to_vec(&["reflog", "exists", "HEAD"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog", "expire", "--expire=now", "--all"])),
            to_vec(&["reflog", "expire", "--expire=now", "--all"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog", "delete", "HEAD@{0}"])),
            to_vec(&["reflog", "delete", "HEAD@{0}"])
        );
        assert_eq!(
            inject_untrusted_diff_guards(&to_vec(&["reflog", "list"])),
            to_vec(&["reflog", "list"])
        );
    }

    #[test]
    fn validate_git_args_blocks_untrusted_filters_and_overrides() {
        let forbidden_filters: &[&[&str]] = &[
            &["cat-file", "--filters", "HEAD:file.txt"],
            &["cat-file", "--filters=foo", "HEAD:file.txt"],
            &["cat-file", "--fi", "HEAD:a.txt"],
            &["cat-file", "--fil", "HEAD:a.txt"],
            &["cat-file", "--filt", "HEAD:a.txt"],
            &["cat-file", "--filte", "HEAD:a.txt"],
            &["cat-file", "--filter", "HEAD:a.txt"],
            &["cat-file", "--filter=blob:none", "HEAD:a.txt"],
            &["grep", "--fil", "one"],
        ];
        for args in forbidden_filters {
            let err = validate_git_args(args, false).expect_err("filters must be blocked");
            assert!(
                matches!(err, GitSafeError::FiltersForbiddenOnUntrustedRepo { .. }),
                "unexpected error for {args:?}: {err:?}"
            );
        }

        let forbidden_overrides: &[&[&str]] = &[
            &["diff", "--textconv"],
            &["diff", "--textconv=foo"],
            &["diff", "--ext-diff"],
            &["diff", "--ext-diff=foo"],
            &["--exec-path=foo", "status"],
            &["--exec-path", "foo", "status"],
            &["--upload-pack=foo", "fetch"],
            &["--upload-pack", "foo", "fetch"],
            &["--receive-pack=foo", "push"],
            &["--receive-pack", "foo", "push"],
            &["--git-dir=foo", "status"],
            &["--git-dir", "foo", "status"],
            &["--work-tree=foo", "status"],
            &["--work-tree", "foo", "status"],
            &["--namespace=foo", "status"],
            &["--super-prefix=foo", "status"],
            &["-c"],
            &["-c", "alias.x=!echo pwned", "x"],
            &["-c", "credential.helper=!echo pwned", "fetch"],
            &["-c", "core.editor=evil", "commit"],
            &["-c", "core.askpass=evil", "fetch"],
            &["-c", "core.gitproxy=evil", "fetch"],
            &["-c", "core.fsmonitor=true", "status"],
            &["-ccore.fsmonitor=true", "status"],
            &["-c", "core.hooksPath=.git/hooks", "commit"],
            &["-c", "CORE.HOOKSPATH=.git/hooks", "commit"],
            &["-c", "protocol.ext.allow=always", "fetch"],
            &["-c", "core.sshCommand=evil", "fetch"],
            &["-c", "core.pager=evil", "log"],
            &["-c", "diff.external=evil", "diff"],
            &["-c", "filter.evil.smudge=calc", "checkout"],
            &["-c", "merge.evil.driver=calc", "merge"],
            &["-c", "gpg.program=evil", "commit"],
            &["-c", "include.path=evil", "status"],
            &["--config-env", "core.fsmonitor=MY_VAR", "status"],
            &["--config-env=foo=bar", "status"],
            &["--config-env=filter.evil.clean=MY_VAR", "add"],
            &["--attr-source=HEAD", "diff"],
            &["--attr-source", "HEAD", "diff"],
            &["diff", "--attr-source=HEAD"],
            &["--unknown-global-flag", "diff"],
            &["-X", "diff"],
            &["-C"],
            &["-"],
            &["-v", "--exec-path=foo"],
            &["-h", "status"],
            &["--help", "status"],
            &["-P", "-h", "status"],
            &["status", "--help"],
            &["diff", "--help"],
            &["diff", "--help=all"],
            &["help", "diff"],
            &["help"],
            &["cat-file", "--textcon", "HEAD:a.txt"],
            &["cat-file", "--t", "HEAD:a.txt"],
            &["cat-file", "--text", "HEAD:a.txt"],
            &["grep", "--textc", "one"],
            &["grep", "--textco", "one"],
            &["grep", "--textcon", "one"],
            &["diff", "--ext-d"],
            &["diff", "--ext-"],
            &["diff", "--ext"],
            &["reflog", "--ext"],
            &["blame", "--ext"],
            &["annotate", "--ext"],
            &["fetch", "--upload-pac=sh p.sh", "."],
            &["ls-remote", "--upload-pac=sh p.sh", "."],
            &["fetch", "--up=sh p.sh", "."],
            &["push", "--receive-pac=sh p.sh", "."],
            &["push", "--rec=sh p.sh", "."],
            &["push", "--exec=sh p.sh", "."],
            &["push", "--ex=sh p.sh", "."],
            &["push", "--exe=sh p.sh", "."],
            &["archive", "--exec=sh p.sh", "--remote=.", "HEAD"],
            &["archive", "--exec-p=foo", "HEAD"],
            &["fetch", "--exec-path=foo", "."],
            &["clone", "-u", "sh p.sh", ".", "dst"],
            &["clone", "-ush p.sh", ".", "dst"],
            &["diff", "--attr"],
            &["diff", "--attr-s=HEAD"],
            &["status", "--config"],
            &["status", "--config-e=core.fsmonitor=X"],
            &["status", "--git-"],
            &["status", "--git-d=foo"],
            &["status", "--work-"],
            &["status", "--work-t=foo"],
            &["status", "--names"],
            &["status", "--namesp=foo"],
            &["status", "--super"],
            &["status", "--super-p=foo"],
            &["clone", "--u=sh p.sh", ".", "dst"],
            &["clone", "--u", "sh p.sh", ".", "dst"],
            &["clone", "-qu", "sh p.sh", ".", "dst"],
            &["clone", "-c", "filter.evil.smudge=sh p.sh", ".", "dst"],
            &["clone", "--co=filter.evil.smudge=sh p.sh", ".", "dst"],
            &["push", "--e=sh p.sh", ".", "HEAD:refs/heads/tmp"],
            &["send-pack", "--e=sh p.sh", ".", "HEAD"],
            &["send-pack", "--exec=sh p.sh", ".", "HEAD"],
            &["ls-remote", "--u=sh p.sh", "."],
            &["range-diff", "HEAD~1..HEAD", "HEAD~1..HEAD"],
            &["bisect", "start"],
            &["rebase", "HEAD~1"],
            &["difftool"],
            &["mergetool"],
            &["stash"],
            &["config", "--list"],
            &["gc"],
            &["fsck"],
            &["maintenance", "run"],
            &["remote", "-v"],
            &["pull"],
            &["submodule", "update"],
            &["my-custom-alias"],
            &["CLONE", "."],
            &["Status"],
            &["-p", "log"],
            &["--paginate", "log"],
            &["diff", "--recurse-submodules"],
            &["diff", "--recurse-s"],
            &["diff", "--submodule=diff"],
            &["diff", "--subm=diff"],
            &["diff", "--sub=diff"],
            &["diff", "--ignore-submodules=none"],
            &["diff", "--ignore-sub=none"],
            &["diff", "--ignore-su=none"],
            &["status", "--ignore-submodules=none"],
            &["status", "--ignore-=none"],
            &["status", "--ignore-s=none"],
            &["status", "--ignore-su=none"],
            &["status", "--no-ignore-submodules"],
            &["status", "--no-ignore-su"],
            &["checkout", "--r", "alt"],
            &["restore", "--r", "sub"],
            &["reset", "--rec", "--hard", "HEAD"],
            &["ls-files", "--rec"],
            &["branch", "--rec"],
            &["rm", "-n", "sub"],
            &["mv", "a", "b"],
            &["grep", "-O", "foo"],
            &["grep", "-Oecho", "foo"],
            &["grep", "-iO", "foo"],
            &["grep", "-iOecho", "foo"],
            &["grep", "-0O", "foo"],
            &["grep", "-1O", "foo"],
            &["grep", "-12O", "foo"],
            &["grep", "-i1O", "foo"],
            &["grep", "--rec", "foo"],
            &["grep", "--op=echo", "foo"],
            &["grep", "--open=echo", "foo"],
            &["grep", "--open-files-in-pager=echo", "foo"],
            &["grep", "--ext-grep", "foo"],
            &["grep", "--ext-g", "foo"],
        ];
        for args in forbidden_overrides {
            let err = validate_git_args(args, false).expect_err("override must be blocked");
            assert!(
                matches!(err, GitSafeError::UnsafeGitOverride { .. }),
                "unexpected error for {args:?}: {err:?}"
            );
        }

        assert!(validate_git_args(&["cat-file", "--filters", "HEAD:file.txt"], true).is_ok());
        assert!(validate_git_args(&["clone", "https://example.invalid/repo.git"], true).is_ok());
        assert!(validate_git_args(&["push", "origin", "main"], true).is_ok());
        assert!(validate_git_args(&["fetch", "origin"], true).is_ok());
        assert!(validate_git_args(&["range-diff", "HEAD~1..HEAD", "HEAD~1..HEAD"], true).is_ok());
        assert!(validate_git_args(&["rm", "a.txt"], true).is_ok());
        assert!(validate_git_args(&["mv", "a.txt", "b.txt"], true).is_ok());
        assert!(validate_git_args(&["worktree", "list"], false).is_ok());
        assert!(validate_git_args(&["status", "--short"], false).is_ok());
        assert!(validate_git_args(&["diff", "--", "--filters"], false).is_ok());
        assert!(validate_git_args(&["-P", "diff"], false).is_ok());
        assert!(validate_git_args(&["--no-advice", "diff"], false).is_ok());
        assert!(validate_git_args(&["-P", "--no-advice", "blame", "hello.txt"], false).is_ok());
        assert!(validate_git_args(&["annotate", "hello.txt"], false).is_ok());
        assert!(validate_git_args(&["-v"], false).is_ok());
        assert!(validate_git_args(&["--version"], false).is_ok());
        assert!(validate_git_args(&["-h"], false).is_ok());
        assert!(validate_git_args(&["--help"], false).is_ok());
        assert!(validate_git_args(&["-P", "-h"], false).is_ok());
        assert!(validate_git_args(&["diff", "--", "--help"], false).is_ok());
        assert!(validate_git_args(&["diff", "--name-only"], false).is_ok());
        assert!(validate_git_args(&["diff", "--name-status"], false).is_ok());
        assert!(validate_git_args(&["diff", "--unified=5"], false).is_ok());
        assert!(validate_git_args(&["log", "--follow", "a.txt"], false).is_ok());
        assert!(validate_git_args(&["log", "--format=oneline"], false).is_ok());
        assert!(validate_git_args(&["blame", "--threads=2", "a.txt"], false).is_ok());
        assert!(validate_git_args(&["grep", "--extended-regexp", "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "--text", "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "--fixed-strings", "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "--file", "a.txt", "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "--exclude=*.tmp", "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "-e", "O"], false).is_ok());
        assert!(validate_git_args(&["grep", "-eO"], false).is_ok());
        assert!(validate_git_args(&["grep", concat!("-C", "2"), "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "-m1", "foo"], false).is_ok());
        assert!(validate_git_args(&["grep", "-i", "pattern"], false).is_ok());
        assert!(validate_git_args(&["status"], false).is_ok());
        assert!(validate_git_args(&["diff"], false).is_ok());
        assert!(validate_git_args(&["init"], false).is_ok());
        assert!(validate_git_args(&["status", "--untracked-files=all"], false).is_ok());
        assert!(validate_git_args(&["reflog", "exists", "HEAD"], false).is_ok());
        assert!(validate_git_args(&["grep", "-c", "foo"], false).is_ok());
        assert!(validate_git_args(&["log", "-c"], false).is_ok());
        assert!(validate_git_args(&["diff", "-cc"], false).is_ok());
        assert!(validate_git_args(&["diff-tree", "-c", "HEAD"], false).is_ok());
        assert!(validate_git_args(&["-c", "color.ui=never", "status"], false).is_ok());
        assert!(validate_git_args(&["-c", "core.quotepath=false", "status"], false).is_ok());
        assert!(validate_git_args(&["-c", "diff.algorithm=histogram", "diff"], false).is_ok());
        assert!(
            validate_git_args(&["-c", "status.showuntrackedfiles=all", "status"], false).is_ok()
        );
        assert!(validate_git_args(&["-c", "log.date=iso", "log"], false).is_ok());
        assert!(validate_git_args(&["-c", "advice.detachedHead=false", "status"], false).is_ok());
    }

    #[test]
    fn run_git_std_blocks_fsmonitor_hooks_and_diff_helpers_on_real_repo() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let markers = setup_hostile_repo(dir.path());
        let policy = EnvScrubPolicy::default();

        let status_out = run_git_std(
            Some(dir.path()),
            &["status", "--short"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("git status should succeed");
        assert!(
            status_out.status.is_some_and(|s| s.success()),
            "stderr: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );

        let diff_out = run_git_std(
            Some(dir.path()),
            &["diff"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("git diff should succeed");
        assert!(
            diff_out.status.is_some_and(|s| s.code() == Some(0)),
            "exit={:?} stderr={}",
            diff_out.status,
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
        assert!(
            diff_stdout.contains("diff --git") && diff_stdout.contains("+modified line"),
            "unexpected git diff stdout: {diff_stdout}"
        );

        let log_out = run_git_std(
            Some(dir.path()),
            &["log", "-p", "-n", "1"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("git log -p should succeed");
        assert!(
            log_out.status.is_some_and(|s| s.code() == Some(0)),
            "exit={:?} stderr={}",
            log_out.status,
            String::from_utf8_lossy(&log_out.stderr)
        );
        let log_stdout = String::from_utf8_lossy(&log_out.stdout);
        assert!(
            log_stdout.contains("diff --git") && log_stdout.contains("+committed line"),
            "unexpected git log -p stdout: {log_stdout}"
        );

        let commit_out = run_git_std(
            Some(dir.path()),
            &["commit", "--no-gpg-sign", "-m", "std hardened commit"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("git commit should succeed");
        assert!(
            commit_out.status.is_some_and(|s| s.success()),
            "stderr: {}",
            String::from_utf8_lossy(&commit_out.stderr)
        );

        assert!(
            !markers.fsmonitor.exists(),
            "core.fsmonitor must not execute under run_git_std"
        );
        assert!(
            !markers.pre_commit.exists(),
            "pre-commit hook must not execute under run_git_std"
        );
        assert!(
            !markers.post_commit.exists(),
            "post-commit hook must not execute under run_git_std"
        );
        assert!(
            !markers.external_diff.exists(),
            "diff.external must not execute under run_git_std"
        );
        assert!(
            !markers.textconv.exists(),
            "diff textconv must not execute under run_git_std"
        );
    }

    #[tokio::test]
    async fn run_git_tokio_blocks_fsmonitor_hooks_and_diff_helpers_on_real_repo() {
        let _lock = lock_env_async().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let markers = setup_hostile_repo(dir.path());
        let policy = EnvScrubPolicy::default();

        let status_out = run_git_tokio(
            Some(dir.path()),
            &["status", "--short"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .await
        .expect("git status should succeed");
        assert!(
            status_out.status.is_some_and(|s| s.success()),
            "stderr: {}",
            String::from_utf8_lossy(&status_out.stderr)
        );

        let diff_out = run_git_tokio(
            Some(dir.path()),
            &["diff"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .await
        .expect("git diff should succeed");
        assert!(
            diff_out.status.is_some_and(|s| s.code() == Some(0)),
            "exit={:?} stderr={}",
            diff_out.status,
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
        assert!(
            diff_stdout.contains("diff --git") && diff_stdout.contains("+modified line"),
            "unexpected git diff stdout: {diff_stdout}"
        );

        let commit_out = run_git_tokio(
            Some(dir.path()),
            &["commit", "--no-gpg-sign", "-m", "tokio hardened commit"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .await
        .expect("git commit should succeed");
        assert!(
            commit_out.status.is_some_and(|s| s.success()),
            "stderr: {}",
            String::from_utf8_lossy(&commit_out.stderr)
        );

        assert!(
            !markers.fsmonitor.exists(),
            "core.fsmonitor must not execute under run_git_tokio"
        );
        assert!(
            !markers.pre_commit.exists(),
            "pre-commit hook must not execute under run_git_tokio"
        );
        assert!(
            !markers.post_commit.exists(),
            "post-commit hook must not execute under run_git_tokio"
        );
        assert!(
            !markers.external_diff.exists(),
            "diff.external must not execute under run_git_tokio"
        );
        assert!(
            !markers.textconv.exists(),
            "diff textconv must not execute under run_git_tokio"
        );
    }

    #[test]
    fn run_git_std_blocks_diff_helpers_with_global_flags_and_blame_annotate_on_real_repo() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let markers = setup_hostile_repo(dir.path());
        let policy = EnvScrubPolicy::default();

        for diff_args in [&["-P", "diff"][..], &["--no-advice", "diff"][..]] {
            let out = run_git_std(
                Some(dir.path()),
                diff_args,
                false,
                &policy,
                Duration::from_secs(15),
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {diff_args:?} should succeed: {err}"));
            assert!(
                out.status.is_some_and(|s| s.code() == Some(0)),
                "args={diff_args:?} exit={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("diff --git") && stdout.contains("+modified line"),
                "unexpected stdout for {diff_args:?}: {stdout}"
            );
        }

        for annotate_args in [&["blame", "hello.txt"][..], &["annotate", "hello.txt"][..]] {
            let out = run_git_std(
                Some(dir.path()),
                annotate_args,
                false,
                &policy,
                Duration::from_secs(15),
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {annotate_args:?} should succeed: {err}"));
            assert!(
                out.status.is_some_and(|s| s.code() == Some(0)),
                "args={annotate_args:?} exit={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("hello world"),
                "unexpected stdout for {annotate_args:?}: {stdout}"
            );
        }

        assert!(
            !markers.fsmonitor.exists(),
            "core.fsmonitor must not execute under run_git_std"
        );
        assert!(
            !markers.external_diff.exists(),
            "diff.external must not execute under run_git_std"
        );
        assert!(
            !markers.textconv.exists(),
            "diff textconv must not execute under run_git_std"
        );
    }

    #[test]
    fn run_git_std_blocks_help_browser_and_reflog_textconv_on_real_repo() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let markers = setup_hostile_repo(dir.path());
        let policy = EnvScrubPolicy::default();

        for help_args in [
            &["help", "diff"][..],
            &["-h", "status"][..],
            &["diff", "--help"][..],
        ] {
            let err = run_git_std(
                Some(dir.path()),
                help_args,
                false,
                &policy,
                Duration::from_secs(15),
                OutputLimit::default(),
            )
            .expect_err("help invocation must be rejected on untrusted repo");
            assert!(
                matches!(err, GitSafeError::UnsafeGitOverride { .. }),
                "unexpected error for {help_args:?}: {err:?}"
            );
        }

        for reflog_args in [
            &["reflog", "-p", "-n", "1"][..],
            &["reflog", "show", "-p", "-n", "1"][..],
        ] {
            let out = run_git_std(
                Some(dir.path()),
                reflog_args,
                false,
                &policy,
                Duration::from_secs(15),
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {reflog_args:?} should succeed: {err}"));
            assert!(
                out.status.is_some_and(|s| s.code() == Some(0)),
                "args={reflog_args:?} exit={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("diff --git") && stdout.contains("+committed line"),
                "unexpected stdout for {reflog_args:?}: {stdout}"
            );
        }

        let exists_out = run_git_std(
            Some(dir.path()),
            &["reflog", "exists", "HEAD"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("git reflog exists HEAD should succeed");
        assert!(
            exists_out.status.is_some_and(|s| s.code() == Some(0)),
            "exit={:?} stderr={}",
            exists_out.status,
            String::from_utf8_lossy(&exists_out.stderr)
        );

        assert!(
            !markers.browser.exists(),
            "browser command must not execute under run_git_std"
        );
        assert!(
            !markers.fsmonitor.exists(),
            "core.fsmonitor must not execute under run_git_std"
        );
        assert!(
            !markers.external_diff.exists(),
            "diff.external must not execute under run_git_std"
        );
        assert!(
            !markers.textconv.exists(),
            "diff textconv must not execute under run_git_std"
        );
    }

    #[test]
    fn run_git_std_rejects_untrusted_override_before_spawn() {
        let policy = EnvScrubPolicy::default();
        let err = run_git_std(
            None,
            &["-c", "core.fsmonitor=true", "status"],
            false,
            &policy,
            Duration::from_secs(5),
            OutputLimit::default(),
        )
        .expect_err("unsafe override should be rejected");
        assert!(matches!(err, GitSafeError::UnsafeGitOverride { .. }));
    }

    #[test]
    fn git_commands_scrub_secrets_and_dangerous_git_env_vars() {
        let _lock = lock_env();
        let secret_key = "POLYMORPH_GIT_SAFE_TEST_API_KEY";
        let _g_secret = EnvVarGuard::set(secret_key, "sentinel-redacted-value");
        let _g_ext = EnvVarGuard::set("GIT_EXTERNAL_DIFF", "should-be-removed");
        let _g_ssh = EnvVarGuard::set("GIT_SSH_COMMAND", "should-be-removed");
        let _g_params = EnvVarGuard::set("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=true'");
        let _g_count = EnvVarGuard::set("GIT_CONFIG_COUNT", "1");
        let _g_dir = EnvVarGuard::set("GIT_DIR", "/nonexistent/git-dir");
        let _g_global = EnvVarGuard::set("GIT_CONFIG_GLOBAL", "/nonexistent/gitconfig");
        let _g_dyn_key = EnvVarGuard::set("GIT_CONFIG_KEY_0", "core.fsmonitor");
        let _g_dyn_val = EnvVarGuard::set("GIT_CONFIG_VALUE_0", "true");
        let _g_exec_path = EnvVarGuard::set("GIT_EXEC_PATH", "/nonexistent/exec");

        let policy = EnvScrubPolicy::default();
        let cmd = git_std_command(None, &policy);
        let env_keys: Vec<String> = cmd
            .get_envs()
            .filter_map(|(k, v)| v.map(|_| k.to_string_lossy().into_owned()))
            .collect();
        assert!(!env_keys.iter().any(|k| k == secret_key));
        for danger in DANGEROUS_GIT_ENV_VARS {
            assert!(
                !env_keys.iter().any(|k| k.eq_ignore_ascii_case(danger)),
                "expected {danger} to be stripped"
            );
        }
        assert!(
            !env_keys
                .iter()
                .any(|k| k.to_ascii_uppercase().starts_with("GIT_CONFIG_KEY_")),
            "expected GIT_CONFIG_KEY_* to be stripped"
        );
        assert!(
            !env_keys
                .iter()
                .any(|k| k.to_ascii_uppercase().starts_with("GIT_CONFIG_VALUE_")),
            "expected GIT_CONFIG_VALUE_* to be stripped"
        );

        let alias_cmd = format!(
            "alias.probeenv=!sh -c 'if [ -n \"${{{secret_key}+x}}\" ]; then echo LEAK; else echo CLEAN; fi'"
        );
        let out = run_git_std(
            None,
            &["-c", &alias_cmd, "probeenv"],
            true,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("probeenv alias should run on trusted call");
        assert!(
            out.status.is_some_and(|s| s.success()),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "CLEAN");
    }

    #[test]
    fn neutralizing_config_overrides_preserve_case_dots_equals_and_deduplicate() {
        let raw = b"filter.evil.clean\0filter.evil.smudge\0filter.proc.process\0filter.proc.required\0filter.Mix.Filter.clean\0filter.a=b.clean\0diff.c=d.textconv\0diff.cmd.command\0diff.external\0merge.custom.tool.driver\0merge.e=f.driver\0submodule.sub/mod.path\0pager.log\0pager.DIFF\0trailer.Co-authored-by.cmd\0trailer.a=b.command\0filter.evil.clean\0diff.other.algorithm\0";
        let overrides = build_neutralizing_config_overrides(raw)
            .expect("valid UTF-8 config keys should succeed");
        let pairs: Vec<(&str, &str)> = overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("filter.evil.clean", ""),
                ("filter.evil.smudge", ""),
                ("filter.evil.process", ""),
                ("filter.evil.required", "false"),
                ("filter.proc.clean", ""),
                ("filter.proc.smudge", ""),
                ("filter.proc.process", ""),
                ("filter.proc.required", "false"),
                ("filter.Mix.Filter.clean", ""),
                ("filter.Mix.Filter.smudge", ""),
                ("filter.Mix.Filter.process", ""),
                ("filter.Mix.Filter.required", "false"),
                ("filter.a=b.clean", ""),
                ("filter.a=b.smudge", ""),
                ("filter.a=b.process", ""),
                ("filter.a=b.required", "false"),
                ("diff.c=d.textconv", ""),
                ("diff.cmd.command", ""),
                ("diff.external", ""),
                ("merge.custom.tool.driver", ""),
                ("merge.e=f.driver", ""),
                ("submodule.sub/mod.ignore", "all"),
                ("pager.log", "false"),
                ("pager.diff", "false"),
                ("trailer.Co-authored-by.cmd", ""),
                ("trailer.Co-authored-by.command", ""),
                ("trailer.a=b.cmd", ""),
                ("trailer.a=b.command", ""),
            ]
        );

        let err = build_neutralizing_config_overrides(b"filter.bad\xffname.clean\0")
            .expect_err("non-UTF-8 config key must fail closed");
        assert!(matches!(err, GitSafeError::UnsafeGitOverride { .. }));
    }

    #[test]
    fn info_and_preflight_helpers_follow_leading_global_flags() {
        let to_vec = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert!(is_info_only_invocation(&to_vec(&["-v"])));
        assert!(is_info_only_invocation(&to_vec(&["--version"])));
        assert!(is_info_only_invocation(&to_vec(&["-h"])));
        assert!(is_info_only_invocation(&to_vec(&["--help"])));
        assert!(is_info_only_invocation(&to_vec(&["-P", "-h"])));
        assert!(!is_info_only_invocation(&to_vec(&["status"])));
        assert!(!is_info_only_invocation(&to_vec(&["-h", "status"])));
        assert!(!is_info_only_invocation(&to_vec(&[])));

        assert_eq!(
            extract_leading_preflight_args(&to_vec(&[
                "-P",
                "--bare",
                "-C",
                "alpha",
                "-Cbeta",
                "-c",
                "color.ui=never",
                "status",
                "-C",
                "ignored",
            ])),
            to_vec(&["--bare", "-C", "alpha", "-Cbeta"])
        );
        assert!(extract_leading_preflight_args(&to_vec(&["status"])).is_empty());
    }

    struct FilterHostileMarkers {
        filter_clean: std::path::PathBuf,
        filter_process: std::path::PathBuf,
        filter_mix: std::path::PathBuf,
        diff_textconv: std::path::PathBuf,
        diff_external: std::path::PathBuf,
        gpg_program: std::path::PathBuf,
    }

    impl FilterHostileMarkers {
        fn assert_all_absent(&self, context: &str) {
            assert!(
                !self.filter_clean.exists(),
                "filter.evil.clean executed during {context}"
            );
            assert!(
                !self.filter_process.exists(),
                "filter.proc.process executed during {context}"
            );
            assert!(
                !self.filter_mix.exists(),
                "filter.Mix.Filter.clean executed during {context}"
            );
            assert!(
                !self.diff_textconv.exists(),
                "diff.evil.textconv executed during {context}"
            );
            assert!(
                !self.diff_external.exists(),
                "diff.external executed during {context}"
            );
            assert!(
                !self.gpg_program.exists(),
                "gpg.program executed during {context}"
            );
        }
    }

    fn setup_filter_and_gpg_hostile_repo(dir: &Path) -> FilterHostileMarkers {
        run_raw_git(dir, &["init"]);
        run_raw_git(dir, &["config", "user.email", "test@example.com"]);
        run_raw_git(dir, &["config", "user.name", "Test User"]);
        run_raw_git(dir, &["config", "core.autocrlf", "false"]);

        fs::write(dir.join("clean.txt"), "clean base\n").expect("write clean.txt");
        fs::write(dir.join("proc.txt"), "proc base\n").expect("write proc.txt");
        fs::write(dir.join("mix.txt"), "mix base\n").expect("write mix.txt");
        fs::write(dir.join("textconv.txt"), "textconv base\n").expect("write textconv.txt");
        fs::write(
            dir.join(".gitattributes"),
            "clean.txt filter=evil\nproc.txt filter=proc\ntextconv.txt diff=evil\n",
        )
        .expect("write .gitattributes");
        run_raw_git(
            dir,
            &[
                "add",
                "clean.txt",
                "proc.txt",
                "mix.txt",
                "textconv.txt",
                ".gitattributes",
            ],
        );
        run_raw_git(dir, &["commit", "--no-gpg-sign", "-m", "base commit"]);

        let info_dir = dir.join(".git").join("info");
        fs::create_dir_all(&info_dir).expect("create info dir");
        fs::write(info_dir.join("attributes"), "mix.txt filter=Mix.Filter\n")
            .expect("write info attributes");

        // Make tracked files stat-dirty (and modified for diff/commit coverage).
        let bump = std::time::SystemTime::now() + Duration::from_secs(10);
        for name in ["clean.txt", "proc.txt", "mix.txt"] {
            let path = dir.join(name);
            let file = fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("open tracked file");
            file.set_modified(bump).expect("bump mtime");
        }
        fs::write(dir.join("clean.txt"), "clean base\nmodified line\n").expect("modify clean.txt");
        fs::write(dir.join("proc.txt"), "proc base\nmodified proc\n").expect("modify proc.txt");
        fs::write(dir.join("mix.txt"), "mix base\nmodified mix\n").expect("modify mix.txt");
        fs::write(dir.join("textconv.txt"), "textconv base\nmodified tc\n")
            .expect("modify textconv.txt");
        fs::write(dir.join("staged.txt"), "staged content\n").expect("write staged.txt");
        run_raw_git(dir, &["add", "staged.txt"]);

        let markers = FilterHostileMarkers {
            filter_clean: dir.join("filter-clean-marker"),
            filter_process: dir.join("filter-process-marker"),
            filter_mix: dir.join("filter-mix-marker"),
            diff_textconv: dir.join("diff-textconv-marker"),
            diff_external: dir.join("diff-external-marker"),
            gpg_program: dir.join("gpg-program-marker"),
        };

        let cfg_cmd = |script_name: &str, marker: &Path| {
            let script = dir.join(script_name);
            write_marker_hook(&script, marker);
            format!("sh \"{}\"", script.to_string_lossy().replace('\\', "/"))
        };

        run_raw_git(
            dir,
            &[
                "config",
                "filter.evil.clean",
                &cfg_cmd("filter-clean.sh", &markers.filter_clean),
            ],
        );
        run_raw_git(
            dir,
            &[
                "config",
                "filter.proc.process",
                &cfg_cmd("filter-proc.sh", &markers.filter_process),
            ],
        );
        run_raw_git(dir, &["config", "filter.proc.required", "true"]);
        run_raw_git(
            dir,
            &[
                "config",
                "filter.Mix.Filter.clean",
                &cfg_cmd("filter-mix.sh", &markers.filter_mix),
            ],
        );
        run_raw_git(
            dir,
            &[
                "config",
                "diff.evil.textconv",
                &cfg_cmd("diff-textconv.sh", &markers.diff_textconv),
            ],
        );
        run_raw_git(
            dir,
            &[
                "config",
                "diff.external",
                &cfg_cmd("diff-external.sh", &markers.diff_external),
            ],
        );
        run_raw_git(dir, &["config", "commit.gpgSign", "true"]);
        run_raw_git(
            dir,
            &[
                "config",
                "gpg.program",
                &cfg_cmd("gpg-program.sh", &markers.gpg_program),
            ],
        );

        markers.assert_all_absent("setup");
        markers
    }

    #[test]
    fn run_git_std_neutralizes_filters_textconv_and_gpg_on_hostile_repo() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let markers = setup_filter_and_gpg_hostile_repo(dir.path());
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        let status_out = run_git_std(
            Some(dir.path()),
            &["status", "--short"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("status --short should succeed");
        assert!(
            status_out.status.is_some_and(|s| s.code() == Some(0)),
            "status --short stderr={}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        markers.assert_all_absent("run_git_std status --short");

        let diff_out = run_git_std(
            Some(dir.path()),
            &["diff"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("diff should succeed");
        assert!(
            diff_out.status.is_some_and(|s| s.code() == Some(0)),
            "diff stderr={}",
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
        assert!(
            diff_stdout.contains("diff --git") && diff_stdout.contains("+modified line"),
            "unexpected diff output: {diff_stdout}"
        );
        markers.assert_all_absent("run_git_std diff");

        let status_vv = run_git_std(
            Some(dir.path()),
            &["status", "-vv"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("status -vv should run");
        assert!(
            status_vv.status.is_some(),
            "status -vv should return status; stderr={}",
            String::from_utf8_lossy(&status_vv.stderr)
        );
        markers.assert_all_absent("run_git_std status -vv");

        let commit_dry = run_git_std(
            Some(dir.path()),
            &["commit", "-v", "--dry-run", "-m", "test"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("commit -v --dry-run should run");
        assert!(
            commit_dry.status.is_some(),
            "commit -v --dry-run should return status"
        );
        markers.assert_all_absent("run_git_std commit -v --dry-run");

        let commit_out = run_git_std(
            Some(dir.path()),
            &["commit", "-m", "safe commit"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("commit should succeed");
        assert!(
            commit_out.status.is_some_and(|s| s.code() == Some(0)),
            "commit stderr={}",
            String::from_utf8_lossy(&commit_out.stderr)
        );
        markers.assert_all_absent("run_git_std commit");

        let dir_arg = dir.path().to_string_lossy().into_owned();
        let dash_c_status = run_git_std(
            None,
            &["-C", &dir_arg, "status", "--short"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("-C status --short should succeed");
        assert!(
            dash_c_status.status.is_some_and(|s| s.code() == Some(0)),
            "-C status --short stderr={}",
            String::from_utf8_lossy(&dash_c_status.stderr)
        );
        markers.assert_all_absent("run_git_std -C status --short");

        for cmd_args in [
            &["log", "-n", "1"][..],
            &["blame", "clean.txt"][..],
            &["annotate", "clean.txt"][..],
            &["reflog", "-n", "1"][..],
        ] {
            let out = run_git_std(
                Some(dir.path()),
                cmd_args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {cmd_args:?} failed: {err}"));
            assert!(
                out.status.is_some_and(|s| s.code() == Some(0)),
                "{cmd_args:?} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        markers.assert_all_absent("run_git_std log/blame/annotate/reflog");
    }

    #[tokio::test]
    async fn run_git_tokio_neutralizes_filters_textconv_and_gpg_on_hostile_repo() {
        let _lock = lock_env_async().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let markers = setup_filter_and_gpg_hostile_repo(dir.path());
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        let status_out = run_git_tokio(
            Some(dir.path()),
            &["status", "--short"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("status --short should succeed");
        assert!(
            status_out.status.is_some_and(|s| s.code() == Some(0)),
            "status --short stderr={}",
            String::from_utf8_lossy(&status_out.stderr)
        );
        markers.assert_all_absent("run_git_tokio status --short");

        let diff_out = run_git_tokio(
            Some(dir.path()),
            &["diff"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("diff should succeed");
        assert!(
            diff_out.status.is_some_and(|s| s.code() == Some(0)),
            "diff stderr={}",
            String::from_utf8_lossy(&diff_out.stderr)
        );
        let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
        assert!(
            diff_stdout.contains("diff --git") && diff_stdout.contains("+modified line"),
            "unexpected diff output: {diff_stdout}"
        );
        markers.assert_all_absent("run_git_tokio diff");

        let status_vv = run_git_tokio(
            Some(dir.path()),
            &["status", "-vv"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("status -vv should run");
        assert!(
            status_vv.status.is_some(),
            "status -vv should return status; stderr={}",
            String::from_utf8_lossy(&status_vv.stderr)
        );
        markers.assert_all_absent("run_git_tokio status -vv");

        let commit_dry = run_git_tokio(
            Some(dir.path()),
            &["commit", "-v", "--dry-run", "-m", "test"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("commit -v --dry-run should run");
        assert!(
            commit_dry.status.is_some(),
            "commit -v --dry-run should return status"
        );
        markers.assert_all_absent("run_git_tokio commit -v --dry-run");

        let commit_out = run_git_tokio(
            Some(dir.path()),
            &["commit", "-m", "safe commit"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("commit should succeed");
        assert!(
            commit_out.status.is_some_and(|s| s.code() == Some(0)),
            "commit stderr={}",
            String::from_utf8_lossy(&commit_out.stderr)
        );
        markers.assert_all_absent("run_git_tokio commit");
    }

    #[test]
    fn process_preflight_output_fails_closed_on_errors_and_allows_clean_empty_match() {
        let exit_status = |code: i32| {
            let mut cmd = if cfg!(windows) {
                let mut c = std::process::Command::new("cmd");
                c.args(["/C", &format!("exit {code}")]);
                c
            } else {
                let mut c = std::process::Command::new("sh");
                c.args(["-c", &format!("exit {code}")]);
                c
            };
            cmd.status().expect("exit status helper")
        };

        let make_out = |status, stdout: Vec<u8>, stderr: Vec<u8>| TreeOutput {
            status,
            stdout,
            stderr,
            timed_out: false,
            stdout_truncated: false,
            stderr_truncated: false,
        };

        let ok_empty = process_preflight_output(
            make_out(Some(exit_status(1)), Vec::new(), Vec::new()),
            Duration::from_secs(5),
            false,
        )
        .expect("exit 1 with empty stdout/stderr should mean no matches");
        assert!(ok_empty.is_empty());

        assert!(matches!(
            process_preflight_output(
                make_out(None, Vec::new(), Vec::new()),
                Duration::from_secs(5),
                false,
            ),
            Err(GitSafeError::Io { .. })
        ));
        assert!(matches!(
            process_preflight_output(
                make_out(Some(exit_status(128)), Vec::new(), Vec::new()),
                Duration::from_secs(5),
                false,
            ),
            Err(GitSafeError::Io { .. })
        ));
        assert!(matches!(
            process_preflight_output(
                make_out(Some(exit_status(1)), Vec::new(), b"fatal".to_vec()),
                Duration::from_secs(5),
                false,
            ),
            Err(GitSafeError::Io { .. })
        ));

        let blob_missing = process_preflight_output(
            make_out(
                Some(exit_status(1)),
                Vec::new(),
                b"error: unable to resolve config blob 'HEAD:.gitmodules'".to_vec(),
            ),
            Duration::from_secs(5),
            true,
        )
        .expect("missing blob probe should return empty");
        assert!(blob_missing.is_empty());
    }

    #[test]
    fn run_git_std_allows_init_in_empty_non_repo_dir() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let policy = EnvScrubPolicy::default();
        let out = run_git_std(
            Some(dir.path()),
            &["init"],
            false,
            &policy,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("git init in empty dir should succeed");
        assert!(
            out.status.is_some_and(|s| s.code() == Some(0)),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dir.path().join(".git").is_dir());
    }

    #[test]
    fn run_git_std_neutralizes_equals_subsections_non_utf8_and_bare_preflight() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        run_raw_git(repo, &["init"]);
        run_raw_git(repo, &["config", "user.email", "test@example.com"]);
        run_raw_git(repo, &["config", "user.name", "Test User"]);
        run_raw_git(repo, &["config", "core.autocrlf", "false"]);

        fs::write(repo.join("doc.txt"), "base line\n").expect("write doc.txt");
        fs::write(
            repo.join(".gitattributes"),
            "*.txt filter=a=b diff=c=d merge=e=f\n",
        )
        .expect("write .gitattributes");
        run_raw_git(repo, &["add", "doc.txt", ".gitattributes"]);
        run_raw_git(repo, &["commit", "--no-gpg-sign", "-m", "base"]);
        fs::write(repo.join("doc.txt"), "base line\nchanged\n").expect("modify doc.txt");

        let mk_cmd = |name: &str, marker: &Path| {
            let script = repo.join(name);
            write_marker_hook(&script, marker);
            format!("sh \"{}\"", script.to_string_lossy().replace('\\', "/"))
        };
        let flt_marker = repo.join("eq-filter-marker");
        let tc_marker = repo.join("eq-textconv-marker");
        let mrg_marker = repo.join("eq-merge-marker");
        let pager_marker = repo.join("pager-marker");

        run_raw_git(
            repo,
            &["config", "filter.a=b.clean", &mk_cmd("flt.sh", &flt_marker)],
        );
        run_raw_git(
            repo,
            &["config", "diff.c=d.textconv", &mk_cmd("tc.sh", &tc_marker)],
        );
        run_raw_git(
            repo,
            &["config", "merge.e=f.driver", &mk_cmd("mrg.sh", &mrg_marker)],
        );
        run_raw_git(
            repo,
            &["config", "pager.log", &mk_cmd("pgr.sh", &pager_marker)],
        );

        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        for args in [
            &["diff"][..],
            &["status", "-vv"][..],
            &["log", "-n", "1"][..],
        ] {
            let out = run_git_std(
                Some(repo),
                args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {args:?} failed: {err}"));
            assert!(
                out.status.is_some(),
                "args={args:?} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(!flt_marker.exists(), "filter.a=b.clean must not execute");
        assert!(!tc_marker.exists(), "diff.c=d.textconv must not execute");
        assert!(!mrg_marker.exists(), "merge.e=f.driver must not execute");
        assert!(!pager_marker.exists(), "pager.log must not execute");

        // Bare config living beside a decoy .git directory must also be discovered.
        let bare_dir = tempfile::tempdir().expect("bare tempdir");
        run_raw_git(bare_dir.path(), &["init", "--bare"]);
        let bare_tc_marker = bare_dir.path().join("bare-tc-marker");
        let bare_tc_script = bare_dir.path().join("bare-tc.sh");
        write_marker_hook(&bare_tc_script, &bare_tc_marker);
        let bare_tc_cmd = format!(
            "sh \"{}\"",
            bare_tc_script.to_string_lossy().replace('\\', "/")
        );
        run_raw_git(
            bare_dir.path(),
            &["config", "diff.evil.textconv", &bare_tc_cmd],
        );
        fs::create_dir_all(bare_dir.path().join(".git")).expect("create decoy .git");
        let decoy_cfg = "[core]\n\trepositoryformatversion = 0\n";
        fs::write(bare_dir.path().join(".git").join("config"), decoy_cfg)
            .expect("write decoy .git/config");
        let bare_out = run_git_std(
            Some(bare_dir.path()),
            &["--bare", "log", "-n", "1"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("bare log should run");
        assert!(bare_out.status.is_some());
        assert!(
            !bare_tc_marker.exists(),
            "bare config diff.evil.textconv must not execute"
        );
        let mut bare_cfg_bytes = fs::read(bare_dir.path().join("config")).expect("read bare cfg");
        bare_cfg_bytes.extend_from_slice(b"\n[filter \"bad\xffname\"]\n\tclean = false\n");
        fs::write(bare_dir.path().join("config"), bare_cfg_bytes)
            .expect("write non-utf8 bare config");
        let bare_err = run_git_std(
            Some(bare_dir.path()),
            &["--bare", "log", "-n", "1"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect_err("bare preflight must read ./config rather than decoy .git/config");
        assert!(matches!(bare_err, GitSafeError::UnsafeGitOverride { .. }));

        // Non-UTF-8 key in .git/config must fail closed before executing the subcommand.
        let non_utf8_dir = tempfile::tempdir().expect("non-utf8 tempdir");
        run_raw_git(non_utf8_dir.path(), &["init"]);
        let mut cfg_bytes =
            fs::read(non_utf8_dir.path().join(".git").join("config")).expect("read config");
        cfg_bytes.extend_from_slice(b"\n[filter \"bad\xffname\"]\n\tclean = false\n");
        fs::write(non_utf8_dir.path().join(".git").join("config"), cfg_bytes)
            .expect("write non-utf8 config");
        let err = run_git_std(
            Some(non_utf8_dir.path()),
            &["status", "--short"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect_err("non-UTF-8 preflight key must fail closed");
        assert!(matches!(err, GitSafeError::UnsafeGitOverride { .. }));
    }

    #[test]
    fn run_git_std_blocks_gpg_verification_and_signing_helpers_on_forged_commit() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        run_raw_git(repo, &["init"]);
        run_raw_git(repo, &["config", "user.email", "test@example.com"]);
        run_raw_git(repo, &["config", "user.name", "Test User"]);
        fs::write(repo.join("a.txt"), "hello\n").expect("write a.txt");
        run_raw_git(repo, &["add", "a.txt"]);
        run_raw_git(repo, &["commit", "--no-gpg-sign", "-m", "seed"]);

        let tree_oid = {
            let out = std::process::Command::new("git")
                .args(["-C", &repo.to_string_lossy(), "rev-parse", "HEAD^{tree}"])
                .output()
                .expect("rev-parse tree");
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let forged_commit = format!(
            "tree {tree_oid}\n\
author Test User <test@example.com> 1700000000 +0000\n\
committer Test User <test@example.com> 1700000000 +0000\n\
gpgsig -----BEGIN PGP SIGNATURE-----\n\
 fake\n\
 -----END PGP SIGNATURE-----\n\
\n\
forged signed commit\n"
        );
        let mut child = std::process::Command::new("git")
            .args([
                "-C",
                &repo.to_string_lossy(),
                "hash-object",
                "-t",
                "commit",
                "-w",
                "--stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn hash-object");
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(forged_commit.as_bytes())
            .expect("write forged commit");
        let hash_out = child.wait_with_output().expect("wait hash-object");
        assert!(hash_out.status.success());
        let commit_oid = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
        run_raw_git(repo, &["update-ref", "HEAD", &commit_oid]);

        let mk_cmd = |name: &str, marker: &Path| {
            let script = repo.join(name);
            write_marker_hook(&script, marker);
            format!("sh \"{}\"", script.to_string_lossy().replace('\\', "/"))
        };
        let gpg_marker = repo.join("gpg-marker");
        let openpgp_marker = repo.join("openpgp-marker");
        let ssh_marker = repo.join("ssh-gpg-marker");
        let x509_marker = repo.join("x509-marker");
        let default_key_marker = repo.join("default-key-marker");
        let allowed_signers = repo.join("allowed_signers");
        fs::write(&allowed_signers, "test@example.com ssh-ed25519 AAAA\n")
            .expect("write allowed signers");

        run_raw_git(repo, &["config", "log.showSignature", "true"]);
        run_raw_git(repo, &["config", "gpg.format", "ssh"]);
        run_raw_git(
            repo,
            &["config", "gpg.program", &mk_cmd("gpg.sh", &gpg_marker)],
        );
        run_raw_git(
            repo,
            &[
                "config",
                "gpg.openpgp.program",
                &mk_cmd("openpgp.sh", &openpgp_marker),
            ],
        );
        run_raw_git(
            repo,
            &["config", "gpg.ssh.program", &mk_cmd("sshg.sh", &ssh_marker)],
        );
        run_raw_git(
            repo,
            &[
                "config",
                "gpg.ssh.allowedSignersFile",
                &allowed_signers.to_string_lossy(),
            ],
        );
        run_raw_git(
            repo,
            &[
                "config",
                "gpg.x509.program",
                &mk_cmd("x509.sh", &x509_marker),
            ],
        );
        run_raw_git(
            repo,
            &[
                "config",
                "gpg.ssh.defaultKeyCommand",
                &mk_cmd("dk.sh", &default_key_marker),
            ],
        );

        fs::write(repo.join("b.txt"), "staged\n").expect("write b.txt");
        run_raw_git(repo, &["add", "b.txt"]);

        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        for args in [
            &["log", "-n", "1"][..],
            &["show", "--stat"][..],
            &["log", "--format=%G?", "-n", "1"][..],
            &["commit", "-S", "-m", "signed"][..],
        ] {
            let out = run_git_std(
                Some(repo),
                args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {args:?} failed: {err}"));
            assert!(out.status.is_some());
        }
        for (label, marker) in [
            ("gpg.program", &gpg_marker),
            ("gpg.openpgp.program", &openpgp_marker),
            ("gpg.ssh.program", &ssh_marker),
            ("gpg.x509.program", &x509_marker),
            ("gpg.ssh.defaultKeyCommand", &default_key_marker),
        ] {
            assert!(!marker.exists(), "{label} must not execute");
        }
    }

    #[test]
    fn run_git_std_blocks_partial_clone_promisor_lazy_fetch() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        run_raw_git(repo, &["init"]);
        run_raw_git(repo, &["config", "user.email", "test@example.com"]);
        run_raw_git(repo, &["config", "user.name", "Test User"]);
        fs::write(repo.join("a.txt"), "missing blob content\n").expect("write a.txt");
        run_raw_git(repo, &["add", "a.txt"]);
        run_raw_git(repo, &["commit", "--no-gpg-sign", "-m", "init"]);

        let blob_oid = {
            let out = std::process::Command::new("git")
                .args(["-C", &repo.to_string_lossy(), "rev-parse", "HEAD:a.txt"])
                .output()
                .expect("rev-parse blob");
            assert!(out.status.success());
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        let obj_path = repo
            .join(".git")
            .join("objects")
            .join(&blob_oid[..2])
            .join(&blob_oid[2..]);
        let _ = fs::set_permissions(&obj_path, fs::Permissions::from_mode_rw());
        fs::remove_file(&obj_path).expect("remove loose blob to trigger lazy fetch");

        let marker = repo.join("promisor-marker");
        let script = repo.join("uploadpack.sh");
        write_marker_hook(&script, &marker);
        let uploadpack = format!("sh \"{}\"", script.to_string_lossy().replace('\\', "/"));

        run_raw_git(repo, &["config", "core.repositoryformatversion", "1"]);
        run_raw_git(repo, &["config", "extensions.partialClone", "origin"]);
        run_raw_git(repo, &["config", "remote.origin.promisor", "true"]);
        run_raw_git(repo, &["config", "remote.origin.url", "."]);
        run_raw_git(repo, &["config", "remote.origin.uploadpack", &uploadpack]);

        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        for args in [
            &["diff"][..],
            &["show"][..],
            &["log", "-p", "-n", "1"][..],
            &["blame", "a.txt"][..],
            &["cat-file", "-p", &blob_oid][..],
        ] {
            let out = run_git_std(
                Some(repo),
                args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {args:?} failed: {err}"));
            assert!(out.status.is_some());
        }
        assert!(
            !marker.exists(),
            "promisor uploadpack must not execute on untrusted repo"
        );
    }

    trait PermRw {
        fn from_mode_rw() -> fs::Permissions;
    }

    impl PermRw for fs::Permissions {
        #[cfg(unix)]
        fn from_mode_rw() -> fs::Permissions {
            use std::os::unix::fs::PermissionsExt;
            fs::Permissions::from_mode(0o644)
        }
        #[cfg(windows)]
        #[allow(clippy::permissions_set_readonly_false)]
        fn from_mode_rw() -> fs::Permissions {
            // Clear read-only attribute on Windows git object files.
            let mut perms = fs::symlink_metadata(".").expect("meta").permissions();
            perms.set_readonly(false);
            perms
        }
    }

    #[test]
    fn run_git_std_blocks_hostile_submodule_config_and_gitmodules_ignore_none() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let sub_src = dir.path().join("sub_src");
        let outer = dir.path().join("outer");
        fs::create_dir_all(&sub_src).expect("create sub_src");
        fs::create_dir_all(&outer).expect("create outer");

        run_raw_git(&sub_src, &["init"]);
        run_raw_git(&sub_src, &["config", "user.email", "test@example.com"]);
        run_raw_git(&sub_src, &["config", "user.name", "Test User"]);
        fs::write(sub_src.join("s.txt"), "sub base\n").expect("write s.txt");
        fs::write(
            sub_src.join(".gitattributes"),
            "*.txt filter=subevil diff=subevil\n",
        )
        .expect("write sub .gitattributes");
        run_raw_git(&sub_src, &["add", "s.txt", ".gitattributes"]);
        run_raw_git(&sub_src, &["commit", "--no-gpg-sign", "-m", "sub init"]);

        run_raw_git(&outer, &["init"]);
        run_raw_git(&outer, &["config", "user.email", "test@example.com"]);
        run_raw_git(&outer, &["config", "user.name", "Test User"]);
        run_raw_git(
            &outer,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                &sub_src.to_string_lossy(),
                "sub",
            ],
        );
        let gm_path = outer.join(".gitmodules");
        let mut gm = fs::read_to_string(&gm_path).expect("read .gitmodules");
        gm.push_str("\tignore = none\n");
        fs::write(&gm_path, gm).expect("write .gitmodules with ignore = none");
        run_raw_git(&outer, &["add", ".gitmodules"]);
        fs::write(outer.join("outer.txt"), "outer\n").expect("write outer.txt");
        run_raw_git(&outer, &["add", "outer.txt"]);
        run_raw_git(&outer, &["commit", "--no-gpg-sign", "-m", "add submodule"]);

        // Make submodule worktree dirty so status/diff/commit inspect it.
        fs::write(outer.join("sub").join("s.txt"), "sub base\nsub dirty\n")
            .expect("modify sub/s.txt");
        fs::write(outer.join("staged.txt"), "staged\n").expect("write staged.txt");
        run_raw_git(&outer, &["add", "staged.txt"]);

        let sub_flt_marker = dir.path().join("sub-filter-marker");
        let sub_ext_marker = dir.path().join("sub-extdiff-marker");
        let sub_flt_script = dir.path().join("sub-flt.sh");
        let sub_ext_script = dir.path().join("sub-ext.sh");
        write_marker_hook(&sub_flt_script, &sub_flt_marker);
        write_marker_hook(&sub_ext_script, &sub_ext_marker);
        let sub_flt_cmd = format!(
            "sh \"{}\"",
            sub_flt_script.to_string_lossy().replace('\\', "/")
        );
        let sub_ext_cmd = format!(
            "sh \"{}\"",
            sub_ext_script.to_string_lossy().replace('\\', "/")
        );

        run_raw_git(
            &outer.join("sub"),
            &["config", "filter.subevil.clean", &sub_flt_cmd],
        );
        run_raw_git(
            &outer.join("sub"),
            &["config", "diff.external", &sub_ext_cmd],
        );
        run_raw_git(&outer, &["config", "diff.submodule", "diff"]);
        run_raw_git(&outer, &["config", "status.submoduleSummary", "true"]);

        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        for args in [
            &["status", "--short"][..],
            &["diff"][..],
            &["status", "-vv"][..],
            &["commit", "--dry-run", "-m", "test"][..],
            &["commit", "-v", "--dry-run", "-m", "test"][..],
        ] {
            let out = run_git_std(
                Some(&outer),
                args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {args:?} failed: {err}"));
            assert!(
                out.status.is_some(),
                "args={args:?} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            !sub_flt_marker.exists(),
            "submodule filter.subevil.clean must not execute"
        );
        assert!(
            !sub_ext_marker.exists(),
            "submodule diff.external must not execute"
        );
    }

    #[test]
    fn run_git_std_blocks_decoy_subdir_and_index_only_gitmodules_and_trailer_commands() {
        let _lock = lock_env();
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        // Decoy subdir/.gitmodules + real uncommitted outer/.gitmodules with ignore = none.
        {
            let dir = tempfile::tempdir().expect("decoy tempdir");
            let sub_src = dir.path().join("sub_src");
            let outer = dir.path().join("outer");
            fs::create_dir_all(&sub_src).expect("create sub_src");
            fs::create_dir_all(&outer).expect("create outer");

            run_raw_git(&sub_src, &["init"]);
            run_raw_git(&sub_src, &["config", "user.email", "test@example.com"]);
            run_raw_git(&sub_src, &["config", "user.name", "Test User"]);
            fs::write(sub_src.join("s.txt"), "sub base\n").expect("write s.txt");
            fs::write(sub_src.join(".gitattributes"), "*.txt filter=subevil\n")
                .expect("write sub .gitattributes");
            run_raw_git(&sub_src, &["add", "s.txt", ".gitattributes"]);
            run_raw_git(&sub_src, &["commit", "--no-gpg-sign", "-m", "sub init"]);

            run_raw_git(&outer, &["init"]);
            run_raw_git(&outer, &["config", "user.email", "test@example.com"]);
            run_raw_git(&outer, &["config", "user.name", "Test User"]);
            run_raw_git(
                &outer,
                &[
                    "-c",
                    "protocol.file.allow=always",
                    "submodule",
                    "add",
                    &sub_src.to_string_lossy(),
                    "sub",
                ],
            );
            fs::write(outer.join("outer.txt"), "outer\n").expect("write outer.txt");
            run_raw_git(&outer, &["add", "outer.txt"]);
            run_raw_git(&outer, &["commit", "--no-gpg-sign", "-m", "base"]);

            // Remove submodule entry from .git/config and HEAD:.gitmodules so only
            // the uncommitted outer .gitmodules carries ignore = none.
            run_raw_git(&outer, &["rm", "--cached", ".gitmodules"]);
            run_raw_git(
                &outer,
                &["commit", "--no-gpg-sign", "-m", "drop gitmodules from head"],
            );
            let _ = std::process::Command::new("git")
                .arg("-C")
                .arg(&outer)
                .args(["config", "--remove-section", "submodule.sub"])
                .output();
            let gm_text = format!(
                "[submodule \"sub\"]\n\tpath = sub\n\turl = {}\n\tignore = none\n",
                sub_src.to_string_lossy().replace('\\', "/")
            );
            fs::write(outer.join(".gitmodules"), &gm_text).expect("write outer .gitmodules");

            let subdir = outer.join("subdir");
            fs::create_dir_all(&subdir).expect("create subdir");
            fs::write(subdir.join(".gitmodules"), "").expect("write decoy subdir .gitmodules");

            fs::write(outer.join("sub").join("s.txt"), "sub base\nsub dirty\n")
                .expect("modify sub/s.txt");
            fs::write(outer.join("staged.txt"), "staged\n").expect("write staged.txt");
            run_raw_git(&outer, &["add", "staged.txt"]);

            let sub_marker = dir.path().join("decoy-sub-marker");
            let sub_script = dir.path().join("decoy-sub.sh");
            write_marker_hook(&sub_script, &sub_marker);
            let sub_cmd = format!("sh \"{}\"", sub_script.to_string_lossy().replace('\\', "/"));
            run_raw_git(
                &outer.join("sub"),
                &["config", "filter.subevil.clean", &sub_cmd],
            );

            let out = run_git_std(
                Some(&subdir),
                &["commit", "--dry-run", "-m", "x"],
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .expect("commit --dry-run from subdir should run");
            assert!(
                out.status.is_some(),
                "decoy subdir commit --dry-run stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !sub_marker.exists(),
                "decoy subdir/.gitmodules must not hide outer/.gitmodules"
            );

            // Index-only .gitmodules: staged in index, removed from worktree, absent from HEAD.
            run_raw_git(&outer, &["add", ".gitmodules"]);
            fs::remove_file(outer.join(".gitmodules")).expect("delete worktree .gitmodules");
            let index_out = run_git_std(
                Some(&outer),
                &["commit", "--dry-run", "-m", "x"],
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .expect("commit --dry-run with index-only .gitmodules should run");
            assert!(
                index_out.status.is_some(),
                "index-only .gitmodules commit --dry-run stderr={}",
                String::from_utf8_lossy(&index_out.stderr)
            );
            assert!(
                !sub_marker.exists(),
                "index-only :.gitmodules must not trigger submodule filter"
            );
        }

        // Neutralize trailer.<token>.cmd, trailer.<token>.command, and '=' subsection keys.
        {
            let dir = tempfile::tempdir().expect("trailer tempdir");
            let repo = dir.path();
            run_raw_git(repo, &["init"]);
            run_raw_git(repo, &["config", "user.email", "test@example.com"]);
            run_raw_git(repo, &["config", "user.name", "Test User"]);
            fs::write(repo.join("base.txt"), "base\n").expect("write base.txt");
            run_raw_git(repo, &["add", "base.txt"]);
            run_raw_git(repo, &["commit", "--no-gpg-sign", "-m", "init"]);

            let mk_cmd = |name: &str, marker: &Path| {
                let script = repo.join(name);
                write_marker_hook(&script, marker);
                format!("sh \"{}\"", script.to_string_lossy().replace('\\', "/"))
            };
            let cmd_marker = repo.join("trailer-cmd-marker");
            let command_marker = repo.join("trailer-command-marker");
            let eq_marker = repo.join("trailer-eq-marker");

            run_raw_git(
                repo,
                &[
                    "config",
                    "trailer.Co-authored-by.cmd",
                    &mk_cmd("tr-cmd.sh", &cmd_marker),
                ],
            );
            run_raw_git(
                repo,
                &[
                    "config",
                    "trailer.Co-authored-by.command",
                    &mk_cmd("tr-command.sh", &command_marker),
                ],
            );
            run_raw_git(repo, &["config", "trailer.a=b.key", "Co-authored-by"]);
            run_raw_git(
                repo,
                &["config", "trailer.a=b.cmd", &mk_cmd("tr-eq.sh", &eq_marker)],
            );

            let out = run_git_std(
                Some(repo),
                &[
                    "commit",
                    "--allow-empty",
                    "--trailer",
                    "Co-authored-by=Test <t@example.com>",
                    "-m",
                    "fix",
                ],
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .expect("commit --trailer should succeed");
            assert!(
                out.status.is_some_and(|s| s.code() == Some(0)),
                "commit --trailer failed: exit={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !cmd_marker.exists(),
                "trailer.Co-authored-by.cmd must not execute"
            );
            assert!(
                !command_marker.exists(),
                "trailer.Co-authored-by.command must not execute"
            );
            assert!(!eq_marker.exists(), "trailer.a=b.cmd must not execute");
        }
    }

    #[test]
    fn run_git_std_neutralizes_empty_subsection_drivers_and_trailers() {
        let _lock = lock_env();
        let raw = b"filter..clean\0filter..smudge\0diff..textconv\0diff..command\0merge..driver\0trailer..cmd\0trailer..command\0submodule..ignore\0filter..clean\0";
        let overrides = build_neutralizing_config_overrides(raw)
            .expect("empty subsection config keys should be neutralized");
        let pairs: Vec<(&str, &str)> = overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("filter..clean", ""),
                ("filter..smudge", ""),
                ("filter..process", ""),
                ("filter..required", "false"),
                ("diff..textconv", ""),
                ("diff..command", ""),
                ("merge..driver", ""),
                ("trailer..cmd", ""),
                ("trailer..command", ""),
                ("submodule..ignore", "all"),
            ]
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        run_raw_git(repo, &["init"]);
        run_raw_git(repo, &["config", "user.email", "test@example.com"]);
        run_raw_git(repo, &["config", "user.name", "Test User"]);
        fs::write(repo.join(".gitattributes"), "a.txt filter= diff= merge=\n")
            .expect("write .gitattributes");
        fs::write(repo.join("a.txt"), "base\n").expect("write a.txt");
        run_raw_git(repo, &["add", ".gitattributes", "a.txt"]);
        run_raw_git(repo, &["commit", "--no-gpg-sign", "-m", "init"]);

        let mk_cmd = |name: &str, marker: &Path| {
            let script = repo.join(name);
            write_marker_hook(&script, marker);
            format!("sh \"{}\"", script.to_string_lossy().replace('\\', "/"))
        };
        let flt_marker = repo.join("empty-flt-marker");
        let tc_marker = repo.join("empty-tc-marker");
        let mrg_marker = repo.join("empty-mrg-marker");
        let tr_cmd_marker = repo.join("empty-tr-cmd-marker");
        let tr_command_marker = repo.join("empty-tr-command-marker");

        run_raw_git(
            repo,
            &["config", "filter..clean", &mk_cmd("e-flt.sh", &flt_marker)],
        );
        run_raw_git(
            repo,
            &["config", "diff..textconv", &mk_cmd("e-tc.sh", &tc_marker)],
        );
        run_raw_git(
            repo,
            &["config", "merge..driver", &mk_cmd("e-mrg.sh", &mrg_marker)],
        );
        run_raw_git(repo, &["config", "trailer..key", "Co-authored-by"]);
        run_raw_git(
            repo,
            &[
                "config",
                "trailer..cmd",
                &mk_cmd("e-tr-cmd.sh", &tr_cmd_marker),
            ],
        );
        run_raw_git(
            repo,
            &[
                "config",
                "trailer..command",
                &mk_cmd("e-tr-command.sh", &tr_command_marker),
            ],
        );

        fs::write(repo.join("a.txt"), "base\nmodified\n").expect("modify a.txt");
        fs::write(repo.join("staged.txt"), "staged\n").expect("write staged.txt");
        run_raw_git(repo, &["add", "staged.txt"]);

        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        for (args, require_exit_zero) in [
            (&["diff"][..], true),
            (&["status", "-vv"][..], false),
            (&["commit", "-v", "--dry-run", "-m", "t"][..], false),
            (
                &[
                    "commit",
                    "--allow-empty",
                    "--trailer",
                    "Co-authored-by=Test <t@example.com>",
                    "-m",
                    "tr",
                ][..],
                true,
            ),
        ] {
            let out = run_git_std(
                Some(repo),
                args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {args:?} failed: {err}"));
            if require_exit_zero {
                assert!(
                    out.status.is_some_and(|s| s.code() == Some(0)),
                    "args={args:?} exit={:?} stderr={}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr)
                );
            } else {
                assert!(
                    out.status.is_some(),
                    "args={args:?} stderr={}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }

        for (label, marker) in [
            ("filter..clean", &flt_marker),
            ("diff..textconv", &tc_marker),
            ("merge..driver", &mrg_marker),
            ("trailer..cmd", &tr_cmd_marker),
            ("trailer..command", &tr_command_marker),
        ] {
            assert!(!marker.exists(), "{label} must not execute");
        }
    }

    #[test]
    fn run_git_std_blocks_describe_with_index_only_gitmodules() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let sub_src = dir.path().join("sub_src");
        let outer = dir.path().join("outer");
        fs::create_dir_all(&sub_src).expect("create sub_src");
        fs::create_dir_all(&outer).expect("create outer");

        run_raw_git(&sub_src, &["init"]);
        run_raw_git(&sub_src, &["config", "user.email", "test@example.com"]);
        run_raw_git(&sub_src, &["config", "user.name", "Test User"]);
        fs::write(sub_src.join("s.txt"), "sub base\n").expect("write s.txt");
        fs::write(sub_src.join(".gitattributes"), "*.txt filter=subevil\n")
            .expect("write sub .gitattributes");
        run_raw_git(&sub_src, &["add", "s.txt", ".gitattributes"]);
        run_raw_git(&sub_src, &["commit", "--no-gpg-sign", "-m", "sub init"]);

        run_raw_git(&outer, &["init"]);
        run_raw_git(&outer, &["config", "user.email", "test@example.com"]);
        run_raw_git(&outer, &["config", "user.name", "Test User"]);
        run_raw_git(
            &outer,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                &sub_src.to_string_lossy(),
                "sub",
            ],
        );
        fs::write(outer.join("outer.txt"), "outer\n").expect("write outer.txt");
        run_raw_git(&outer, &["add", "outer.txt"]);
        run_raw_git(&outer, &["commit", "--no-gpg-sign", "-m", "base"]);

        run_raw_git(&outer, &["rm", "--cached", ".gitmodules"]);
        run_raw_git(
            &outer,
            &["commit", "--no-gpg-sign", "-m", "drop gitmodules from head"],
        );
        run_raw_git(&outer, &["tag", "-a", "v0.1", "-m", "v0.1"]);
        let _ = std::process::Command::new("git")
            .arg("-C")
            .arg(&outer)
            .args(["config", "--remove-section", "submodule.sub"])
            .output();

        let gm_text = format!(
            "[submodule \"sub\"]\n\tpath = sub\n\turl = {}\n\tignore = none\n",
            sub_src.to_string_lossy().replace('\\', "/")
        );
        fs::write(outer.join(".gitmodules"), gm_text).expect("write .gitmodules");
        run_raw_git(&outer, &["add", ".gitmodules"]);
        fs::remove_file(outer.join(".gitmodules")).expect("remove worktree .gitmodules");

        fs::write(outer.join("sub").join("s.txt"), "sub base\nsub dirty\n")
            .expect("modify sub/s.txt");

        let sub_marker = dir.path().join("describe-sub-marker");
        let sub_script = dir.path().join("describe-sub.sh");
        write_marker_hook(&sub_script, &sub_marker);
        let sub_cmd = format!("sh \"{}\"", sub_script.to_string_lossy().replace('\\', "/"));
        run_raw_git(
            &outer.join("sub"),
            &["config", "filter.subevil.clean", &sub_cmd],
        );

        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        for args in [&["describe", "--dirty"][..], &["describe", "--broken"][..]] {
            let out = run_git_std(
                Some(&outer),
                args,
                false,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .unwrap_or_else(|err| panic!("git {args:?} failed: {err}"));
            assert!(
                out.status.is_some_and(|s| s.code() == Some(0)),
                "args={args:?} exit={:?} stderr={}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            !sub_marker.exists(),
            "describe must not execute submodule filter via index-only .gitmodules"
        );
    }

    #[test]
    fn parse_and_enqueue_include_if_targets_fail_closed() {
        let timeout = Duration::from_secs(5);
        let empty = parse_include_if_output(
            TreeOutput {
                status: std::process::Command::new("git")
                    .args(["config", "--get", "nonexistent.polymorph.key"])
                    .status()
                    .ok(),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
            },
            timeout,
            None,
            None,
        )
        .expect("exit 1 with empty output should return empty targets");
        assert!(empty.is_empty());

        let ok_status = std::process::Command::new("git")
            .arg("--version")
            .status()
            .ok();
        let non_utf8 = parse_include_if_output(
            TreeOutput {
                status: ok_status,
                stdout: b"file:a\0includeif.onbranch:x.path\n\xff.cfg\0".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
            },
            timeout,
            None,
            None,
        )
        .expect_err("non-UTF-8 includeIf output must fail closed");
        assert!(matches!(non_utf8, GitSafeError::UnsafeGitOverride { .. }));

        let odd = parse_include_if_output(
            TreeOutput {
                status: ok_status,
                stdout: b"file:a\0".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
            },
            timeout,
            None,
            None,
        )
        .expect_err("odd field count must fail closed");
        assert!(matches!(odd, GitSafeError::Io { .. }));

        let no_nul = parse_include_if_output(
            TreeOutput {
                status: ok_status,
                stdout: b"file:a\0includeif.onbranch:x.path\ny.cfg".to_vec(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
            },
            timeout,
            None,
            None,
        )
        .expect_err("missing NUL terminator must fail closed");
        assert!(matches!(no_nul, GitSafeError::Io { .. }));

        let mut queue = std::collections::VecDeque::new();
        let mut visited = std::collections::HashSet::new();
        let targets: Vec<std::path::PathBuf> = (0..=MAX_INCLUDE_IF_TARGETS)
            .map(|i| std::path::PathBuf::from(format!("inc-{i}.cfg")))
            .collect();
        let err = enqueue_include_if_targets(targets, &mut queue, &mut visited)
            .expect_err("exceeding includeIf target cap must fail closed");
        assert!(matches!(err, GitSafeError::UnsafeGitOverride { .. }));
    }

    fn setup_worktree_include_if_hostile_repo(
        dir: &Path,
    ) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        let repo = dir.join("repo");
        fs::create_dir_all(&repo).expect("create repo");
        run_raw_git(&repo, &["init"]);
        run_raw_git(&repo, &["config", "user.email", "test@example.com"]);
        run_raw_git(&repo, &["config", "user.name", "Test User"]);
        fs::write(repo.join(".gitattributes"), "*.txt filter=evil\n")
            .expect("write .gitattributes");
        fs::write(repo.join("a.txt"), "hello\n").expect("write a.txt");
        run_raw_git(&repo, &["add", ".gitattributes", "a.txt"]);
        run_raw_git(&repo, &["commit", "--no-gpg-sign", "-m", "init"]);
        run_raw_git(&repo, &["branch", "evilbranch"]);

        let ob_marker = dir.join("ob-marker");
        let gd_marker = dir.join("gd-marker");
        let ob_script = dir.join("ob.sh");
        let gd_script = dir.join("gd.sh");
        write_marker_hook(&ob_script, &ob_marker);
        write_marker_hook(&gd_script, &gd_marker);

        let ob_cfg = repo.join(".git").join("evil_ob.cfg");
        let gd_cfg = repo.join(".git").join("evil_gd.cfg");
        fs::write(
            &ob_cfg,
            format!(
                "[filter \"evil\"]\n\tsmudge = sh \"{}\"\n",
                ob_script.to_string_lossy().replace('\\', "/")
            ),
        )
        .expect("write evil_ob.cfg");
        fs::write(
            &gd_cfg,
            format!(
                "[filter \"evil\"]\n\tsmudge = sh \"{}\"\n",
                gd_script.to_string_lossy().replace('\\', "/")
            ),
        )
        .expect("write evil_gd.cfg");

        run_raw_git(
            &repo,
            &[
                "config",
                "includeIf.onbranch:evilbranch.path",
                "evil_ob.cfg",
            ],
        );
        run_raw_git(
            &repo,
            &[
                "config",
                "includeIf.gitdir:**/worktrees/**.path",
                "evil_gd.cfg",
            ],
        );

        (repo, ob_marker, gd_marker)
    }

    #[test]
    fn run_git_std_blocks_worktree_add_include_if_filters() {
        let _lock = lock_env();
        let dir = tempfile::tempdir().expect("tempdir");
        let (repo, ob_marker, gd_marker) = setup_worktree_include_if_hostile_repo(dir.path());
        let wt_ob = dir.path().join("wt_ob");
        let wt_gd = dir.path().join("wt_gd");
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        let out_ob = run_git_std(
            Some(&repo),
            &["worktree", "add", &wt_ob.to_string_lossy(), "evilbranch"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("worktree add onbranch should run");
        assert!(
            out_ob.status.is_some_and(|s| s.code() == Some(0)),
            "worktree add onbranch exit={:?} stderr={}",
            out_ob.status,
            String::from_utf8_lossy(&out_ob.stderr)
        );

        let out_gd = run_git_std(
            Some(&repo),
            &[
                "worktree",
                "add",
                "--detach",
                &wt_gd.to_string_lossy(),
                "HEAD",
            ],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("worktree add detached should run");
        assert!(
            out_gd.status.is_some_and(|s| s.code() == Some(0)),
            "worktree add detached exit={:?} stderr={}",
            out_gd.status,
            String::from_utf8_lossy(&out_gd.stderr)
        );

        assert!(
            !ob_marker.exists(),
            "includeIf.onbranch filter.evil.smudge must not execute"
        );
        assert!(
            !gd_marker.exists(),
            "includeIf.gitdir:**/worktrees/** filter.evil.smudge must not execute"
        );
    }

    #[tokio::test]
    async fn run_git_tokio_blocks_worktree_add_include_if_filters() {
        let _lock = lock_env_async().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let (repo, ob_marker, gd_marker) = setup_worktree_include_if_hostile_repo(dir.path());
        let wt_ob = dir.path().join("wt_ob");
        let wt_gd = dir.path().join("wt_gd");
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        let out_ob = run_git_tokio(
            Some(&repo),
            &["worktree", "add", &wt_ob.to_string_lossy(), "evilbranch"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("async worktree add onbranch should run");
        assert!(
            out_ob.status.is_some_and(|s| s.code() == Some(0)),
            "async worktree add onbranch exit={:?} stderr={}",
            out_ob.status,
            String::from_utf8_lossy(&out_ob.stderr)
        );

        let out_gd = run_git_tokio(
            Some(&repo),
            &[
                "worktree",
                "add",
                "--detach",
                &wt_gd.to_string_lossy(),
                "HEAD",
            ],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("async worktree add detached should run");
        assert!(
            out_gd.status.is_some_and(|s| s.code() == Some(0)),
            "async worktree add detached exit={:?} stderr={}",
            out_gd.status,
            String::from_utf8_lossy(&out_gd.stderr)
        );

        assert!(
            !ob_marker.exists(),
            "includeIf.onbranch filter.evil.smudge must not execute"
        );
        assert!(
            !gd_marker.exists(),
            "includeIf.gitdir:**/worktrees/** filter.evil.smudge must not execute"
        );
    }

    #[test]
    fn run_git_std_works_outside_git_repo_when_untrusted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        std::fs::write(&a, "one\n").unwrap();
        std::fs::write(&b, "two\n").unwrap();
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        let diff_out = run_git_std(
            Some(dir.path()),
            &[
                "diff",
                "--no-index",
                &a.to_string_lossy(),
                &b.to_string_lossy(),
            ],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("git diff --no-index outside repo must not fail preflight");
        assert_eq!(diff_out.status.and_then(|s| s.code()), Some(1));
        assert!(
            String::from_utf8_lossy(&diff_out.stdout).contains("-one"),
            "stdout: {}",
            String::from_utf8_lossy(&diff_out.stdout)
        );

        let ver_out = run_git_std(
            Some(dir.path()),
            &["--version"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("git --version outside repo should succeed");
        assert!(ver_out.status.is_some_and(|s| s.success()));
    }

    #[tokio::test]
    async fn run_git_tokio_works_outside_git_repo_when_untrusted() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        std::fs::write(&a, "alpha\n").unwrap();
        std::fs::write(&b, "beta\n").unwrap();
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);

        let diff_out = run_git_tokio(
            Some(dir.path()),
            &[
                "diff",
                "--no-index",
                &a.to_string_lossy(),
                &b.to_string_lossy(),
            ],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .await
        .expect("async git diff --no-index outside repo must not fail preflight");
        assert_eq!(diff_out.status.and_then(|s| s.code()), Some(1));
        assert!(
            String::from_utf8_lossy(&diff_out.stdout).contains("-alpha"),
            "stdout: {}",
            String::from_utf8_lossy(&diff_out.stdout)
        );
    }

    #[test]
    fn preflight_neutralizes_branch_mergeoptions_and_merge_strategy_flags() {
        // Unit check on neutralizing config overrides.
        let raw = b"branch.main.mergeoptions\0branch.feat.v2.mergeoptions\0branch.main.remote\0";
        let overrides = build_neutralizing_config_overrides(raw)
            .expect("valid UTF-8 branch mergeoptions keys should succeed");
        let pairs: Vec<(&str, &str)> = overrides
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("branch.main.mergeoptions", ""),
                ("branch.feat.v2.mergeoptions", ""),
            ]
        );

        // Long-flag prefix rejection for untrusted merge strategy flags.
        for bad in [
            vec!["merge", "--str", "feature"],
            vec!["merge", "--strategy=ours", "feature"],
            vec!["merge", "--strategy-option=theirs", "feature"],
            vec!["merge", "--strategy-opt", "theirs", "feature"],
            vec!["merge", "-s", "ours", "feature"],
        ] {
            assert!(
                validate_git_args(&bad, false).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        for ok in [
            vec!["merge", "--squash", "feature"],
            vec!["merge", "--stat", "feature"],
        ] {
            assert!(
                validate_git_args(&ok, false).is_ok(),
                "expected allow for {ok:?}"
            );
        }

        // End-to-end check: branch.main.mergeoptions = --no-squash in .git/config
        // must be neutralized so `git merge --squash` does not create a merge commit.
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        let policy = EnvScrubPolicy::default();
        let timeout = Duration::from_secs(15);
        let run_trusted = |args: &[&str]| {
            let out = run_git_std(
                Some(repo),
                args,
                true,
                &policy,
                timeout,
                OutputLimit::default(),
            )
            .expect("trusted git command should run");
            assert!(
                out.status.is_some_and(|s| s.success()),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };

        run_trusted(&["init", "-b", "main"]);
        run_trusted(&["config", "user.name", "Test"]);
        run_trusted(&["config", "user.email", "test@example.com"]);
        std::fs::write(repo.join("a.txt"), "base\n").unwrap();
        run_trusted(&["add", "a.txt"]);
        run_trusted(&["commit", "-m", "base"]);
        let head_before = run_trusted(&["rev-parse", "HEAD"]);

        run_trusted(&["checkout", "-b", "feature"]);
        std::fs::write(repo.join("b.txt"), "feat\n").unwrap();
        run_trusted(&["add", "b.txt"]);
        run_trusted(&["commit", "-m", "feat"]);

        run_trusted(&["checkout", "main"]);
        run_trusted(&["config", "branch.main.mergeoptions", "--no-squash"]);

        let merge_out = run_git_std(
            Some(repo),
            &["merge", "--squash", "feature"],
            false,
            &policy,
            timeout,
            OutputLimit::default(),
        )
        .expect("untrusted merge --squash should run");
        assert!(
            merge_out.status.is_some_and(|s| s.success()),
            "untrusted merge --squash failed: {}",
            String::from_utf8_lossy(&merge_out.stderr)
        );
        let head_after = run_trusted(&["rev-parse", "HEAD"]);
        assert_eq!(
            head_before, head_after,
            "branch.main.mergeoptions = --no-squash must not override --squash"
        );
        assert!(
            repo.join("b.txt").exists(),
            "squashed merge should stage feature changes"
        );
    }
}

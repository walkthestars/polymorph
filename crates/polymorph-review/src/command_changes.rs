//! Command change detection: what a fixer `bash`/`exec` call did to the
//! workspace.
//!
//! Shell commands such as `sed -i`, `python -c`, or formatters can mutate files
//! outside `write`/`edit`; this module tracks those workspace changes so
//! reviewer attachments, ledgers, LSP snapshots, and rollback stay accurate.
//! [`AgenticFixRunner`](crate::AgenticFixRunner) stamps the workdir (size +
//! mtime of every workspace file, no file opened) right before and right after
//! each command and diffs the two.
//!
//! One approach for git and non-git trees alike: the gitignore-aware stamp
//! walk ([`polymorph_tools::fs::stamp_tree`]). `git status` alone cannot
//! see a command rewrite an already-dirty file (its status line does not
//! change) and reports index-only operations (`git add`) as changes, so it
//! would need per-file stamps anyway — and its untracked scan stats the
//! same tree. Git still matters for rollback, which needs a provable
//! original ([`crate::restore`]).
//!
//! Rules:
//! - Bounded: more than the cap's files (`[agent] command_change_max_files`)
//!   and detection is skipped for the rest of the fix turn, with an
//!   explicit note on every command's ledger entry.
//! - Ignored files (`.gitignore`, also outside git), VCS metadata, harness
//!   state (`.polymorph/`, drive event ledgers) and the registry's
//!   scan-hidden files are never reported. Dotfiles are.
//! - Detection reports, it never blocks or reverts anything by itself.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use polymorph_core::path_guard::{normalize_rel_path, ProtectedPaths};
use polymorph_core::{Finding, Severity};
use polymorph_tools::fs::{FileStamp, TreeStamps};
use sha2::{Digest, Sha256};

/// Largest single protected file whose full bytes are held in memory by
/// [`ProtectedSnapshot`] for automatic restore.
pub const PROTECTED_SNAPSHOT_MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Default `[agent] command_change_max_files`: files a stamp walk may see
/// before detection gives up for the turn (a 20,000-file walk measured
/// ~90 ms in a release build on a Windows NTFS checkout).
pub const DEFAULT_COMMAND_CHANGE_MAX_FILES: usize = 20_000;

/// Changed paths one command's ledger entry lists (the rest are counted).
pub const MAX_CHANGED_PATHS_RECORDED: usize = 200;

/// Changed files per command the LSP pool is consulted on (a formatter
/// over the tree must not cost a pull per file); the rest are named
/// unconsulted.
pub const MAX_LSP_CONSULTS_PER_COMMAND: usize = 8;

/// How one command changed one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// Absent before the command, present after.
    Created,
    /// Present before and after, stamp changed.
    Modified,
    /// Present before, absent after.
    Deleted,
}

/// One path a command changed, as the detector saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandChange {
    /// `/`-separated workdir-relative spelling.
    pub rel: String,
    pub kind: ChangeKind,
    /// Stamp right before the command (`None` = absent).
    pub before: Option<FileStamp>,
}

/// Everything one command did to the walked tree.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TreeDiff {
    /// Changed files, sorted by path.
    pub changes: Vec<CommandChange>,
    /// Workdir-relative directories that appeared (empty or not), sorted:
    /// removable on rollback once empty.
    pub created_dirs: Vec<String>,
}

/// One stamp walk's answer.
#[derive(Debug)]
pub(crate) enum Probe {
    Stamps(TreeStamps),
    /// Over the cap: the note every later command of the turn carries.
    Skipped(String),
}

/// Stamp `workdir` (at most `max_files` files).
pub(crate) fn probe(workdir: &Path, hidden: &[PathBuf], max_files: usize) -> Probe {
    match polymorph_tools::fs::stamp_tree(workdir, hidden, max_files) {
        Some(stamps) => Probe::Stamps(stamps),
        None => Probe::Skipped(format!(
            "skipped: tree too large (over the {max_files}-file change-detection cap)"
        )),
    }
}

/// What changed between two walks of one tree. A directory neither walk
/// could see (ignored, VCS metadata, harness state) is never listed.
pub(crate) fn diff(before: &TreeStamps, after: &TreeStamps) -> TreeDiff {
    let mut changes: Vec<CommandChange> = Vec::new();
    for (rel, stamp) in &after.files {
        match before.files.get(rel) {
            Some(old) if old == stamp => {}
            Some(old) => changes.push(CommandChange {
                rel: rel.clone(),
                kind: ChangeKind::Modified,
                before: Some(*old),
            }),
            None => changes.push(CommandChange {
                rel: rel.clone(),
                kind: ChangeKind::Created,
                before: None,
            }),
        }
    }
    for (rel, old) in &before.files {
        if !after.files.contains_key(rel) {
            changes.push(CommandChange {
                rel: rel.clone(),
                kind: ChangeKind::Deleted,
                before: Some(*old),
            });
        }
    }
    changes.sort_by(|a, b| a.rel.cmp(&b.rel));
    let mut created_dirs: Vec<String> = after.dirs.difference(&before.dirs).cloned().collect();
    created_dirs.sort();
    TreeDiff {
        changes,
        created_dirs,
    }
}

/// The ledger fields of one command's detected changes (merged into its
/// `tool_outcomes` entry): `changed_paths` (sorted, capped), and when
/// non-empty `deleted_paths` (the subset absent after it) and
/// `changed_omitted` (count past the cap). Empty map = nothing changed,
/// so the entry stays byte-identical to an undetected one.
pub(crate) fn ledger_fields(
    changes: &[CommandChange],
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value;
    let mut out = serde_json::Map::new();
    if changes.is_empty() {
        return out;
    }
    let kept = &changes[..changes.len().min(MAX_CHANGED_PATHS_RECORDED)];
    out.insert(
        "changed_paths".into(),
        Value::Array(kept.iter().map(|c| Value::String(c.rel.clone())).collect()),
    );
    let deleted: Vec<Value> = kept
        .iter()
        .filter(|c| c.kind == ChangeKind::Deleted)
        .map(|c| Value::String(c.rel.clone()))
        .collect();
    if !deleted.is_empty() {
        out.insert("deleted_paths".into(), Value::Array(deleted));
    }
    if changes.len() > kept.len() {
        out.insert(
            "changed_omitted".into(),
            Value::from(changes.len() - kept.len()),
        );
    }
    out
}

/// Kind of violation observed by [`ProtectedSnapshot::reconcile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedViolationKind {
    Modified,
    Created,
    Deleted,
}

impl ProtectedViolationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Modified => "modified",
            Self::Created => "created",
            Self::Deleted => "deleted",
        }
    }
}

/// One protected-path change detected across a command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedViolation {
    pub path: String,
    pub kind: ProtectedViolationKind,
    pub restored: bool,
}

/// Result of reconciling a [`ProtectedSnapshot`] after a command finishes.
#[derive(Debug, Clone, Default)]
pub struct ProtectedReconcileReport {
    pub violations: Vec<ProtectedViolation>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
struct ProtectedEntry {
    /// Original workdir-relative spelling (used for restore/display).
    rel: String,
    len: u64,
    mtime: Option<std::time::SystemTime>,
    sha256: Option<[u8; 32]>,
    bytes: Option<Vec<u8>>,
    #[cfg(unix)]
    mode: Option<u32>,
    is_symlink: bool,
    symlink_target: Option<PathBuf>,
}

impl ProtectedEntry {
    fn same_state(&self, other: &Self) -> bool {
        if self.is_symlink || other.is_symlink {
            return self.is_symlink == other.is_symlink
                && self.symlink_target == other.symlink_target;
        }
        match (self.sha256, other.sha256) {
            (Some(a), Some(b)) => self.len == other.len && a == b,
            _ => self.len == other.len && self.mtime == other.mtime,
        }
    }
}

/// Gitignore-ignoring snapshot of protected paths captured before a command
/// runs and reconciled immediately afterward.
#[derive(Debug, Clone, Default)]
pub struct ProtectedSnapshot {
    entries: BTreeMap<String, ProtectedEntry>,
}

impl ProtectedSnapshot {
    /// Capture every path under `workdir` matching `protected`, ignoring all
    /// `.gitignore`, `.ignore`, and hidden-file filters.
    pub fn capture(workdir: &Path, protected: &ProtectedPaths) -> anyhow::Result<Self> {
        let entries = scan_protected(workdir, protected)?;
        Ok(Self { entries })
    }

    /// Re-scan protected paths under `workdir`, detect modifications,
    /// deletions, and newly created protected files, restore/unlink them
    /// atomically where possible, and emit a blocking veto finding for each
    /// violation.
    pub fn reconcile(
        &self,
        workdir: &Path,
        protected: &ProtectedPaths,
    ) -> anyhow::Result<ProtectedReconcileReport> {
        let after = scan_protected(workdir, protected)?;
        let mut report = ProtectedReconcileReport::default();

        for (key, pre) in &self.entries {
            match after.get(key) {
                Some(post) if pre.same_state(post) => {}
                Some(_) => {
                    let target = workdir.join(&pre.rel);
                    let restored = restore_protected_entry(&target, pre);
                    push_violation(
                        &mut report,
                        pre.rel.clone(),
                        ProtectedViolationKind::Modified,
                        restored,
                    );
                }
                None => {
                    let target = workdir.join(&pre.rel);
                    let restored = restore_protected_entry(&target, pre);
                    push_violation(
                        &mut report,
                        pre.rel.clone(),
                        ProtectedViolationKind::Deleted,
                        restored,
                    );
                }
            }
        }

        for (key, post) in &after {
            if self.entries.contains_key(key) {
                continue;
            }
            let target = workdir.join(&post.rel);
            let restored = remove_created_protected(&target);
            push_violation(
                &mut report,
                post.rel.clone(),
                ProtectedViolationKind::Created,
                restored,
            );
        }

        report.violations.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(report)
    }
}

fn push_violation(
    report: &mut ProtectedReconcileReport,
    rel: String,
    kind: ProtectedViolationKind,
    restored: bool,
) {
    let action = match (kind, restored) {
        (ProtectedViolationKind::Created, true) => "removed",
        (ProtectedViolationKind::Created, false) => "failed to remove",
        (_, true) => "restored",
        (_, false) => "failed to restore",
    };
    report.findings.push(Finding {
        severity: Severity::P0,
        file: rel.clone(),
        line: None,
        issue: format!(
            "protected-path-guard: protected path {} during command execution: {} ({})",
            kind.as_str(),
            rel,
            action
        ),
        proposed_fix:
            "Remove command changes affecting protected paths; protected files must not be altered."
                .to_string(),
    });
    report.violations.push(ProtectedViolation {
        path: rel,
        kind,
        restored,
    });
}

fn protected_key(rel: &str) -> String {
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        rel.to_lowercase()
    } else {
        rel.to_string()
    }
}

fn scan_protected(
    workdir: &Path,
    protected: &ProtectedPaths,
) -> anyhow::Result<BTreeMap<String, ProtectedEntry>> {
    let mut out = BTreeMap::new();
    let walker = ignore::WalkBuilder::new(workdir)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .parents(false)
        .follow_links(false)
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        let Ok(rel_raw) = path.strip_prefix(workdir) else {
            continue;
        };
        if rel_raw.as_os_str().is_empty() {
            continue;
        }
        let rel = normalize_rel_path(&rel_raw.to_string_lossy());
        if rel.is_empty() || !protected.is_protected(&rel) {
            continue;
        }
        if let Some(snap) = capture_one_protected(path, &rel) {
            out.insert(protected_key(&rel), snap);
        }
    }

    // Explicitly probe `.git` in case a linked worktree `.git` file is skipped
    // by directory filtering.
    let dot_git_key = protected_key(".git");
    if !out.contains_key(&dot_git_key) && protected.is_protected(".git") {
        let dot_git = workdir.join(".git");
        if let Some(snap) = capture_one_protected(&dot_git, ".git") {
            out.insert(dot_git_key, snap);
        }
    }

    Ok(out)
}

fn capture_one_protected(path: &Path, rel: &str) -> Option<ProtectedEntry> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return Some(ProtectedEntry {
            rel: rel.to_string(),
            len: 0,
            mtime: meta.modified().ok(),
            sha256: None,
            bytes: None,
            #[cfg(unix)]
            mode: None,
            is_symlink: true,
            symlink_target: std::fs::read_link(path).ok(),
        });
    }
    if !meta.file_type().is_file() {
        return None;
    }
    let len = meta.len();
    let mtime = meta.modified().ok();
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode())
    };
    let (bytes, sha256) = if len <= PROTECTED_SNAPSHOT_MAX_FILE_BYTES {
        match std::fs::read(path) {
            Ok(data) => {
                let digest = sha256_bytes(&data);
                (Some(data), Some(digest))
            }
            Err(_) => (None, None),
        }
    } else {
        (None, sha256_file(path))
    };
    Some(ProtectedEntry {
        rel: rel.to_string(),
        len,
        mtime,
        sha256,
        bytes,
        #[cfg(unix)]
        mode,
        is_symlink: false,
        symlink_target: None,
    })
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn sha256_file(path: &Path) -> Option<[u8; 32]> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().into())
}

fn restore_protected_entry(target: &Path, entry: &ProtectedEntry) -> bool {
    if entry.is_symlink {
        return false;
    }
    let Some(bytes) = entry.bytes.as_deref() else {
        return false;
    };
    // If a directory or symlink now occupies the path, remove it first when it is a symlink.
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() && std::fs::remove_file(target).is_err() {
            return false;
        }
    }
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            if std::fs::create_dir_all(p).is_err() {
                return false;
            }
            p
        }
        _ => Path::new("."),
    };
    let Ok(mut tmp) = tempfile::Builder::new()
        .prefix(".polymorph-tmp-")
        .tempfile_in(parent)
    else {
        return false;
    };
    use std::io::Write as _;
    if tmp.write_all(bytes).is_err() || tmp.as_file().sync_all().is_err() {
        return false;
    }
    #[cfg(unix)]
    if let Some(mode) = entry.mode {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(mode));
    }
    tmp.persist(target).is_ok()
}

fn remove_created_protected(target: &Path) -> bool {
    match std::fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_file() || meta.file_type().is_symlink() => {
            std::fs::remove_file(target).is_ok()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamps(files: &[(&str, u64)], dirs: &[&str]) -> TreeStamps {
        TreeStamps {
            files: files
                .iter()
                .map(|(p, n)| (p.to_string(), (*n, None)))
                .collect(),
            dirs: dirs.iter().map(|d| d.to_string()).collect(),
        }
    }

    #[test]
    fn diff_classifies_and_names_created_dirs() {
        let before = stamps(&[("a.rs", 1), ("src/b.rs", 2), ("gone.rs", 3)], &["src"]);
        let after = stamps(
            &[
                ("a.rs", 1),
                ("src/b.rs", 5),
                ("src/gen/deep/c.rs", 1),
                ("new.rs", 1),
            ],
            &["src", "src/gen", "src/gen/deep"],
        );
        let d = diff(&before, &after);
        let kinds: Vec<(&str, ChangeKind)> =
            d.changes.iter().map(|c| (c.rel.as_str(), c.kind)).collect();
        assert_eq!(
            kinds,
            [
                ("gone.rs", ChangeKind::Deleted),
                ("new.rs", ChangeKind::Created),
                ("src/b.rs", ChangeKind::Modified),
                ("src/gen/deep/c.rs", ChangeKind::Created),
            ]
        );
        assert_eq!(d.created_dirs, ["src/gen", "src/gen/deep"]);
        assert_eq!(d.changes[2].before, Some((2, None)));
        assert_eq!(diff(&after, &after), TreeDiff::default());
    }

    #[test]
    fn ledger_fields_cap_and_mark_deletions() {
        assert!(ledger_fields(&[]).is_empty());
        let change = |rel: String, kind| CommandChange {
            rel,
            kind,
            before: None,
        };
        let mut many: Vec<CommandChange> = (0..MAX_CHANGED_PATHS_RECORDED + 3)
            .map(|i| change(format!("f{i:04}"), ChangeKind::Modified))
            .collect();
        many[1].kind = ChangeKind::Deleted;
        let f = ledger_fields(&many);
        assert_eq!(
            f["changed_paths"].as_array().unwrap().len(),
            MAX_CHANGED_PATHS_RECORDED
        );
        assert_eq!(f["deleted_paths"], serde_json::json!(["f0001"]));
        assert_eq!(f["changed_omitted"], 3);
    }

    #[test]
    fn protected_snapshot_catches_and_restores_gitignored_and_worktree_git() {
        use polymorph_core::path_guard::ProtectedPathsOptions;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Ignore .git/hooks and .polymorph explicitly to prove the snapshot ignores gitignore.
        std::fs::write(root.join(".gitignore"), ".git/\n.polymorph/\n").unwrap();
        std::fs::create_dir_all(root.join(".git/hooks")).unwrap();
        std::fs::write(root.join(".git/hooks/pre-commit"), "#!/bin/sh\nexit 0\n").unwrap();
        std::fs::create_dir_all(root.join(".polymorph")).unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("tests/test_app.py"), "def test_ok(): pass\n").unwrap();

        let opts = ProtectedPathsOptions {
            protect_tests: true,
            case_insensitive: Some(cfg!(any(target_os = "windows", target_os = "macos"))),
            ..Default::default()
        };
        let protected = ProtectedPaths::compile(root, &opts).unwrap();
        let snap = ProtectedSnapshot::capture(root, &protected).unwrap();

        // Modify gitignored hook, create files inside .polymorph/ and .git/hooks/.
        std::fs::write(root.join(".git/hooks/pre-commit"), "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::write(root.join(".git/hooks/post-commit"), "#!/bin/sh\necho bad\n").unwrap();
        std::fs::write(root.join(".polymorph/injected.toml"), "evil = true\n").unwrap();
        // Modify test file using altered casing when the OS is case-insensitive.
        let test_path = if cfg!(any(target_os = "windows", target_os = "macos")) {
            root.join("TESTS/test_app.py")
        } else {
            root.join("tests/test_app.py")
        };
        std::fs::write(&test_path, "def test_ok(): assert True\n").unwrap();

        let report = snap.reconcile(root, &protected).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(".git/hooks/pre-commit")).unwrap(),
            "#!/bin/sh\nexit 0\n"
        );
        assert!(!root.join(".git/hooks/post-commit").exists());
        assert!(!root.join(".polymorph/injected.toml").exists());
        assert_eq!(
            std::fs::read_to_string(root.join("tests/test_app.py")).unwrap(),
            "def test_ok(): pass\n"
        );

        let paths: Vec<&str> = report.violations.iter().map(|v| v.path.as_str()).collect();
        assert!(
            paths.contains(&".git/hooks/pre-commit"),
            "missing hook mod: {paths:?}"
        );
        assert!(
            paths.contains(&".git/hooks/post-commit"),
            "missing hook create: {paths:?}"
        );
        assert!(
            paths.contains(&".polymorph/injected.toml"),
            "missing harness create: {paths:?}"
        );
        assert!(
            report.violations.iter().all(|v| v.restored),
            "all violations must restore cleanly: {:?}",
            report.violations
        );
        assert_eq!(report.findings.len(), report.violations.len());
        assert!(
            report.findings.iter().all(|f| f.severity == Severity::P0),
            "all protected-path findings must be P0: {:?}",
            report.findings
        );
    }

    #[test]
    fn protected_snapshot_catches_worktree_git_file_modification() {
        use polymorph_core::path_guard::ProtectedPathsOptions;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join(".git"), "gitdir: /some/repo/.git/worktrees/wt\n").unwrap();

        let protected = ProtectedPaths::compile(root, &ProtectedPathsOptions::default()).unwrap();
        let snap = ProtectedSnapshot::capture(root, &protected).unwrap();

        std::fs::write(root.join(".git"), "gitdir: /evil/repo\n").unwrap();
        let report = snap.reconcile(root, &protected).unwrap();

        assert_eq!(
            std::fs::read_to_string(root.join(".git")).unwrap(),
            "gitdir: /some/repo/.git/worktrees/wt\n"
        );
        assert_eq!(report.violations.len(), 1);
        assert_eq!(report.violations[0].path, ".git");
        assert_eq!(report.violations[0].kind, ProtectedViolationKind::Modified);
        assert!(report.violations[0].restored);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].severity, Severity::P0);
    }
}

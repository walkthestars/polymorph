//! Drive restore ledger: a failed in-place drive leaves the tree as it found it.
//!
//! `review drive` runs [`WorkdirSpec::InPlace`](polymorph_delegate::WorkdirSpec) by default;
//! snapshots ensure halted attempts never leave partial edits in the working tree. The ledger
//! records, on the FIRST `write`/`edit` of each path in the drive, the file's exact original bytes
//! (or that it did not exist), and fingerprints the drive's own writes. On a non-passing outcome
//! [`RestoreLedger::rollback`] puts every original back (deleting files and now-empty directories
//! the drive created), most recent first, after copying the drive's version into
//! `.polymorph/attempts/<stamp>/` so nothing is lost.
//!
//! Safety rules, in order:
//! - A file whose bytes differ from the drive's last recorded state (a human
//!   or another session edited it since) is a CONFLICT: never overwritten,
//!   reported.
//! - Only paths the fixer's `write`/`edit` calls named, or that harness
//!   change detection saw a fixer `bash`/`exec` command change
//!   ([`crate::command_changes`]), are touched — and a command-changed file
//!   only where its drive-start original is provable:
//! - in a git repo, a path `git status` did not list at drive start was
//!   clean, so its original is the drive-start `HEAD` blob in the form
//!   whose length is the file's drive-start size (the stored blob, or
//!   pure-Rust LF-to-CRLF expansion when the file is clean text under
//!   `autocrlf`), or — for
//!   a file the command created, absent from that `HEAD` — absence: it
//!   is deleted only while untracked and not ignored;
//! - outside git, only absence is provable: a file a command created
//!   that the drive-start stamp walk did not see is deleted.
//!
//! Everything else a command changed (dirty at drive start, modified
//! outside git, past the caps) is reported NOT RESTORABLE with the
//! reason. Files a verify command or an undetected change created are
//! never deleted; the guard reports them from `git status` instead.
//! - Files over the per-file or drive-wide byte cap get no snapshot and are
//!   reported NOT RESTORABLE (left as the drive wrote them). Binary files are
//!   restored byte-exactly like text (CRLF, BOM and encoding included).

use std::collections::{BTreeSet, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use polymorph_core::env_scrub::EnvScrubPolicy;
use polymorph_core::git_safe::{git_std_command, run_git_std};
use polymorph_core::proc_tree::{run_std_with_timeout, OutputLimit, TreeOutput};
use polymorph_core::repo_lock::{ensure_private_dir, open_private_file, set_private_file_perms};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::command_changes::{ChangeKind, TreeDiff};

/// Relative path under a workspace root storing persistent crash-recovery journals.
pub const ACTIVE_ROLLBACK_REL_DIR: &str = ".polymorph/active-rollback";

/// Largest single original the ledger keeps (bigger files are reported
/// not restorable).
pub const RESTORE_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Drive-wide bound on kept originals (past it, newly touched files are
/// reported not restorable — memory stays bounded on runaway drives).
pub const RESTORE_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Per-file cap for archiving rolled-back attempts under `.polymorph/attempts/`.
pub const ATTEMPTS_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Per-run cap for archiving rolled-back attempts under `.polymorph/attempts/`.
pub const ATTEMPTS_MAX_RUN_BYTES: u64 = 64 * 1024 * 1024;

/// Files at or below this size include a SHA-256 content digest in [`FileStamp`].
pub const STAMP_SHA256_MAX_BYTES: u64 = 1_048_576;

/// Command-changed files per drive the ledger tracks for restore (each
/// may cost a few `git` calls at rollback); past it they are reported
/// not restorable.
pub const RESTORE_MAX_COMMAND_FILES: usize = 200;

/// Archive of rolled-back attempts, under the harness dir that fixer scans
/// never surface (`polymorph_tools::fs::HARNESS_DIR`).
pub const ATTEMPTS_DIR: &str = "attempts";

const JOURNAL_SCHEMA_VERSION: u32 = 1;
const JOURNAL_MANIFEST_FILE: &str = "manifest.json";
const JOURNAL_BLOBS_DIR: &str = "blobs";
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// What a non-passing in-place drive does with its edits (`--on-fail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFail {
    /// Restore every file the drive's `write`/`edit` calls changed.
    Rollback,
    /// Leave the tree as the drive left it (the pre-#8 behavior).
    Keep,
}

impl OnFail {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "rollback" => Some(Self::Rollback),
            "keep" => Some(Self::Keep),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rollback => "rollback",
            Self::Keep => "keep",
        }
    }
}

/// File identity upgraded with a SHA-256 content digest for files at or below
/// [`STAMP_SHA256_MAX_BYTES`], falling back to `(len, mtime_nanos)` for larger
/// files so same-second same-length edits are detected accurately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    pub len: u64,
    pub mtime_nanos: Option<u128>,
    pub sha256: Option<String>,
}

impl FileStamp {
    /// Capture a [`FileStamp`] for the file at `path`.
    pub fn of_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let len = meta.len();
        let mtime_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());
        let sha256 = if len <= STAMP_SHA256_MAX_BYTES {
            std::fs::read(path).ok().map(|b| sha256_hex(&b))
        } else {
            None
        };
        Some(Self {
            len,
            mtime_nanos,
            sha256,
        })
    }

    /// Capture a [`FileStamp`] from in-memory bytes.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len() as u64,
            mtime_nanos: None,
            sha256: Some(sha256_hex(bytes)),
        }
    }

    fn from_raw(raw: polymorph_tools::fs::FileStamp) -> Self {
        let mtime_nanos = raw
            .1
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());
        Self {
            len: raw.0,
            mtime_nanos,
            sha256: None,
        }
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_bytes(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_file_hex(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// Content identity used for conflict detection.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Fingerprint {
    Absent,
    Hashed { len: u64, sha256: String },
    Meta { len: u64, mtime_nanos: Option<u128> },
}

fn fingerprint_bytes(bytes: &[u8]) -> Fingerprint {
    Fingerprint::Hashed {
        len: bytes.len() as u64,
        sha256: sha256_hex(bytes),
    }
}

/// Current identity of `path`; a directory (or any non-file) is an error.
fn fingerprint(path: &Path) -> std::io::Result<Fingerprint> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Fingerprint::Absent),
        Err(e) => return Err(e),
    };
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let len = meta.len();
    if len <= STAMP_SHA256_MAX_BYTES {
        let bytes = std::fs::read(path)?;
        return Ok(fingerprint_bytes(&bytes));
    }
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos());
    Ok(Fingerprint::Meta { len, mtime_nanos })
}

fn fingerprints_match(a: &Fingerprint, b: &Fingerprint, path: &Path) -> bool {
    if a == b {
        return true;
    }
    match (a, b) {
        (
            Fingerprint::Hashed {
                len: la,
                sha256: ha,
            },
            Fingerprint::Meta { len: lb, .. },
        )
        | (
            Fingerprint::Meta { len: lb, .. },
            Fingerprint::Hashed {
                len: la,
                sha256: ha,
            },
        ) if la == lb => sha256_file_hex(path).is_ok_and(|disk_hex| disk_hex == *ha),
        _ => false,
    }
}

/// Metadata + optional SHA-256 identity of an unsnapshotted path.
type Stamp = Option<FileStamp>;

fn stamp(path: &Path) -> Stamp {
    FileStamp::of_path(path)
}

fn stamps_equal(before: &Stamp, after: &Stamp) -> bool {
    match (before, after) {
        (None, None) => true,
        (Some(a), Some(b)) => match (&a.sha256, &b.sha256) {
            (Some(ha), Some(hb)) => a.len == b.len && ha == hb,
            _ => a.len == b.len && a.mtime_nanos == b.mtime_nanos,
        },
        _ => false,
    }
}

/// Summary descriptor for one unrecovered persistent rollback journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveRollbackJournal {
    pub run_id: String,
    pub dir: PathBuf,
    pub manifest_path: PathBuf,
    pub entry_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalManifest {
    schema_version: u32,
    run_id: String,
    created_at_unix_secs: u64,
    pre_drive_tracked: Vec<String>,
    entries: Vec<JournalEntry>,
    #[serde(default)]
    command_dirs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum JournalEntrySource {
    #[default]
    Tool,
    Command,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalEntry {
    rel_path: String,
    key: String,
    existed: bool,
    backup_blob: Option<String>,
    original_sha256: Option<String>,
    #[serde(default)]
    created_dirs: Vec<String>,
    #[serde(default)]
    source: JournalEntrySource,
    #[serde(default)]
    git_spec: Option<String>,
    #[serde(default)]
    before_len: Option<u64>,
}

fn active_rollback_root(workdir: &Path) -> PathBuf {
    workdir
        .join(polymorph_tools::fs::HARNESS_DIR)
        .join("active-rollback")
}

fn is_valid_journal_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 128
        && token != "."
        && token != ".."
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn write_file_atomic(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            if private {
                ensure_private_dir(p)?;
            } else {
                std::fs::create_dir_all(p)?;
            }
            p
        }
        _ => Path::new("."),
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(".polymorph-tmp-")
        .tempfile_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    if private {
        set_private_file_perms(tmp.path())?;
    }
    tmp.persist(path).map_err(|e| e.error)?;
    if private {
        set_private_file_perms(path)?;
    }
    Ok(())
}

fn ensure_journal_dirs(run_dir: &Path) -> std::io::Result<()> {
    if let Some(root_dir) = run_dir.parent() {
        ensure_private_dir(root_dir)?;
        let ignore = root_dir.join(".gitignore");
        if !ignore.exists() {
            let _ = write_file_atomic(&ignore, b"*\n", true);
        }
    }
    ensure_private_dir(run_dir)?;
    ensure_private_dir(&run_dir.join(JOURNAL_BLOBS_DIR))?;
    Ok(())
}

fn persist_journal_blob(run_dir: &Path, blob_name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    if !is_valid_journal_token(blob_name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid journal blob name",
        ));
    }
    ensure_journal_dirs(run_dir)?;
    let blob_path = run_dir.join(JOURNAL_BLOBS_DIR).join(blob_name);
    let mut file = open_private_file(&blob_path, true, true, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    set_private_file_perms(&blob_path)?;
    Ok(())
}

fn persist_journal_manifest(run_dir: &Path, manifest: &JournalManifest) -> std::io::Result<()> {
    ensure_journal_dirs(run_dir)?;
    let encoded = serde_json::to_vec_pretty(manifest).map_err(std::io::Error::other)?;
    let manifest_path = run_dir.join(JOURNAL_MANIFEST_FILE);
    write_file_atomic(&manifest_path, &encoded, true)?;
    Ok(())
}

fn cleanup_empty_active_rollback_root(workdir: &Path) {
    let root = active_rollback_root(workdir);
    if !root.is_dir() {
        return;
    }
    let has_dirs = std::fs::read_dir(&root)
        .ok()
        .map(|rd| rd.flatten().any(|e| e.path().is_dir()))
        .unwrap_or(false);
    if !has_dirs {
        let _ = std::fs::remove_file(root.join(".gitignore"));
        let _ = std::fs::remove_dir(&root);
    }
}

fn remove_journal_dir(workdir: &Path, run_dir: &Path) {
    if run_dir.exists() {
        let _ = std::fs::remove_dir_all(run_dir);
    }
    cleanup_empty_active_rollback_root(workdir);
}

/// List all unrecovered persistent rollback journals under `workdir`.
pub fn list_active_journals(workdir: &Path) -> anyhow::Result<Vec<ActiveRollbackJournal>> {
    let root = active_rollback_root(workdir);
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&root)? {
        let entry = entry?;
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let manifest_path = dir.join(JOURNAL_MANIFEST_FILE);
        if !manifest_path.is_file() {
            continue;
        }
        let run_id = entry.file_name().to_string_lossy().into_owned();
        if !is_valid_journal_token(&run_id) {
            continue;
        }
        let entry_count = std::fs::read(&manifest_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<JournalManifest>(&bytes).ok())
            .map(|m| m.entries.len())
            .unwrap_or(0);
        out.push(ActiveRollbackJournal {
            run_id,
            dir,
            manifest_path,
            entry_count,
        });
    }
    out.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    Ok(out)
}

/// Return `true` when at least one unrecovered rollback journal exists under `workdir`.
pub fn has_active_journal(workdir: &Path) -> anyhow::Result<bool> {
    Ok(!list_active_journals(workdir)?.is_empty())
}

/// Recover the specified rollback journal (or all active journals when `run_id`
/// is `None`), restoring modified originals atomically, unstaging and deleting
/// drive-created files (even if staged via `git add`), and removing each
/// recovered journal directory.
pub fn recover_journal(workdir: &Path, run_id: Option<&str>) -> anyhow::Result<RollbackReport> {
    if let Some(id) = run_id {
        if !is_valid_journal_token(id) {
            anyhow::bail!("invalid rollback run_id: {id}");
        }
    }
    let mut journals = list_active_journals(workdir)?;
    if let Some(id) = run_id {
        journals.retain(|j| j.run_id == id);
        if journals.is_empty() {
            anyhow::bail!("active rollback journal not found for run_id: {id}");
        }
    }

    let mut loaded: Vec<(ActiveRollbackJournal, JournalManifest)> = Vec::new();
    for j in journals {
        let bytes = std::fs::read(&j.manifest_path)?;
        let manifest: JournalManifest = serde_json::from_slice(&bytes).map_err(|e| {
            anyhow::anyhow!(
                "invalid rollback manifest {}: {e}",
                j.manifest_path.display()
            )
        })?;
        loaded.push((j, manifest));
    }
    loaded.sort_by(|a, b| {
        a.1.created_at_unix_secs
            .cmp(&b.1.created_at_unix_secs)
            .then_with(|| a.0.run_id.cmp(&b.0.run_id))
    });

    let mut report = RollbackReport::default();
    for (journal, manifest) in loaded.into_iter().rev() {
        let failed_before = report.failed.len();
        let pre_tracked: HashSet<String> =
            manifest.pre_drive_tracked.iter().map(|p| fold(p)).collect();

        for entry in manifest.entries.iter().rev() {
            let target = workdir.join(&entry.rel_path);
            if !entry.existed {
                if !pre_tracked.contains(&fold(&entry.rel_path)) {
                    if let Err(err) = unstage_if_tracked(workdir, &entry.rel_path) {
                        report.failed.push((entry.rel_path.clone(), err));
                        continue;
                    }
                }
                match std::fs::remove_file(&target) {
                    Ok(()) => report.removed.push(entry.rel_path.clone()),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        report
                            .failed
                            .push((entry.rel_path.clone(), format!("cannot delete: {e}")));
                        continue;
                    }
                }
                let mut created_dirs: Vec<PathBuf> =
                    entry.created_dirs.iter().map(|d| workdir.join(d)).collect();
                created_dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
                for dir in created_dirs {
                    if std::fs::remove_dir(&dir).is_ok() {
                        report.removed_dirs.push(rel_shown(workdir, &dir));
                    }
                }
            } else if let Some(blob_name) = entry.backup_blob.as_deref() {
                if !is_valid_journal_token(blob_name) {
                    report
                        .failed
                        .push((entry.rel_path.clone(), "invalid journal blob name".into()));
                    continue;
                }
                let blob_path = journal.dir.join(JOURNAL_BLOBS_DIR).join(blob_name);
                let bytes = match std::fs::read(&blob_path) {
                    Ok(b) => b,
                    Err(e) => {
                        report.failed.push((
                            entry.rel_path.clone(),
                            format!("cannot read backup blob {blob_name}: {e}"),
                        ));
                        continue;
                    }
                };
                if let Some(expected_sha) = entry.original_sha256.as_deref() {
                    let actual_sha = sha256_hex(&bytes);
                    if actual_sha != expected_sha {
                        report.failed.push((
                            entry.rel_path.clone(),
                            format!("backup blob checksum mismatch for {blob_name}"),
                        ));
                        continue;
                    }
                }
                match write_file_atomic(&target, &bytes, false) {
                    Ok(()) => report.restored.push(entry.rel_path.clone()),
                    Err(e) => report
                        .failed
                        .push((entry.rel_path.clone(), format!("cannot restore: {e}"))),
                }
            } else if let Some(spec) = entry.git_spec.as_deref() {
                match fetch_git_original(
                    workdir,
                    Some(spec),
                    false,
                    entry.before_len,
                    RESTORE_MAX_FILE_BYTES,
                ) {
                    Ok(Some(bytes)) => match write_file_atomic(&target, &bytes, false) {
                        Ok(()) => report.restored.push(entry.rel_path.clone()),
                        Err(e) => report
                            .failed
                            .push((entry.rel_path.clone(), format!("cannot restore: {e}"))),
                    },
                    Ok(None) => {}
                    Err(reason) => report.unrestorable.push((entry.rel_path.clone(), reason)),
                }
            } else {
                report.unrestorable.push((
                    entry.rel_path.clone(),
                    "journal entry has no backup blob".into(),
                ));
            }
        }

        let mut dirs: Vec<PathBuf> = manifest
            .command_dirs
            .iter()
            .map(|d| workdir.join(d))
            .collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for dir in dirs {
            if std::fs::remove_dir(&dir).is_ok() {
                report.removed_dirs.push(rel_shown(workdir, &dir));
            }
        }

        if report.failed.len() == failed_before {
            remove_journal_dir(workdir, &journal.dir);
        }
    }

    Ok(report)
}

/// Remove the specified rollback journal (or all active journals when `run_id`
/// is `None`) without modifying worktree files. Returns the number of journals
/// discarded.
pub fn discard_journal(workdir: &Path, run_id: Option<&str>) -> anyhow::Result<usize> {
    if let Some(id) = run_id {
        if !is_valid_journal_token(id) {
            anyhow::bail!("invalid rollback run_id: {id}");
        }
    }
    let mut journals = list_active_journals(workdir)?;
    if let Some(id) = run_id {
        journals.retain(|j| j.run_id == id);
        if journals.is_empty() {
            anyhow::bail!("active rollback journal not found for run_id: {id}");
        }
    }
    let count = journals.len();
    for j in journals {
        if j.dir.exists() {
            std::fs::remove_dir_all(&j.dir)?;
        }
    }
    cleanup_empty_active_rollback_root(workdir);
    Ok(count)
}

/// What the path held before the drive first touched it.
#[derive(Debug)]
enum Original {
    Absent,
    Bytes(Vec<u8>),
    /// Changed by a fixer command, clean in git at drive start: the
    /// original is the drive-start `HEAD` blob (`spec` = `<commit>:<path>`;
    /// `None` = unborn branch), fetched at rollback — or absence when that
    /// commit has no such path and the command created the file.
    GitStart {
        spec: Option<String>,
        /// Root-relative spelling (pathspec for the tracked/ignored checks).
        rel: String,
        created: bool,
        /// Size right before the first command changed it (the drive-start
        /// size: nothing tracked it earlier). A clean file's bytes need not
        /// match checkout CRLF normalization (under `autocrlf` an LF file is clean),
        /// so the blob form whose length matches is the proven original.
        before_len: Option<u64>,
    },
    /// No snapshot (cap, not a regular file, unreadable): the reason, and
    /// the metadata stamp that tells whether the drive changed it at all.
    Unrestorable {
        reason: String,
        before: Stamp,
    },
}

#[derive(Debug)]
struct Entry {
    path: PathBuf,
    key: String,
    shown: String,
    original: Original,
    /// Ancestors the drive's write will create (deepest first) — removed
    /// on rollback only while empty.
    created_dirs: Vec<PathBuf>,
    /// The drive's last recorded state of the file (`None` = never
    /// recorded, i.e. no mutation call finished for it).
    last_write: Option<Fingerprint>,
    /// A `write`/`edit` naming it started and has not been recorded yet:
    /// an abort there (Ctrl-C during the LSP post-write await) left the
    /// drive's bytes on disk unrecorded, so rollback adopts them first.
    in_flight: bool,
}

#[derive(Debug, Default)]
struct State {
    entries: Vec<Entry>,
    stored: u64,
    archived_bytes: u64,
    /// What the tree held when the guard armed (command-change originals).
    start: Option<DriveStart>,
    /// Pre-drive `git ls-files` snapshot (case-folded on Windows).
    pre_drive_tracked: Option<HashSet<String>>,
    /// Restorable command-changed entries so far.
    command_files: usize,
    /// Directories fixer commands created (removed on rollback, deepest
    /// first, only while empty).
    command_dirs: Vec<PathBuf>,
    /// Persistent journal manifest (lazily created on first mutation).
    journal: Option<JournalManifest>,
    journal_blob_seq: u64,
}

/// Drive-start facts command-changed originals are proven from.
#[derive(Debug)]
enum DriveStart {
    /// Root inside a git work tree: the root's repo-relative prefix, the
    /// commit checked out (`None` = unborn), and every path `git status`
    /// listed (modified, staged, deleted, untracked; repo-relative,
    /// [`fold`]ed).
    Git {
        prefix: String,
        head: Option<String>,
        dirty: std::collections::HashSet<String>,
    },
    /// A work tree whose `git status` failed: nothing is provable.
    GitUnknown,
    /// Not a repo: the root-relative ([`fold`]ed) workspace files that
    /// existed (`None` = over the stamp-walk cap).
    Tree(Option<std::collections::HashSet<String>>),
}

/// Drive-level restore ledger. Shared (`Arc`) between the fixer runner, which records, and the CLI
/// guard, which rolls back.
#[derive(Debug)]
pub struct RestoreLedger {
    root: PathBuf,
    run_id: String,
    journal_dir: PathBuf,
    archive: Option<PathBuf>,
    max_file: u64,
    max_total: u64,
    /// Stamp-walk cap of the non-git drive-start capture (`0` = command
    /// change detection off: nothing captured).
    change_cap: usize,
    state: Mutex<State>,
}

impl RestoreLedger {
    /// Ledger for an in-place drive rooted at `root`, archiving rolled-back
    /// files under `root/.polymorph/attempts/<unix-secs>-<pid>-<n>/` (`n`
    /// counts drives in this process).
    pub fn new(root: PathBuf) -> Self {
        static DRIVES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let stamp = format!(
            "{}-{}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            std::process::id(),
            DRIVES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let archive = root
            .join(polymorph_tools::fs::HARNESS_DIR)
            .join(ATTEMPTS_DIR)
            .join(&stamp);
        let mut ledger = Self::with_limits(
            root,
            Some(archive),
            RESTORE_MAX_FILE_BYTES,
            RESTORE_MAX_TOTAL_BYTES,
        );
        ledger.run_id = stamp.clone();
        ledger.journal_dir = active_rollback_root(&ledger.root).join(stamp);
        ledger
    }

    /// Explicit archive dir (`None` = no archive) and caps (tests).
    pub fn with_limits(
        root: PathBuf,
        archive: Option<PathBuf>,
        max_file: u64,
        max_total: u64,
    ) -> Self {
        static LIMIT_DRIVES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let run_id = format!(
            "{}-{}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            std::process::id(),
            LIMIT_DRIVES.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let journal_dir = active_rollback_root(&root).join(&run_id);
        Self {
            root,
            run_id,
            journal_dir,
            archive,
            max_file,
            max_total,
            change_cap: crate::command_changes::DEFAULT_COMMAND_CHANGE_MAX_FILES,
            state: Mutex::new(State::default()),
        }
    }

    /// Unique run identifier of this ledger's persistent rollback journal.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Remove this ledger's active rollback journal directory after a clean pass.
    pub fn cleanup_journal(&self) {
        self.lock().journal = None;
        remove_journal_dir(&self.root, &self.journal_dir);
    }

    fn ensure_pre_drive_tracked(&self, state: &mut State) -> HashSet<String> {
        if let Some(existing) = &state.pre_drive_tracked {
            return existing.clone();
        }
        let tracked = capture_git_ls_files(&self.root);
        let set: HashSet<String> = tracked.into_iter().map(|p| fold(&p)).collect();
        state.pre_drive_tracked = Some(set.clone());
        set
    }

    fn ensure_journal_manifest<'a>(&self, state: &'a mut State) -> &'a mut JournalManifest {
        if state.journal.is_none() {
            let tracked = if let Some(existing) = &state.pre_drive_tracked {
                let mut v: Vec<String> = existing.iter().cloned().collect();
                v.sort();
                v
            } else {
                let mut v = capture_git_ls_files(&self.root);
                v.sort();
                let set: HashSet<String> = v.iter().map(|p| fold(p)).collect();
                state.pre_drive_tracked = Some(set);
                v
            };
            let created_at_unix_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            state.journal = Some(JournalManifest {
                schema_version: JOURNAL_SCHEMA_VERSION,
                run_id: self.run_id.clone(),
                created_at_unix_secs,
                pre_drive_tracked: tracked,
                entries: Vec::new(),
                command_dirs: Vec::new(),
            });
        }
        state.journal.as_mut().expect("journal initialized")
    }

    /// Record the exact pre-edit bytes of a contained file immediately before
    /// `str_replace` writes to disk, persisting the original bytes to the
    /// active rollback journal before returning `Ok(())`.
    pub fn snapshot_pre_edit(&self, canonical_path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        let path = strip_verbatim(canonical_path);
        let key = path_key(&path);
        let mut state = self.lock();
        if let Some(entry) = state.entries.iter_mut().find(|e| e.key == key) {
            entry.in_flight = true;
            return Ok(());
        }
        let len = bytes.len() as u64;
        let original = if len > self.max_file {
            Original::Unrestorable {
                reason: format!("{len} bytes, over the {}-byte per-file cap", self.max_file),
                before: stamp(&path),
            }
        } else if state.stored + len > self.max_total {
            Original::Unrestorable {
                reason: format!(
                    "drive-wide snapshot budget ({} bytes) exhausted",
                    self.max_total
                ),
                before: stamp(&path),
            }
        } else {
            state.stored += len;
            Original::Bytes(bytes.to_vec())
        };
        let shown = self.shown(&path);
        let entry = Entry {
            path,
            key,
            shown,
            original,
            created_dirs: Vec::new(),
            last_write: None,
            in_flight: true,
        };
        self.persist_entry_to_journal_checked(&mut state, &entry, JournalEntrySource::Tool)
            .map_err(|err| anyhow::anyhow!("failed to persist rollback journal: {err}"))?;
        state.entries.push(entry);
        Ok(())
    }

    /// Wire this ledger as `registry`'s synchronous `str_replace` pre-edit
    /// snapshot hook so original bytes are durably journaled before every
    /// `str_replace` write lands.
    pub fn attach_to_registry(self: &Arc<Self>, registry: &mut polymorph_tools::Registry) {
        let ledger = Arc::clone(self);
        registry.set_pre_edit_snapshot(Arc::new(move |path: &Path, bytes: &[u8]| {
            ledger.snapshot_pre_edit(path, bytes)
        }));
    }

    fn persist_entry_to_journal(
        &self,
        state: &mut State,
        entry: &Entry,
        source: JournalEntrySource,
    ) {
        if let Err(err) = self.persist_entry_to_journal_checked(state, entry, source) {
            tracing::warn!("failed to persist rollback journal entry: {err}");
        }
    }

    fn persist_entry_to_journal_checked(
        &self,
        state: &mut State,
        entry: &Entry,
        source: JournalEntrySource,
    ) -> std::io::Result<()> {
        let (existed, blob_bytes, original_sha256, git_spec, before_len) = match &entry.original {
            Original::Absent => (false, None, None, None, None),
            Original::Bytes(bytes) => (
                true,
                Some(bytes.clone()),
                Some(sha256_hex(bytes)),
                None,
                None,
            ),
            Original::GitStart {
                spec,
                created,
                before_len,
                ..
            } => {
                if *created {
                    (false, None, None, None, *before_len)
                } else {
                    (true, None, None, spec.clone(), *before_len)
                }
            }
            Original::Unrestorable { .. } => return Ok(()),
        };

        let mut backup_blob = None;
        if let Some(bytes) = blob_bytes {
            state.journal_blob_seq += 1;
            let blob_name = format!("blob-{:06}.bin", state.journal_blob_seq);
            persist_journal_blob(&self.journal_dir, &blob_name, &bytes)?;
            backup_blob = Some(blob_name);
        }

        let created_dirs: Vec<String> = entry.created_dirs.iter().map(|d| self.shown(d)).collect();
        let rel_path = entry.shown.clone();
        let key = entry.key.clone();
        let manifest = self.ensure_journal_manifest(state);
        if !manifest.entries.iter().any(|e| e.key == key) {
            manifest.entries.push(JournalEntry {
                rel_path,
                key,
                existed,
                backup_blob,
                original_sha256,
                created_dirs,
                source,
                git_spec,
                before_len,
            });
            persist_journal_manifest(&self.journal_dir, manifest)?;
        }
        Ok(())
    }

    /// The fixer's `[agent] command_change_max_files` (`0` = detection off,
    /// so [`Self::capture_start`] captures nothing).
    pub fn with_command_change_cap(mut self, cap: usize) -> Self {
        self.change_cap = cap;
        self
    }

    /// Record the drive-start facts command-changed originals are proven
    /// from (git: `HEAD` + `git status`; otherwise a stamp walk). Called
    /// when the guard arms, before the drive's first mutation; later calls
    /// are no-ops.
    pub fn capture_start(&self) {
        let mut state = self.lock();
        if state.pre_drive_tracked.is_none() {
            let tracked: HashSet<String> = capture_git_ls_files(&self.root)
                .into_iter()
                .map(|p| fold(&p))
                .collect();
            state.pre_drive_tracked = Some(tracked);
        }
        if self.change_cap == 0 || state.start.is_some() {
            return;
        }
        drop(state);
        let start = capture_drive_start(&self.root, self.change_cap);
        self.lock().start.get_or_insert(start);
    }

    /// After a fixer command: track every path the detector saw it change
    /// that no write/edit (or earlier command) already tracks, with the
    /// original the drive-start facts prove (else not restorable, with the
    /// reason), and record the drive's state of each; remember the
    /// directories it created. Paths outside the root are never tracked.
    pub fn after_command(&self, workdir: &Path, diff: &TreeDiff) {
        if diff.changes.is_empty() && diff.created_dirs.is_empty() {
            return;
        }
        let mut state = self.lock();
        let mut dirs_added = false;
        for d in &diff.created_dirs {
            let dir = workdir.join(d);
            if dir.strip_prefix(&self.root).is_ok() && !state.command_dirs.contains(&dir) {
                state.command_dirs.push(dir);
                dirs_added = true;
            }
        }
        for c in &diff.changes {
            let path = workdir.join(&c.rel);
            let key = path_key(&path);
            if let Some(existing) = state.entries.iter_mut().find(|e| e.key == key) {
                if !matches!(existing.original, Original::Unrestorable { .. }) {
                    record(existing);
                }
                continue;
            }
            if path.strip_prefix(&self.root).is_err() {
                continue;
            }
            let rel = self.shown(&path);
            let before_stamp = c.before.map(FileStamp::from_raw);
            let unrestorable = |reason: &str| Original::Unrestorable {
                reason: reason.to_string(),
                before: before_stamp.clone(),
            };
            let created = c.kind == ChangeKind::Created;
            let original = if state.command_files >= RESTORE_MAX_COMMAND_FILES {
                unrestorable(&format!(
                    "changed by a fixer command past the drive's {RESTORE_MAX_COMMAND_FILES}-file command-change restore cap"
                ))
            } else {
                match &state.start {
                    None => unrestorable(
                        "changed by a fixer command; the drive-start state was not captured",
                    ),
                    Some(DriveStart::GitUnknown) => unrestorable(
                        "changed by a fixer command; `git status` failed at drive start, so the original is unknown",
                    ),
                    Some(DriveStart::Git {
                        prefix,
                        head,
                        dirty,
                    }) => {
                        let repo_rel = format!("{prefix}{rel}");
                        if dirty.contains(&fold(&repo_rel)) {
                            unrestorable(
                                "changed by a fixer command; it had uncommitted changes (or was untracked) at drive start, so its original content was never captured",
                            )
                        } else {
                            Original::GitStart {
                                spec: head.as_ref().map(|h| format!("{h}:{repo_rel}")),
                                rel: rel.clone(),
                                created,
                                before_len: c.before.map(|(len, _)| len),
                            }
                        }
                    }
                    Some(DriveStart::Tree(files)) => match files {
                        Some(files) if created && !files.contains(&fold(&rel)) => Original::Absent,
                        None if created => unrestorable(
                            "created by a fixer command outside git; the drive-start tree was over the change-detection cap, so it may have existed",
                        ),
                        _ if created => unrestorable(
                            "re-created by a fixer command outside git; it existed at drive start and its original content was never captured",
                        ),
                        _ => unrestorable(
                            "changed by a fixer command outside git; its original content was never captured",
                        ),
                    },
                }
            };
            if !matches!(original, Original::Unrestorable { .. }) {
                state.command_files += 1;
            }
            let mut entry = Entry {
                shown: rel,
                path,
                key,
                original,
                // Command-made dirs unwind once, after every file.
                created_dirs: Vec::new(),
                last_write: None,
                in_flight: false,
            };
            record(&mut entry);
            self.persist_entry_to_journal(&mut state, &entry, JournalEntrySource::Command);
            state.entries.push(entry);
        }
        if dirs_added && state.journal.is_some() {
            let cmd_dirs: Vec<String> = state.command_dirs.iter().map(|d| self.shown(d)).collect();
            if let Some(manifest) = state.journal.as_mut() {
                manifest.command_dirs = cmd_dirs;
                if let Err(err) = persist_journal_manifest(&self.journal_dir, manifest) {
                    tracing::warn!("failed to persist rollback manifest dirs: {err}");
                }
            }
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Paths recorded so far.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A panicked recorder leaves consistent entries (each push is
        // whole), so a poisoned lock is still safe to use for rollback.
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Before a fixer tool call: snapshot each `write`/`edit` target the
    /// drive has not touched yet. Other tools record nothing.
    pub fn before_mutation(&self, workdir: &Path, tool: &str, args: &serde_json::Value) {
        let targets = mutation_targets(workdir, tool, args);
        if targets.is_empty() {
            return;
        }
        let mut state = self.lock();
        for path in targets {
            let key = path_key(&path);
            if let Some(entry) = state.entries.iter_mut().find(|e| e.key == key) {
                entry.in_flight = true;
                continue;
            }
            let unrestorable = |reason: String| Original::Unrestorable {
                reason,
                before: stamp(&path),
            };
            let (original, created_dirs) = match std::fs::metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    (Original::Absent, missing_ancestors(&path))
                }
                Err(e) => (unrestorable(format!("unreadable: {e}")), Vec::new()),
                Ok(m) if !m.is_file() => (unrestorable("not a regular file".into()), Vec::new()),
                Ok(m) if m.len() > self.max_file => (
                    unrestorable(format!(
                        "{} bytes, over the {}-byte per-file cap",
                        m.len(),
                        self.max_file
                    )),
                    Vec::new(),
                ),
                Ok(m) if state.stored + m.len() > self.max_total => (
                    unrestorable(format!(
                        "drive-wide snapshot budget ({} bytes) exhausted",
                        self.max_total
                    )),
                    Vec::new(),
                ),
                Ok(_) => match std::fs::read(&path) {
                    Ok(bytes) => {
                        state.stored += bytes.len() as u64;
                        (Original::Bytes(bytes), Vec::new())
                    }
                    Err(e) => (unrestorable(format!("unreadable: {e}")), Vec::new()),
                },
            };
            let shown = self.shown(&path);
            let entry = Entry {
                path,
                key,
                shown,
                original,
                created_dirs,
                last_write: None,
                in_flight: true,
            };
            // Persist original bytes and manifest BEFORE the first mutation lands.
            self.persist_entry_to_journal(&mut state, &entry, JournalEntrySource::Tool);
            state.entries.push(entry);
        }
    }

    /// After a fixer `write`/`edit` call (any outcome — a failed multi-file
    /// edit may still have landed part of its sections): record the drive's
    /// state of each target.
    pub fn after_mutation(&self, workdir: &Path, tool: &str, args: &serde_json::Value) {
        let targets = mutation_targets(workdir, tool, args);
        if targets.is_empty() {
            return;
        }
        let mut state = self.lock();
        for path in targets {
            let key = path_key(&path);
            if let Some(entry) = state.entries.iter_mut().find(|e| e.key == key) {
                record(entry);
            }
        }
    }

    /// After a fixer command or a whole fix turn (verify commands
    /// included): adopt the current state of tracked files without ever
    /// discarding pre-drive originals or misclassifying drive-created entries
    /// as pre-existing. Unsnapshotted entries and unreadable files keep their
    /// existing state.
    pub fn refresh(&self) {
        let mut state = self.lock();
        for entry in state.entries.iter_mut() {
            if matches!(entry.original, Original::Unrestorable { .. }) {
                entry.in_flight = false;
                continue;
            }
            record(entry);
        }
    }

    /// Restore every tracked file, newest first touch first (so aliases of
    /// one file unwind in order), and empty the ledger: a second call is a
    /// no-op. Never touches a conflicted file.
    pub fn rollback(&self) -> RollbackReport {
        let (entries, mut dirs, pre_tracked) = {
            let mut state = self.lock();
            let pre_tracked = self.ensure_pre_drive_tracked(&mut state);
            (
                std::mem::take(&mut state.entries),
                std::mem::take(&mut state.command_dirs),
                pre_tracked,
            )
        };
        let mut report = RollbackReport::default();
        for mut entry in entries.into_iter().rev() {
            if entry.in_flight {
                record(&mut entry);
            }
            self.restore_one(entry, &pre_tracked, &mut report);
        }
        // Deepest first; `remove_dir` refuses non-empty dirs, so anything
        // left in one (kept output, a human's file) keeps it.
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for dir in dirs {
            if std::fs::remove_dir(&dir).is_ok() {
                report.removed_dirs.push(self.shown(&dir));
            }
        }
        if report.failed.is_empty() {
            self.cleanup_journal();
        }
        report
    }

    fn restore_one(
        &self,
        entry: Entry,
        pre_tracked: &HashSet<String>,
        report: &mut RollbackReport,
    ) {
        let fetched: Option<Vec<u8>>;
        let original: Option<&[u8]> = match &entry.original {
            Original::Absent => None,
            Original::Bytes(bytes) => Some(bytes),
            Original::Unrestorable { reason, before } => {
                // Only worth reporting when the file changed at all.
                if !stamps_equal(before, &stamp(&entry.path)) {
                    report
                        .unrestorable
                        .push((entry.shown.clone(), reason.clone()));
                }
                return;
            }
            Original::GitStart {
                spec,
                created,
                before_len,
                ..
            } => match self.git_original(spec.as_deref(), *created, *before_len) {
                Ok(bytes) => {
                    fetched = bytes;
                    fetched.as_deref()
                }
                Err(reason) => {
                    report.unrestorable.push((entry.shown.clone(), reason));
                    return;
                }
            },
        };
        let original_fp = original
            .map(fingerprint_bytes)
            .unwrap_or(Fingerprint::Absent);
        let current = match fingerprint(&entry.path) {
            Ok(fp) => fp,
            Err(e) => {
                report
                    .failed
                    .push((entry.shown.clone(), format!("cannot read: {e}")));
                return;
            }
        };
        if fingerprints_match(&current, &original_fp, &entry.path) {
            return; // unchanged (never written, or written back)
        }
        let matches_last = entry
            .last_write
            .as_ref()
            .is_some_and(|lw| fingerprints_match(lw, &current, &entry.path));
        if !matches_last {
            report.conflicts.push(entry.shown.clone());
            return;
        }
        // A drive-created file that was staged via `git add` after drive start
        // is unstaged and removed; unstaged ignored command output stays put.
        let is_drive_created = original.is_none();
        let staged_after_start = is_drive_created && !pre_tracked.contains(&fold(&entry.shown));
        if let (None, Original::GitStart { rel, .. }) = (original, &entry.original) {
            if let Some(reason) = self.git_keeps(rel, pre_tracked) {
                report.unrestorable.push((entry.shown.clone(), reason));
                return;
            }
        }
        if current != Fingerprint::Absent {
            match self.archive_file(&entry.path) {
                Ok(true) => {
                    if report.archive.is_none() {
                        report.archive = self.archive.as_ref().map(|a| self.shown(a));
                    }
                }
                Ok(false) => {
                    // Oversized relative to archive caps: warn and continue rollback.
                }
                Err(e) => {
                    report.failed.push((
                        entry.shown.clone(),
                        format!("not archived ({e}); left in place"),
                    ));
                    return;
                }
            }
        }
        match original {
            None => {
                if staged_after_start {
                    if let Err(err) = unstage_if_tracked(&self.root, &entry.shown) {
                        report.failed.push((entry.shown.clone(), err));
                        return;
                    }
                }
                match std::fs::remove_file(&entry.path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        report
                            .failed
                            .push((entry.shown.clone(), format!("cannot delete: {e}")));
                        return;
                    }
                }
                report.removed.push(entry.shown.clone());
                for dir in &entry.created_dirs {
                    // `remove_dir` refuses non-empty dirs: anything else
                    // in there (bash output, a human's file) keeps it.
                    if std::fs::remove_dir(dir).is_ok() {
                        report.removed_dirs.push(self.shown(dir));
                    }
                }
            }
            Some(bytes) => match write_file_atomic(&entry.path, bytes, false) {
                Ok(()) => report.restored.push(entry.shown.clone()),
                Err(e) => report
                    .failed
                    .push((entry.shown.clone(), format!("cannot restore: {e}"))),
            },
        }
    }

    /// A [`Original::GitStart`] original fetched safely without running repository filters.
    fn git_original(
        &self,
        spec: Option<&str>,
        created: bool,
        before_len: Option<u64>,
    ) -> Result<Option<Vec<u8>>, String> {
        fetch_git_original(&self.root, spec, created, before_len, self.max_file)
    }

    /// Why a command-created file must stay (`None` = unstage if newly staged and delete):
    /// tracked before drive start, ignored, or git cannot tell.
    fn git_keeps(&self, rel: &str, pre_tracked: &HashSet<String>) -> Option<String> {
        match is_git_tracked(&self.root, rel) {
            Ok(true) => {
                if pre_tracked.contains(&fold(rel)) {
                    return Some(
                        "created by a fixer command and already tracked at drive start; left in place"
                            .into(),
                    );
                }
                return None;
            }
            Ok(false) => {}
            Err(e) => return Some(format!("{e}; left in place")),
        }
        match git_safe_run(&self.root, &["check-ignore", "-q", "--", rel]) {
            Ok(o) if o.status.is_some_and(|s| s.code() == Some(1)) => None,
            Ok(o) if o.status.is_some_and(|s| s.code() == Some(0)) => {
                Some("created by a fixer command and ignored by git; left in place".into())
            }
            _ => Some("git check-ignore failed; left in place".into()),
        }
    }

    /// Copy the drive's version of `path` into the attempt archive (no-op
    /// without one). Enforces [`ATTEMPTS_MAX_FILE_BYTES`] per file and
    /// [`ATTEMPTS_MAX_RUN_BYTES`] per run, skipping oversized files with a
    /// warning rather than failing rollback.
    fn archive_file(&self, path: &Path) -> std::io::Result<bool> {
        let Some(archive) = &self.archive else {
            return Ok(false);
        };
        let file_len = std::fs::metadata(path)?.len();
        if file_len > ATTEMPTS_MAX_FILE_BYTES {
            tracing::warn!(
                "skipping archive of {} ({} bytes exceeds {}-byte per-file cap)",
                path.display(),
                file_len,
                ATTEMPTS_MAX_FILE_BYTES
            );
            return Ok(false);
        }
        {
            let state = self.lock();
            if state.archived_bytes.saturating_add(file_len) > ATTEMPTS_MAX_RUN_BYTES {
                tracing::warn!(
                    "skipping archive of {} ({} bytes would exceed {}-byte per-run cap)",
                    path.display(),
                    file_len,
                    ATTEMPTS_MAX_RUN_BYTES
                );
                return Ok(false);
            }
        }
        let rel: PathBuf = match path.strip_prefix(&self.root) {
            Ok(rel) => rel.to_path_buf(),
            Err(_) => std::iter::once(std::ffi::OsStr::new("_outside"))
                .chain(path.components().filter_map(|c| match c {
                    Component::Normal(n) => Some(n),
                    _ => None,
                }))
                .collect(),
        };
        let dest = archive.join(rel);
        if let Some(parent) = dest.parent() {
            ensure_private_dir(parent)?;
        }
        // Keep the archive out of `git status` and every gitignore-aware
        // tool, whatever the project's own ignore rules say.
        if let Some(attempts) = archive.parent() {
            let ignore = attempts.join(".gitignore");
            if !ignore.exists() {
                let _ = write_file_atomic(&ignore, b"*\n", true);
            }
        }
        std::fs::copy(path, &dest)?;
        let _ = set_private_file_perms(&dest);
        let mut state = self.lock();
        state.archived_bytes = state.archived_bytes.saturating_add(file_len);
        Ok(true)
    }

    /// Root-relative `/`-separated spelling when under the root.
    fn shown(&self, path: &Path) -> String {
        rel_shown(&self.root, path)
    }
}

fn strip_verbatim(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn rel_shown(root: &Path, path: &Path) -> String {
    let clean_path = strip_verbatim(path);
    let clean_root = strip_verbatim(root);
    let rel = clean_path.strip_prefix(&clean_root).ok().or_else(|| {
        std::fs::canonicalize(root).ok().and_then(|canon| {
            let canon_root = strip_verbatim(&canon);
            clean_path.strip_prefix(canon_root).ok()
        })
    });
    match rel {
        Some(rel) => rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
        None => clean_path.display().to_string(),
    }
}

fn git_safe_run(
    root: &Path,
    args: &[&str],
) -> Result<TreeOutput, polymorph_core::git_safe::GitSafeError> {
    run_git_std(
        Some(root),
        args,
        false,
        &EnvScrubPolicy::default(),
        GIT_TIMEOUT,
        OutputLimit::default(),
    )
}

fn capture_git_ls_files(root: &Path) -> Vec<String> {
    let Ok(out) = git_safe_run(root, &["ls-files", "-z"]) else {
        return Vec::new();
    };
    if !out.status.is_some_and(|s| s.success()) {
        return Vec::new();
    }
    out.stdout
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect()
}

fn is_git_tracked(root: &Path, rel: &str) -> Result<bool, String> {
    let out = git_safe_run(
        root,
        &[
            "--literal-pathspecs",
            "ls-files",
            "--error-unmatch",
            "--",
            rel,
        ],
    )
    .map_err(|e| format!("git unavailable at rollback ({e})"))?;
    Ok(out.status.is_some_and(|s| s.success()))
}

fn unstage_if_tracked(root: &Path, rel: &str) -> Result<(), String> {
    let tracked = match is_git_tracked(root, rel) {
        Ok(t) => t,
        Err(_) => return Ok(()),
    };
    if !tracked {
        return Ok(());
    }
    let reset_ok = git_safe_run(root, &["--literal-pathspecs", "reset", "--", rel])
        .is_ok_and(|o| o.status.is_some_and(|s| s.success()));
    if reset_ok && !is_git_tracked(root, rel).unwrap_or(true) {
        return Ok(());
    }
    // Unborn HEAD (no commits yet): `git reset -- <file>` fails, so fall back
    // to `git rm --cached -f -- <file>` through the hardened git command builder.
    let mut cmd = git_std_command(Some(root), &EnvScrubPolicy::default());
    cmd.args(["--literal-pathspecs", "rm", "--cached", "-f", "--", rel]);
    let out = run_std_with_timeout(&mut cmd, GIT_TIMEOUT, OutputLimit::default())
        .map_err(|e| format!("failed to unstage {rel}: {e}"))?;
    if out.timed_out {
        return Err(format!("timed out unstaging {rel}"));
    }
    if out.status.is_some_and(|s| s.success()) || !is_git_tracked(root, rel).unwrap_or(true) {
        Ok(())
    } else {
        Err(format!(
            "cannot unstage {rel}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn lf_to_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut prev = 0u8;
    for &b in bytes {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

fn fetch_git_original(
    root: &Path,
    spec: Option<&str>,
    created: bool,
    before_len: Option<u64>,
    max_file: u64,
) -> Result<Option<Vec<u8>>, String> {
    let gone = |what: &str| {
        if created {
            Ok(None)
        } else {
            Err(format!(
                "changed by a fixer command; {what}, so its original is not provable"
            ))
        }
    };
    let Some(spec) = spec else {
        return gone("the branch had no commit at drive start");
    };
    let unavailable =
        |e: polymorph_core::git_safe::GitSafeError| format!("git unavailable at rollback ({e})");
    if !git_safe_run(root, &["cat-file", "-e", spec])
        .map_err(unavailable)?
        .status
        .is_some_and(|s| s.success())
    {
        return gone("the drive-start commit has no such file");
    }
    let size_out = git_safe_run(root, &["cat-file", "-s", spec]).map_err(unavailable)?;
    let size: u64 = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .map_err(|_| "git cat-file -s gave no size".to_string())?;
    if size > max_file {
        return Err(format!(
            "{size} bytes at drive start, over the {max_file}-byte per-file cap"
        ));
    }
    let raw = git_safe_run(root, &["cat-file", "blob", spec]).map_err(unavailable)?;
    if !raw.status.is_some_and(|s| s.success()) {
        return Err(format!(
            "git cat-file blob failed: {}",
            String::from_utf8_lossy(&raw.stderr).trim()
        ));
    }
    let Some(want) = before_len else {
        return Ok(Some(raw.stdout));
    };
    if raw.stdout.len() as u64 == want {
        return Ok(Some(raw.stdout));
    }
    // Pure-Rust LF->CRLF expansion handles clean `core.autocrlf=true` checkouts
    // without executing repository-configured smudge/clean filter commands.
    if !raw.stdout.contains(&0) {
        let crlf = lf_to_crlf(&raw.stdout);
        if crlf.len() as u64 == want {
            return Ok(Some(crlf));
        }
        return Err(format!(
            "changed by a fixer command; its drive-start size ({want} bytes) matches neither the drive-start commit's checkout form ({} bytes) nor its stored form ({size} bytes), so its original bytes are not provable (line endings or a filter differ from a checkout)",
            crlf.len()
        ));
    }
    Err(format!(
        "changed by a fixer command; its drive-start size ({want} bytes) does not match its stored form ({size} bytes), so its original bytes are not provable"
    ))
}

/// Case-folded on Windows (the [`path_key`] rule) for set lookups.
fn fold(rel: &str) -> String {
    if cfg!(windows) {
        rel.to_lowercase()
    } else {
        rel.to_string()
    }
}

/// The drive-start facts of `root` ([`DriveStart`]): `git status` and
/// `HEAD` in a work tree, else a stamp walk capped at `max_files`.
fn capture_drive_start(root: &Path, max_files: usize) -> DriveStart {
    let git = |args: &[&str]| {
        git_safe_run(root, args)
            .ok()
            .filter(|o| o.status.is_some_and(|s| s.success()))
    };
    let line = |o: TreeOutput| {
        String::from_utf8_lossy(&o.stdout)
            .trim_end_matches(['\r', '\n'])
            .to_string()
    };
    let in_work_tree = git(&["rev-parse", "--is-inside-work-tree"]).map(line);
    if in_work_tree.as_deref() != Some("true") {
        return DriveStart::Tree(
            polymorph_tools::fs::stamp_tree(root, &[], max_files)
                .map(|t| t.files.keys().map(|k| fold(k)).collect()),
        );
    }
    let (Some(prefix), Some(status)) = (
        git(&["rev-parse", "--show-prefix"]).map(line),
        git(&[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--no-renames",
            "--",
            ".",
        ]),
    ) else {
        return DriveStart::GitUnknown;
    };
    let head = git(&["rev-parse", "--verify", "-q", "HEAD"])
        .map(line)
        .filter(|h| !h.is_empty());
    // `-z` records: `XY <path>` NUL, paths repo-relative and unquoted.
    let dirty = status
        .stdout
        .split(|&b| b == 0)
        .filter_map(|rec| rec.get(3..))
        .filter(|p| !p.is_empty())
        .map(|p| fold(&String::from_utf8_lossy(p)))
        .collect();
    DriveStart::Git {
        prefix,
        head,
        dirty,
    }
}

/// Adopt the file's current bytes as the drive's last write. Unsnapshotted
/// files are skipped (no restore possible; no need to hash a file over the
/// cap after every command).
fn record(entry: &mut Entry) {
    entry.in_flight = false;
    if matches!(entry.original, Original::Unrestorable { .. }) {
        return;
    }
    if let Ok(fp) = fingerprint(&entry.path) {
        entry.last_write = Some(fp);
    }
}

/// The files a `write`/`edit` call is about to touch, resolved exactly as
/// the tools resolve them: `write`'s path, each hashline edit section path and
/// every `MV` destination, and `str_replace`'s `path` (unparseable/unsafe
/// targets touch nothing).
fn mutation_targets(workdir: &Path, tool: &str, args: &serde_json::Value) -> Vec<PathBuf> {
    match tool {
        "write" => args
            .get("path")
            .and_then(|p| p.as_str())
            .map(|p| vec![polymorph_tools::resolve_tool_path(workdir, p)])
            .unwrap_or_default(),
        "edit" => {
            let mut out = Vec::new();
            let mut seen_keys = HashSet::new();
            let mut push_unique = |p: PathBuf| {
                let clean = strip_verbatim(&p);
                if seen_keys.insert(path_key(&clean)) {
                    out.push(clean);
                }
            };
            if let Some(patch) = args
                .get("patch")
                .and_then(|p| p.as_str())
                .and_then(|p| polymorph_tools::hashline::parse(p).ok())
            {
                for sec in &patch.sections {
                    let dests = sec.ops.iter().filter_map(|op| match op {
                        polymorph_tools::hashline::Op::MoveFile { dest } => Some(dest.as_str()),
                        _ => None,
                    });
                    for raw in std::iter::once(sec.path.as_str()).chain(dests) {
                        if let Ok(p) = polymorph_tools::hashline::apply::contain(workdir, raw) {
                            push_unique(p);
                        }
                    }
                }
            }
            if let Some(raw) = args.get("path").and_then(|p| p.as_str()) {
                if let Ok(p) = polymorph_core::path_guard::contain_within(workdir, Path::new(raw)) {
                    push_unique(p);
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// Lexical identity of a path (`.`/`..` folded; verbatim prefix stripped on
/// Windows; case-folded on Windows, where `Foo.rs` and `foo.rs` are one file).
fn path_key(path: &Path) -> String {
    let clean = strip_verbatim(path);
    let mut parts: Vec<String> = Vec::new();
    for comp in clean.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            other => parts.push(other.as_os_str().to_string_lossy().into_owned()),
        }
    }
    let key = parts.join("/");
    if cfg!(windows) {
        key.to_lowercase()
    } else {
        key
    }
}

/// Ancestors of `path` that do not exist yet, deepest first.
fn missing_ancestors(path: &Path) -> Vec<PathBuf> {
    path.ancestors()
        .skip(1)
        .take_while(|a| !a.as_os_str().is_empty() && !a.exists())
        .map(Path::to_path_buf)
        .collect()
}

/// What a rollback did: printed as a summary and attached to the drive's terminal event.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    /// Modified files put back to their original bytes.
    pub restored: Vec<String>,
    /// Files the drive created, deleted.
    pub removed: Vec<String>,
    /// Directories the drive created, removed once empty.
    pub removed_dirs: Vec<String>,
    /// Changed since the drive's last write: left as-is.
    pub conflicts: Vec<String>,
    /// Written by the drive but never snapshotted: (path, reason).
    pub unrestorable: Vec<(String, String)>,
    /// I/O failures: (path, error); the file is left as found.
    pub failed: Vec<(String, String)>,
    /// Where the drive's versions of rolled-back files were copied.
    pub archive: Option<String>,
    /// `git status` entries that appeared during the drive and survived
    /// the rollback (bash/verify output); `None` outside a git repo.
    pub left_behind: Option<Vec<String>>,
}

impl RollbackReport {
    /// Operator lines (stdout board). Always at least one line.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.restored.is_empty() && self.removed.is_empty() {
            out.push(
                "ROLLBACK: no file to restore (no write/edit or detected command change survived)"
                    .to_string(),
            );
        } else {
            let mut line = format!(
                "ROLLBACK: restored {} modified file{}, removed {} created file{}",
                self.restored.len(),
                plural(self.restored.len()),
                self.removed.len(),
                plural(self.removed.len()),
            );
            if !self.removed_dirs.is_empty() {
                line.push_str(&format!(
                    " (+{} dir{})",
                    self.removed_dirs.len(),
                    plural(self.removed_dirs.len())
                ));
            }
            if let Some(archive) = &self.archive {
                line.push_str(&format!("; failed attempt archived at {archive}"));
            }
            out.push(line);
        }
        if !self.conflicts.is_empty() {
            out.push(format!(
                "ROLLBACK CONFLICT (changed after the drive's last write; left as-is): {}",
                self.conflicts.join(", ")
            ));
        }
        for (path, reason) in &self.unrestorable {
            out.push(format!(
                "ROLLBACK NOT RESTORABLE (left as the drive wrote it): {path} ({reason})"
            ));
        }
        for (path, error) in &self.failed {
            out.push(format!("ROLLBACK FAILED: {path} ({error})"));
        }
        match &self.left_behind {
            Some(lines) if !lines.is_empty() => out.push(format!(
                "LEFT BEHIND (bash/verify output, not rolled back; review by hand): {}",
                lines.join(", ")
            )),
            Some(_) => {}
            None => out.push(
                "NOTE: not a git repo: files fixer commands (bash) modified are reported, never restored; only files they created are removed"
                    .to_string(),
            ),
        }
        out
    }

    /// The `rollback` object of the drive's terminal event.
    pub fn to_json(&self) -> serde_json::Value {
        let pairs = |v: &[(String, String)], second: &str| {
            v.iter()
                .map(|(p, r)| serde_json::json!({ "path": p, second: r }))
                .collect::<Vec<_>>()
        };
        serde_json::json!({
            "restored": self.restored,
            "removed": self.removed,
            "removed_dirs": self.removed_dirs,
            "conflicts": self.conflicts,
            "unrestorable": pairs(&self.unrestorable, "reason"),
            "failed": pairs(&self.failed, "error"),
            "archive": self.archive,
            "left_behind": self.left_behind,
        })
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// `git status --porcelain` lines under `root` (outside the harness dir),
/// `None` when `root` is not in a work tree or git is unavailable.
pub fn git_status_lines(root: &Path) -> Option<BTreeSet<String>> {
    let out = git_safe_run(
        root,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "--untracked-files=normal",
            "--",
            ".",
        ],
    )
    .ok()?;
    if !out.status.is_some_and(|s| s.success()) {
        return None;
    }
    // Porcelain paths are repo-root-relative: the harness dir may sit
    // below the root of the repo.
    let harness = format!("{}/", polymorph_tools::fs::HARNESS_DIR);
    let nested = format!("/{harness}");
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim_end().to_string())
            .filter(|l| {
                let path = l.get(3..).unwrap_or("").trim_matches('"');
                !path.is_empty() && !path.starts_with(&harness) && !path.contains(&nested)
            })
            .collect(),
    )
}

/// Arms a rollback for one drive: [`Self::commit`] on a pass,
/// [`Self::rollback`] otherwise. Dropped while armed (a panic unwinding
/// through the drive, or the drive future dropped mid-turn), it rolls back
/// and prints the summary to stderr — the tree never keeps a half-done
/// attempt silently.
pub struct RollbackGuard {
    ledger: Arc<RestoreLedger>,
    git_start: Option<BTreeSet<String>>,
    armed: bool,
    /// Print the drop-path summary to stderr (off for callers that own
    /// the screen: the summary then goes to the log only).
    stderr: bool,
}

impl RollbackGuard {
    /// Arm before the drive's first mutation (captures `git status` and
    /// the ledger's drive-start facts).
    pub fn new(ledger: Arc<RestoreLedger>) -> Self {
        ledger.capture_start();
        let git_start = git_status_lines(ledger.root());
        Self {
            ledger,
            git_start,
            armed: true,
            stderr: true,
        }
    }

    /// Log-only drop summary.
    pub fn quiet(mut self) -> Self {
        self.stderr = false;
        self
    }

    /// The drive passed: keep every change and clear the active journal.
    pub fn commit(mut self) {
        self.armed = false;
        self.ledger.cleanup_journal();
    }

    /// The drive did not pass: restore and report.
    pub fn rollback(mut self) -> RollbackReport {
        self.armed = false;
        self.run()
    }

    fn run(&self) -> RollbackReport {
        let mut report = self.ledger.rollback();
        report.left_behind = self.git_start.as_ref().and_then(|start| {
            let now = git_status_lines(self.ledger.root())?;
            Some(now.difference(start).cloned().collect())
        });
        report
    }
}

impl Drop for RollbackGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let report = self.run();
        for line in report.summary_lines() {
            tracing::warn!("drive aborted: {line}");
            if self.stderr {
                eprintln!("{line}");
            }
        }
    }
}

/// Turn decorator: after every fix turn — its verify commands included when this wraps the verify
/// gate — adopt the tracked files' state as the drive's, so command-made changes to them roll back
/// instead of reading as conflicts.
pub struct RestoreRefreshRunner {
    pub inner: Arc<dyn polymorph_delegate::TurnRunner>,
    pub ledger: Arc<RestoreLedger>,
}

#[async_trait]
impl polymorph_delegate::TurnRunner for RestoreRefreshRunner {
    async fn run_turn(
        &self,
        ctx: polymorph_delegate::TurnContext,
    ) -> anyhow::Result<polymorph_delegate::TurnOutput> {
        let out = self.inner.run_turn(ctx).await;
        self.ledger.refresh();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// Every file under `root` outside the harness dir, by relative path.
    fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if entry.file_name() == polymorph_tools::fs::HARNESS_DIR {
                    continue;
                }
                if path.is_dir() {
                    walk(root, &path, out);
                } else {
                    let rel = path.strip_prefix(root).unwrap().to_string_lossy();
                    out.insert(rel.replace('\\', "/"), std::fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    fn write_args(path: &str) -> serde_json::Value {
        serde_json::json!({ "path": path, "content": "x" })
    }

    /// Simulate one fixer `write`: record, write, record.
    fn drive_write(ledger: &RestoreLedger, root: &Path, rel: &str, bytes: &[u8]) {
        ledger.before_mutation(root, "write", &write_args(rel));
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, bytes).unwrap();
        ledger.after_mutation(root, "write", &write_args(rel));
    }

    fn ledger(root: &Path) -> RestoreLedger {
        RestoreLedger::with_limits(
            root.to_path_buf(),
            Some(root.join(".polymorph").join("attempts").join("t")),
            RESTORE_MAX_FILE_BYTES,
            RESTORE_MAX_TOTAL_BYTES,
        )
    }

    #[test]
    fn rollback_restores_exact_bytes_and_deletes_created_files_and_dirs() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        // CRLF + BOM text and a binary file: restored byte for byte.
        std::fs::write(root.join("a.txt"), b"\xef\xbb\xbfone\r\ntwo\r\n").unwrap();
        std::fs::write(root.join("blob.bin"), [0u8, 1, 2, 255]).unwrap();
        std::fs::create_dir(root.join("keep")).unwrap();
        let before = tree(root);
        let l = ledger(root);
        drive_write(&l, root, "a.txt", b"rewritten\n");
        drive_write(&l, root, "a.txt", b"rewritten twice\n");
        drive_write(&l, root, "blob.bin", b"text now");
        drive_write(&l, root, "new/deep/b.rs", b"fn b() {}\n");
        drive_write(&l, root, "keep/c.rs", b"fn c() {}\n");
        let report = l.rollback();
        assert_eq!(tree(root), before);
        assert!(!root.join("new").exists(), "drive-created dirs removed");
        assert!(root.join("keep").is_dir(), "pre-existing dir kept");
        assert_eq!(report.restored, ["blob.bin", "a.txt"]);
        assert_eq!(report.removed, ["keep/c.rs", "new/deep/b.rs"]);
        assert_eq!(report.removed_dirs, ["new/deep", "new"]);
        assert!(report.conflicts.is_empty() && report.failed.is_empty());
        // The drive's versions are archived, never lost.
        let archive = root.join(".polymorph").join("attempts").join("t");
        assert_eq!(
            std::fs::read(archive.join("a.txt")).unwrap(),
            b"rewritten twice\n"
        );
        assert_eq!(
            std::fs::read(archive.join("new").join("deep").join("b.rs")).unwrap(),
            b"fn b() {}\n"
        );
        assert_eq!(
            std::fs::read_to_string(root.join(".polymorph").join("attempts").join(".gitignore"))
                .unwrap(),
            "*\n"
        );
        assert_eq!(report.archive.as_deref(), Some(".polymorph/attempts/t"));
        // Emptied: a second rollback (the guard's drop) is a no-op.
        assert!(l.is_empty());
        assert_eq!(l.rollback(), RollbackReport::default());
        let lines = report.summary_lines();
        assert!(
            lines[0].starts_with(
                "ROLLBACK: restored 2 modified files, removed 2 created files (+2 dirs)"
            ),
            "{lines:?}"
        );
    }

    #[test]
    fn conflicting_edits_are_never_overwritten() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("a.rs"), "orig a").unwrap();
        let l = ledger(root);
        drive_write(&l, root, "a.rs", b"drive a");
        drive_write(&l, root, "b.rs", b"drive b");
        drive_write(&l, root, "c.rs", b"drive c");
        // Someone else edits a.rs and b.rs after the drive's last write.
        std::fs::write(root.join("a.rs"), "human a").unwrap();
        std::fs::write(root.join("b.rs"), "human b").unwrap();
        let report = l.rollback();
        assert_eq!(
            std::fs::read_to_string(root.join("a.rs")).unwrap(),
            "human a"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("b.rs")).unwrap(),
            "human b"
        );
        assert!(!root.join("c.rs").exists());
        assert_eq!(report.conflicts, ["b.rs", "a.rs"]);
        assert_eq!(report.removed, ["c.rs"]);
        assert!(report
            .summary_lines()
            .iter()
            .any(|l| l.starts_with("ROLLBACK CONFLICT") && l.contains("a.rs")));
    }

    #[test]
    fn oversized_files_are_reported_not_restorable() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("big.dat"), vec![b'x'; 64]).unwrap();
        std::fs::write(root.join("small.txt"), "s").unwrap();
        std::fs::write(root.join("untouched-big.dat"), vec![b'y'; 64]).unwrap();
        let l = RestoreLedger::with_limits(root.to_path_buf(), None, 32, 1024);
        drive_write(&l, root, "big.dat", b"shrunk");
        drive_write(&l, root, "small.txt", b"changed");
        // Snapshotted for a write that never landed (denied): not reported.
        l.before_mutation(root, "write", &write_args("untouched-big.dat"));
        l.after_mutation(root, "write", &write_args("untouched-big.dat"));
        let report = l.rollback();
        assert_eq!(
            std::fs::read_to_string(root.join("big.dat")).unwrap(),
            "shrunk"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("small.txt")).unwrap(),
            "s"
        );
        assert_eq!(report.unrestorable.len(), 1, "{report:?}");
        assert_eq!(report.unrestorable[0].0, "big.dat");
        assert!(report.unrestorable[0].1.contains("per-file cap"));
        assert!(report.archive.is_none(), "no archive configured");
        // Drive-wide budget: the second file past it is not restorable.
        let d2 = tempfile::tempdir().unwrap();
        let root2 = d2.path();
        std::fs::write(root2.join("one.txt"), "12345").unwrap();
        std::fs::write(root2.join("two.txt"), "12345").unwrap();
        let l2 = RestoreLedger::with_limits(root2.to_path_buf(), None, 32, 8);
        drive_write(&l2, root2, "one.txt", b"a");
        drive_write(&l2, root2, "two.txt", b"b");
        let report = l2.rollback();
        assert_eq!(report.restored, ["one.txt"]);
        assert_eq!(report.unrestorable[0].0, "two.txt");
        assert!(report.unrestorable[0].1.contains("budget"));
        assert!(report
            .summary_lines()
            .iter()
            .any(|l| l.starts_with("ROLLBACK NOT RESTORABLE") && l.contains("two.txt")));
    }

    #[test]
    fn refresh_adopts_command_changes_and_in_flight_writes_roll_back() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("fmt.rs"), "orig").unwrap();
        std::fs::write(root.join("aborted.rs"), "orig").unwrap();
        let l = ledger(root);
        drive_write(&l, root, "fmt.rs", b"drive");
        // A formatter the fixer ran rewrites the file: the drive's own.
        std::fs::write(root.join("fmt.rs"), "drive, formatted").unwrap();
        l.refresh();
        // Aborted mid-call: the write landed, the after-record never ran.
        l.before_mutation(root, "write", &write_args("aborted.rs"));
        std::fs::write(root.join("aborted.rs"), "half").unwrap();
        let report = l.rollback();
        assert_eq!(
            std::fs::read_to_string(root.join("fmt.rs")).unwrap(),
            "orig"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("aborted.rs")).unwrap(),
            "orig"
        );
        assert!(report.conflicts.is_empty(), "{report:?}");
    }

    #[test]
    fn edit_targets_include_moves_and_deletes() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("old.txt"), "moved\r\n").unwrap();
        std::fs::write(root.join("del.txt"), "deleted").unwrap();
        let before = tree(root);
        let l = ledger(root);
        let patch = serde_json::json!({
            "patch": "[del.txt#abcd]\nREM\n[old.txt#abcd]\nMV sub/new.txt\n"
        });
        l.before_mutation(root, "edit", &patch);
        assert_eq!(l.len(), 3);
        std::fs::remove_file(root.join("del.txt")).unwrap();
        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::rename(root.join("old.txt"), root.join("sub").join("new.txt")).unwrap();
        l.after_mutation(root, "edit", &patch);
        let report = l.rollback();
        assert_eq!(tree(root), before);
        assert_eq!(report.restored, ["old.txt", "del.txt"]);
        assert_eq!(report.removed, ["sub/new.txt"]);
        // An unparseable patch and read-only tools record nothing.
        l.before_mutation(root, "edit", &serde_json::json!({"patch": "garbage"}));
        l.before_mutation(root, "read", &write_args("old.txt"));
        assert!(l.is_empty());
    }

    #[test]
    fn guard_commit_keeps_and_drop_rolls_back() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("a.txt"), "orig").unwrap();
        let l = Arc::new(ledger(root));
        drive_write(&l, root, "a.txt", b"passed");
        RollbackGuard::new(l.clone()).commit();
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "passed"
        );
        // A fresh drive aborts (guard dropped while armed): rolled back.
        let l = Arc::new(ledger(root));
        drive_write(&l, root, "a.txt", b"aborted");
        drop(RollbackGuard::new(l.clone()));
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "passed"
        );
    }

    #[test]
    fn guard_reports_git_leftovers_without_deleting_them() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
        };
        if !git(&["init", "-q"]).is_ok_and(|o| o.status.success()) {
            eprintln!("SKIP guard_reports_git_leftovers_without_deleting_them: no git");
            return;
        }
        std::fs::write(root.join("pre-existing.txt"), "user file").unwrap();
        let l = Arc::new(ledger(root));
        let guard = RollbackGuard::new(l.clone());
        drive_write(&l, root, "made.rs", b"drive");
        // A fixer `bash` command's output: untracked, never ours to delete.
        std::fs::create_dir(root.join("out_check")).unwrap();
        std::fs::write(root.join("out_check").join("x.class"), "junk").unwrap();
        let report = guard.rollback();
        assert_eq!(report.removed, ["made.rs"]);
        assert_eq!(
            report.left_behind,
            Some(vec!["?? out_check/".to_string()]),
            "{report:?}"
        );
        assert!(root.join("out_check").join("x.class").exists());
        assert!(root.join("pre-existing.txt").exists());
        let json = report.to_json();
        assert_eq!(json["removed"][0], "made.rs");
        assert_eq!(json["left_behind"][0], "?? out_check/");
    }

    #[test]
    fn on_fail_parses_both_modes_only() {
        assert_eq!(OnFail::parse("rollback"), Some(OnFail::Rollback));
        assert_eq!(OnFail::parse(" keep "), Some(OnFail::Keep));
        assert_eq!(OnFail::parse("discard"), None);
        assert_eq!(OnFail::Rollback.as_str(), "rollback");
    }
    /// Scripted fixer model: every fix turn writes `a.txt` and a new nested
    /// file, runs a command that leaves stray output, then answers.
    struct ScriptedFixer {
        calls: Mutex<u32>,
    }

    #[async_trait]
    impl crate::AgenticTurnFn for ScriptedFixer {
        async fn turn(
            &self,
            _messages: Vec<genai::chat::ChatMessage>,
            _tools: Vec<genai::chat::Tool>,
            _cancel: &tokio_util::sync::CancellationToken,
        ) -> anyhow::Result<polymorph_llm::CollectedTurn> {
            let n = {
                let mut calls = self.calls.lock().unwrap();
                *calls += 1;
                *calls
            };
            let call = |id: &str, name: &str, args: serde_json::Value| genai::chat::ToolCall {
                call_id: format!("{id}-{n}"),
                fn_name: name.to_string(),
                fn_arguments: args,
                thought_signatures: None,
            };
            // Odd calls mutate; even calls close the turn with text.
            let tool_calls = if n % 2 == 1 {
                vec![
                    call(
                        "w1",
                        "write",
                        serde_json::json!({"path": "a.txt", "content": format!("attempt {n}\n")}),
                    ),
                    call(
                        "w2",
                        "write",
                        serde_json::json!({"path": "gen/deep/b.rs", "content": "fn b() {}\n"}),
                    ),
                    call(
                        "b1",
                        "bash",
                        serde_json::json!({"cmd": "echo junk> stray.log"}),
                    ),
                ]
            } else {
                Vec::new()
            };
            Ok(polymorph_llm::CollectedTurn {
                text: if tool_calls.is_empty() {
                    "done".into()
                } else {
                    String::new()
                },
                tool_calls,
                reasoning_content: None,
                aborted: false,
                rule_hit: None,
                usage: None,
            })
        }
    }

    /// Reviewer that fails with a fresh finding each round, or passes.
    struct Scripted {
        pass: bool,
        rounds: Mutex<u32>,
    }

    #[async_trait]
    impl crate::Reviewer for Scripted {
        async fn review(
            &self,
            _input: crate::ReviewerInput,
        ) -> Result<polymorph_core::Verdict, crate::ReviewerError> {
            let n = {
                let mut r = self.rounds.lock().unwrap();
                *r += 1;
                *r
            };
            let pass = self.pass && n > 1;
            Ok(polymorph_core::Verdict {
                verdict: if pass {
                    polymorph_core::VerdictKind::Pass
                } else {
                    polymorph_core::VerdictKind::Fail
                },
                findings: if pass {
                    Vec::new()
                } else {
                    vec![polymorph_core::Finding {
                        severity: polymorph_core::Severity::P1,
                        file: "a.txt".into(),
                        line: None,
                        issue: format!("still wrong (round {n})"),
                        proposed_fix: "fix it".into(),
                    }]
                },
                confidence: 0.9,
            })
        }
    }

    /// Stubbed-model drive over the real executor, tools and loop, with the
    /// CLI's rollback wiring (ledger on the fixer, refresh decorator, guard).
    async fn stubbed_drive(
        root: &Path,
        pass: bool,
        detect: bool,
    ) -> (crate::Outcome, Option<RollbackReport>) {
        let ledger = Arc::new(ledger(root));
        let mut fixer = crate::AgenticFixRunner {
            turn: Arc::new(ScriptedFixer {
                calls: Mutex::new(0),
            }),
            registry: Arc::new(polymorph_tools::registry::v1_registry()),
            gate: polymorph_tools::Gate::new(vec![], vec![]),
            tools: vec!["write".into(), "bash".into()],
            max_tool_rounds: 4,
            max_bonus_tool_rounds: 0,
            advisor: None,
            restore: None,
            history: Default::default(),
            command_changes: 0,
        };
        if detect {
            fixer.command_changes = crate::DEFAULT_COMMAND_CHANGE_MAX_FILES;
        }
        fixer.restore = Some(ledger.clone());
        let executor = crate::BusExecutor {
            bus: Arc::new(polymorph_delegate::Bus::flat()),
            runner: Arc::new(RestoreRefreshRunner {
                inner: Arc::new(fixer),
                ledger: ledger.clone(),
            }),
            workdir: polymorph_delegate::WorkdirSpec::InPlace(root.to_path_buf()),
            tools: vec!["write".into(), "bash".into()],
            tool_outcomes: Arc::new(Mutex::new(Vec::new())),
            merge: None,
            artifact_path: Some(PathBuf::from("a.txt")),
            peripherals: None,
            artifact_set: None,
        };
        let reviewer = Scripted {
            pass,
            rounds: Mutex::new(0),
        };
        let cfg = polymorph_core::LoopConfig {
            max_iterations: 3,
            ..Default::default()
        };
        let guard = RollbackGuard::new(ledger);
        let report = crate::run_loop(
            &cfg,
            "fix a.txt",
            "",
            "original\r\n",
            crate::LoopMode::Act,
            &reviewer,
            &executor,
        )
        .await;
        let rollback = match report.outcome {
            crate::Outcome::Passed { .. } => {
                guard.commit();
                None
            }
            crate::Outcome::Escalated { .. } => Some(guard.rollback()),
        };
        (report.outcome, rollback)
    }

    #[tokio::test]
    async fn escalated_stubbed_drive_leaves_the_tree_as_it_was() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("a.txt"), "original\r\n").unwrap();
        std::fs::write(root.join("other.txt"), "untouched").unwrap();
        let before = tree(root);
        let (outcome, rollback) = stubbed_drive(root, false, false).await;
        assert!(
            matches!(outcome, crate::Outcome::Escalated { .. }),
            "{outcome:?}"
        );
        let rollback = rollback.unwrap();
        // Every write/edit change is gone; the command's stray output is
        // reported territory, never deleted.
        let mut after = tree(root);
        assert!(after.remove("stray.log").is_some(), "command output kept");
        assert_eq!(after, before);
        assert!(!root.join("gen").exists());
        assert_eq!(rollback.restored, ["a.txt"]);
        assert_eq!(rollback.removed, ["gen/deep/b.rs"]);
        assert!(rollback.conflicts.is_empty(), "{rollback:?}");
    }

    /// The same escalated drive with command change detection on: the
    /// command's output file is the drive's too (created after the
    /// drive-start walk), so the tree comes back exactly as it was.
    #[tokio::test]
    async fn escalated_drive_with_detection_also_removes_command_output() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("a.txt"), "original\r\n").unwrap();
        let before = tree(root);
        let (outcome, rollback) = stubbed_drive(root, false, true).await;
        assert!(
            matches!(outcome, crate::Outcome::Escalated { .. }),
            "{outcome:?}"
        );
        let rollback = rollback.unwrap();
        if rollback.left_behind.is_some() {
            eprintln!("SKIP escalated_drive_with_detection_also_removes_command_output: temp dir in a repo");
            return;
        }
        assert_eq!(tree(root), before);
        assert_eq!(rollback.restored, ["a.txt"]);
        assert_eq!(rollback.removed, ["stray.log", "gen/deep/b.rs"]);
        assert!(rollback.conflicts.is_empty() && rollback.unrestorable.is_empty());
    }

    #[tokio::test]
    async fn passed_stubbed_drive_keeps_its_edits() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("a.txt"), "original\r\n").unwrap();
        let (outcome, rollback) = stubbed_drive(root, true, false).await;
        assert!(
            matches!(outcome, crate::Outcome::Passed { .. }),
            "{outcome:?}"
        );
        assert!(rollback.is_none());
        assert_eq!(
            std::fs::read_to_string(root.join("a.txt")).unwrap(),
            "attempt 1\n"
        );
        assert!(root.join("gen").join("deep").join("b.rs").exists());
    }

    /// Scripted fixer model for command-change rollback: one round running
    /// the given `bash` commands, then a closing text.
    struct Commands(Mutex<Option<Vec<String>>>);

    #[async_trait]
    impl crate::AgenticTurnFn for Commands {
        async fn turn(
            &self,
            _messages: Vec<genai::chat::ChatMessage>,
            _tools: Vec<genai::chat::Tool>,
            _cancel: &tokio_util::sync::CancellationToken,
        ) -> anyhow::Result<polymorph_llm::CollectedTurn> {
            let cmds = self.0.lock().unwrap().take().unwrap_or_default();
            let done = cmds.is_empty();
            Ok(polymorph_llm::CollectedTurn {
                text: if done { "done".into() } else { String::new() },
                tool_calls: cmds
                    .into_iter()
                    .enumerate()
                    .map(|(i, cmd)| genai::chat::ToolCall {
                        call_id: format!("b{i}"),
                        fn_name: "bash".into(),
                        fn_arguments: serde_json::json!({ "cmd": cmd }),
                        thought_signatures: None,
                    })
                    .collect(),
                reasoning_content: None,
                aborted: false,
                rule_hit: None,
                usage: None,
            })
        }
    }

    /// One fix turn running `cmds` in `root` with detection on and the
    /// ledger attached (the CLI wiring); the turn's ledger entries.
    async fn command_turn(
        root: &Path,
        ledger: &Arc<RestoreLedger>,
        cmds: &[&str],
    ) -> Vec<serde_json::Value> {
        let fixer = crate::AgenticFixRunner {
            turn: Arc::new(Commands(Mutex::new(Some(
                cmds.iter().map(|c| c.to_string()).collect(),
            )))),
            registry: Arc::new(polymorph_tools::registry::v1_registry()),
            gate: polymorph_tools::Gate::new(vec![], vec![]),
            tools: vec!["bash".into()],
            max_tool_rounds: 2,
            max_bonus_tool_rounds: 0,
            advisor: None,
            restore: Some(ledger.clone()),
            history: Default::default(),
            command_changes: crate::DEFAULT_COMMAND_CHANGE_MAX_FILES,
        };
        let ctx = polymorph_delegate::TurnContext {
            child_id: "c".into(),
            role: polymorph_core::Role::Act,
            brief: "fix".into(),
            workdir: root.to_path_buf(),
            turn: 1,
            steer: Vec::new(),
            cancel: tokio_util::sync::CancellationToken::new(),
        };
        let out = polymorph_delegate::TurnRunner::run_turn(&fixer, ctx)
            .await
            .unwrap();
        out.data.unwrap()["tool_outcomes"]
            .as_array()
            .unwrap()
            .clone()
    }

    /// Git: what a command did to a file clean at drive start is undone
    /// from the drive-start commit (byte-exact, CRLF kept); files it
    /// created are archived and deleted (with the dirs it made) while
    /// untracked and unchanged since; an ignored file is never seen; a file
    /// dirty or untracked at drive start, or edited after the drive's last
    /// look, is left and reported.
    #[tokio::test]
    async fn command_changes_roll_back_where_git_proves_the_original() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
        };
        if !git(&["init", "-q"]).is_ok_and(|o| o.status.success()) {
            eprintln!("SKIP command_changes_roll_back_where_git_proves_the_original: no git");
            return;
        }
        for args in [
            &["config", "user.name", "t"][..],
            &["config", "user.email", "t@example.invalid"],
            &["config", "core.autocrlf", "false"],
            &["config", "commit.gpgsign", "false"],
        ] {
            assert!(git(args).unwrap().status.success());
        }
        std::fs::write(root.join("tracked.txt"), b"orig\r\nline two\r\n").unwrap();
        std::fs::write(root.join("dirty.txt"), "base\n").unwrap();
        std::fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        assert!(git(&["add", "-A"]).unwrap().status.success());
        assert!(git(&["commit", "-q", "-m", "base"])
            .unwrap()
            .status
            .success());
        // Uncommitted work at drive start: never ours to restore.
        std::fs::write(root.join("dirty.txt"), "user wip\n").unwrap();
        std::fs::write(root.join("pre.txt"), "user notes\n").unwrap();
        let l = Arc::new(ledger(root));
        let guard = RollbackGuard::new(l.clone());
        let entries = command_turn(
            root,
            &l,
            &[
                "echo sed-edit> tracked.txt",
                "echo more> dirty.txt",
                "echo again> pre.txt",
                "echo gen> made.txt",
                "mkdir gen",
                "echo deep> gen/deep.txt",
                "echo junk> build.log",
                "echo mine> human.txt",
            ],
        )
        .await;
        let changed = |i: usize| entries[i]["changed_paths"].clone();
        assert_eq!(changed(0), serde_json::json!(["tracked.txt"]));
        assert_eq!(changed(3), serde_json::json!(["made.txt"]));
        assert_eq!(changed(5), serde_json::json!(["gen/deep.txt"]));
        assert!(
            entries[6].get("changed_paths").is_none(),
            "ignored output is not workspace content: {}",
            entries[6]
        );
        // Someone edits a drive-created file after the drive's last look.
        std::fs::write(root.join("human.txt"), "human edit\n").unwrap();
        let report = guard.rollback();
        assert_eq!(
            std::fs::read(root.join("tracked.txt")).unwrap(),
            b"orig\r\nline two\r\n"
        );
        assert!(!root.join("made.txt").exists());
        assert!(!root.join("gen").exists(), "command-made dir removed");
        assert_eq!(report.restored, ["tracked.txt"]);
        assert_eq!(report.removed, ["gen/deep.txt", "made.txt"]);
        assert_eq!(report.removed_dirs, ["gen"]);
        let archive = root.join(".polymorph").join("attempts").join("t");
        assert!(std::fs::read_to_string(archive.join("made.txt"))
            .unwrap()
            .starts_with("gen"));
        assert!(std::fs::read_to_string(archive.join("tracked.txt"))
            .unwrap()
            .starts_with("sed-edit"));
        // Left alone: ignored, dirty/untracked at start, conflicted.
        assert!(root.join("build.log").exists());
        assert!(std::fs::read_to_string(root.join("dirty.txt"))
            .unwrap()
            .starts_with("more"));
        assert!(std::fs::read_to_string(root.join("pre.txt"))
            .unwrap()
            .starts_with("again"));
        assert_eq!(
            std::fs::read_to_string(root.join("human.txt")).unwrap(),
            "human edit\n"
        );
        assert_eq!(report.conflicts, ["human.txt"]);
        let unrestorable: Vec<&str> = report
            .unrestorable
            .iter()
            .map(|(p, _)| p.as_str())
            .collect();
        assert_eq!(unrestorable, ["pre.txt", "dirty.txt"], "{report:?}");
        assert!(report.unrestorable[1].1.contains("uncommitted changes"));
        assert!(report.failed.is_empty(), "{report:?}");
        // The conflicted file is the only new `git status` entry left.
        assert_eq!(report.left_behind, Some(vec!["?? human.txt".to_string()]));
    }

    /// Live-drive regression: under `core.autocrlf=true` a file written
    /// with LF is clean in `git status`, yet its checkout form is CRLF —
    /// the drive-start size picks the form that was on disk (LF stays LF,
    /// a checked-out CRLF file stays CRLF), and a mixed-ending file, which
    /// matches neither form, is reported instead of rewritten.
    #[tokio::test]
    async fn command_changes_restore_the_drive_start_line_endings() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
        };
        if !git(&["init", "-q"]).is_ok_and(|o| o.status.success()) {
            eprintln!("SKIP command_changes_restore_the_drive_start_line_endings: no git");
            return;
        }
        for args in [
            &["config", "user.name", "t"][..],
            &["config", "user.email", "t@example.invalid"],
            &["config", "core.autocrlf", "true"],
            &["config", "commit.gpgsign", "false"],
        ] {
            assert!(git(args).unwrap().status.success());
        }
        std::fs::write(root.join("lf.py"), b"debug = True\nname = 1\n").unwrap();
        std::fs::write(root.join("crlf.py"), b"a = 1\nb = 2\n").unwrap();
        std::fs::write(root.join("mixed.py"), b"x = 1\r\ny = 2\nz = 3\n").unwrap();
        assert!(git(&["add", "-A"]).unwrap().status.success());
        assert!(git(&["commit", "-q", "-m", "base"])
            .unwrap()
            .status
            .success());
        // A real checkout form for crlf.py (CRLF); lf.py and mixed.py keep
        // the bytes they were written with, all three clean.
        std::fs::remove_file(root.join("crlf.py")).unwrap();
        assert!(git(&["checkout", "--", "crlf.py"])
            .unwrap()
            .status
            .success());
        assert_eq!(
            std::fs::read(root.join("crlf.py")).unwrap(),
            b"a = 1\r\nb = 2\r\n"
        );
        let status = git(&["status", "--porcelain"]).unwrap();
        assert!(status.stdout.is_empty(), "{status:?}");
        let l = Arc::new(ledger(root));
        let guard = RollbackGuard::new(l.clone());
        let entries = command_turn(
            root,
            &l,
            &["echo DEBUG = False> lf.py && echo c> crlf.py && echo w> mixed.py"],
        )
        .await;
        assert_eq!(
            entries[0]["changed_paths"],
            serde_json::json!(["crlf.py", "lf.py", "mixed.py"])
        );
        let report = guard.rollback();
        assert_eq!(
            std::fs::read(root.join("lf.py")).unwrap(),
            b"debug = True\nname = 1\n",
            "LF original restored as LF, not the CRLF checkout form"
        );
        assert_eq!(
            std::fs::read(root.join("crlf.py")).unwrap(),
            b"a = 1\r\nb = 2\r\n"
        );
        assert_eq!(report.restored, ["lf.py", "crlf.py"], "{report:?}");
        assert!(std::fs::read_to_string(root.join("mixed.py"))
            .unwrap()
            .starts_with('w'));
        assert_eq!(report.unrestorable.len(), 1, "{report:?}");
        assert_eq!(report.unrestorable[0].0, "mixed.py");
        assert!(report.unrestorable[0].1.contains("not provable"));
    }

    /// Outside git only absence is provable: a command-created file is
    /// archived and deleted, a command-modified one is reported (never
    /// guessed back), an ignored one is never seen.
    #[tokio::test]
    async fn command_changes_outside_git_remove_created_files_only() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("existing.txt"), "e\n").unwrap();
        std::fs::write(root.join(".gitignore"), "*.log\n").unwrap();
        let l = Arc::new(ledger(root));
        let guard = RollbackGuard::new(l.clone());
        if guard.git_start.is_some() {
            eprintln!(
                "SKIP command_changes_outside_git_remove_created_files_only: temp dir in a repo"
            );
            return;
        }
        let entries = command_turn(
            root,
            &l,
            &[
                "echo changed> existing.txt",
                "echo new> created.txt",
                "echo junk> out.log",
            ],
        )
        .await;
        assert_eq!(
            entries[1]["changed_paths"],
            serde_json::json!(["created.txt"])
        );
        assert!(entries[2].get("changed_paths").is_none());
        let report = guard.rollback();
        assert!(!root.join("created.txt").exists());
        assert!(root.join("out.log").exists());
        assert!(std::fs::read_to_string(root.join("existing.txt"))
            .unwrap()
            .starts_with("changed"));
        assert_eq!(report.removed, ["created.txt"]);
        assert_eq!(report.unrestorable.len(), 1, "{report:?}");
        assert_eq!(report.unrestorable[0].0, "existing.txt");
        assert!(report.unrestorable[0].1.contains("outside git"));
        let lines = report.summary_lines();
        assert!(lines[0].starts_with("ROLLBACK: restored 0 modified files, removed 1 created file"));
        assert!(lines.iter().any(|l| l.starts_with("NOTE: not a git repo")));
    }

    /// Without a captured drive start (no guard armed), command changes are
    /// tracked but never restored: nothing proves their originals.
    #[test]
    fn command_changes_without_drive_start_are_reported_only() {
        use crate::command_changes::CommandChange;
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("new.txt"), "made").unwrap();
        let l = ledger(root);
        l.after_command(
            root,
            &TreeDiff {
                changes: vec![CommandChange {
                    rel: "new.txt".into(),
                    kind: ChangeKind::Created,
                    before: None,
                }],
                created_dirs: Vec::new(),
            },
        );
        let report = l.rollback();
        assert!(root.join("new.txt").exists());
        assert!(report.unrestorable[0].1.contains("not captured"));
    }

    #[test]
    fn rollback_journal_recovers_after_crash_and_removes_git_added_created_files() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
        };
        if !git(&["init", "-q"]).is_ok_and(|o| o.status.success()) {
            eprintln!(
                "SKIP rollback_journal_recovers_after_crash_and_removes_git_added_created_files: no git"
            );
            return;
        }
        for args in [
            &["config", "user.name", "t"][..],
            &["config", "user.email", "t@example.invalid"],
            &["config", "core.autocrlf", "false"],
            &["config", "commit.gpgsign", "false"],
        ] {
            assert!(git(args).unwrap().status.success());
        }
        let original = b"original line one\r\noriginal line two\r\n";
        std::fs::write(root.join("existing.txt"), original).unwrap();
        assert!(git(&["add", "existing.txt"]).unwrap().status.success());
        assert!(git(&["commit", "-q", "-m", "initial"])
            .unwrap()
            .status
            .success());

        // Start a drive, mutate an existing file, create and `git add` a new file,
        // then drop the ledger WITHOUT calling rollback() to simulate a hard crash.
        {
            let l = RestoreLedger::new(root.to_path_buf());
            l.capture_start();
            drive_write(&l, root, "existing.txt", b"corrupted mid-drive\n");
            drive_write(&l, root, "new_staged.txt", b"created and staged\n");
            assert!(git(&["add", "new_staged.txt"]).unwrap().status.success());
            let ls = git(&["ls-files", "new_staged.txt"]).unwrap();
            assert_eq!(String::from_utf8_lossy(&ls.stdout).trim(), "new_staged.txt");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let journals = list_active_journals(root).unwrap();
                assert_eq!(journals.len(), 1);
                let dir_mode = std::fs::metadata(&journals[0].dir)
                    .unwrap()
                    .permissions()
                    .mode();
                let manifest_mode = std::fs::metadata(&journals[0].manifest_path)
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(dir_mode & 0o777, 0o700);
                assert_eq!(manifest_mode & 0o777, 0o600);
            }
            drop(l);
        }

        assert!(has_active_journal(root).unwrap());
        let journals = list_active_journals(root).unwrap();
        assert_eq!(journals.len(), 1);
        assert_eq!(journals[0].entry_count, 2);

        let report = recover_journal(root, None).unwrap();
        assert_eq!(std::fs::read(root.join("existing.txt")).unwrap(), original);
        assert!(!root.join("new_staged.txt").exists());
        let ls_after = git(&["ls-files", "new_staged.txt"]).unwrap();
        assert!(
            String::from_utf8_lossy(&ls_after.stdout).trim().is_empty(),
            "staged created file must be removed from git index"
        );
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(!has_active_journal(root).unwrap());
    }

    #[test]
    fn rollback_journal_recovers_git_added_file_on_unborn_head_and_discard_leaves_tree() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .arg("-C")
                .arg(root)
                .args(args)
                .output()
        };
        if !git(&["init", "-q"]).is_ok_and(|o| o.status.success()) {
            eprintln!("SKIP unborn head test: no git");
            return;
        }
        {
            let l = RestoreLedger::new(root.to_path_buf());
            l.capture_start();
            drive_write(&l, root, "unborn_staged.txt", b"new file on unborn head\n");
            assert!(git(&["add", "unborn_staged.txt"]).unwrap().status.success());
            drop(l);
        }
        assert!(has_active_journal(root).unwrap());
        let report = recover_journal(root, None).unwrap();
        assert!(!root.join("unborn_staged.txt").exists());
        let ls_after = git(&["ls-files", "unborn_staged.txt"]).unwrap();
        assert!(String::from_utf8_lossy(&ls_after.stdout).trim().is_empty());
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(!has_active_journal(root).unwrap());

        // Verify discard removes the journal without touching worktree edits.
        {
            let l = RestoreLedger::new(root.to_path_buf());
            drive_write(&l, root, "kept.txt", b"keep me");
            drop(l);
        }
        assert!(has_active_journal(root).unwrap());
        let discarded = discard_journal(root, None).unwrap();
        assert_eq!(discarded, 1);
        assert!(!has_active_journal(root).unwrap());
        assert_eq!(
            std::fs::read_to_string(root.join("kept.txt")).unwrap(),
            "keep me"
        );
    }

    #[test]
    fn file_stamp_sha256_detects_same_length_edit() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("same_len.txt");
        std::fs::write(&file, b"abcd").unwrap();
        let s1 = FileStamp::of_path(&file).unwrap();
        assert!(s1.sha256.is_some());
        std::fs::write(&file, b"wxyz").unwrap();
        let s2 = FileStamp::of_path(&file).unwrap();
        assert!(s2.sha256.is_some());
        assert_eq!(s1.len, s2.len);
        assert_ne!(s1.sha256, s2.sha256);

        let l = ledger(d.path());
        drive_write(&l, d.path(), "same_len.txt", b"1234");
        // Same-length replacement immediately afterward must be detected as a conflict.
        std::fs::write(&file, b"5678").unwrap();
        let report = l.rollback();
        assert_eq!(report.conflicts, ["same_len.txt"]);
        assert_eq!(std::fs::read(&file).unwrap(), b"5678");
    }

    #[test]
    fn archive_skips_file_over_8mib_without_blocking_rollback() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let orig = b"small original".to_vec();
        std::fs::write(root.join("grow.bin"), &orig).unwrap();
        let l = ledger(root);
        let big = vec![b'z'; (ATTEMPTS_MAX_FILE_BYTES + 1) as usize];
        drive_write(&l, root, "grow.bin", &big);
        let report = l.rollback();
        assert_eq!(std::fs::read(root.join("grow.bin")).unwrap(), orig);
        assert_eq!(report.restored, ["grow.bin"]);
        assert!(report.failed.is_empty(), "{report:?}");
        assert!(report.archive.is_none());
    }

    #[tokio::test]
    async fn str_replace_dirty_file_journaled_rolled_back_and_crash_recovered() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let original = b"fn answer() -> i32 { 41 } // dirty local edit\r\n".to_vec();
        std::fs::write(root.join("lib.rs"), &original).unwrap();

        let make_reg = |ledger: &Arc<RestoreLedger>| {
            let mut reg = polymorph_tools::Registry::default();
            reg.register(polymorph_tools::ToolDef {
                name: "edit".into(),
                description: "edit".into(),
            })
            .unwrap();
            reg.set_edit_format(polymorph_core::config::EditFormat::StrReplace);
            ledger.attach_to_registry(&mut reg);
            reg
        };

        let ctx = polymorph_tools::ToolCallContext::new(
            root.to_path_buf(),
            polymorph_tools::Gate::new(vec!["edit:lib.rs".into()], vec![]),
            tokio_util::sync::CancellationToken::new(),
        );
        let args = serde_json::json!({
            "path": "lib.rs",
            "old_string": "41",
            "new_string": "99",
        });

        // 1. Live rollback via attach_to_registry (str_replace hook) + after_mutation.
        let l1 = Arc::new(RestoreLedger::new(root.to_path_buf()));
        let reg1 = make_reg(&l1);
        reg1.call("edit", args.clone(), &ctx).await.unwrap();
        l1.after_mutation(root, "edit", &args);
        assert!(std::fs::read_to_string(root.join("lib.rs"))
            .unwrap()
            .contains("99"));
        let report1 = l1.rollback();
        assert_eq!(std::fs::read(root.join("lib.rs")).unwrap(), original);
        assert_eq!(report1.restored, ["lib.rs"]);
        assert!(report1.failed.is_empty(), "{report1:?}");
        assert!(!has_active_journal(root).unwrap());

        // 2. Simulated crash recovery (drop without rollback) via recover_journal.
        {
            let l2 = Arc::new(RestoreLedger::new(root.to_path_buf()));
            let reg2 = make_reg(&l2);
            reg2.call("edit", args.clone(), &ctx).await.unwrap();
            drop(l2);
        }
        assert!(std::fs::read_to_string(root.join("lib.rs"))
            .unwrap()
            .contains("99"));
        assert!(has_active_journal(root).unwrap());
        let report2 = recover_journal(root, None).unwrap();
        assert_eq!(std::fs::read(root.join("lib.rs")).unwrap(), original);
        assert_eq!(report2.restored, ["lib.rs"]);
        assert!(report2.failed.is_empty(), "{report2:?}");
        assert!(!has_active_journal(root).unwrap());

        // 3. Direct before_mutation / after_mutation without attach_to_registry.
        let l3 = RestoreLedger::new(root.to_path_buf());
        let mut reg3 = polymorph_tools::Registry::default();
        reg3.register(polymorph_tools::ToolDef {
            name: "edit".into(),
            description: "edit".into(),
        })
        .unwrap();
        reg3.set_edit_format(polymorph_core::config::EditFormat::StrReplace);
        l3.before_mutation(root, "edit", &args);
        reg3.call("edit", args.clone(), &ctx).await.unwrap();
        l3.after_mutation(root, "edit", &args);
        let report3 = l3.rollback();
        assert_eq!(std::fs::read(root.join("lib.rs")).unwrap(), original);
        assert_eq!(report3.restored, ["lib.rs"]);
        assert!(report3.failed.is_empty(), "{report3:?}");
    }
}

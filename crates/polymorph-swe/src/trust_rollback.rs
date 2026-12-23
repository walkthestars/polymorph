//! `polymorph trust` and `polymorph rollback` subcommands.
//!
//! `trust` manages the hash-pinned repository trust store
//! (`~/.config/polymorph/trusted-repos.toml`, `0o600` on Unix). Any single-byte
//! edit to `.polymorph/config.toml` invalidates the pinned SHA-256 and demotes
//! the repository back to untrusted.
//!
//! `rollback` inspects, recovers, or discards unrecovered crash-recovery
//! journals under `.polymorph/active-rollback/`.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::Subcommand;
use polymorph_core::config::{hash_file_sha256, TrustStore};
use polymorph_review::restore::{discard_journal, list_active_journals, recover_journal};
use serde::{Deserialize, Serialize};

/// `polymorph trust <verb>`.
#[derive(Debug, Subcommand)]
pub enum TrustCmd {
    /// Pin `<DIR>/.polymorph/config.toml` (default: cwd) in the user trust store.
    Add {
        /// Repository root directory containing `.polymorph/config.toml` (default: cwd).
        dir: Option<PathBuf>,
        /// Skip interactive confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// List trusted repository records and whether their on-disk config still matches.
    List {
        /// Print records as a JSON array.
        #[arg(long)]
        json: bool,
    },
    /// Remove any trust record for `<DIR>` (default: cwd).
    Revoke {
        /// Repository root directory to revoke (default: cwd).
        dir: Option<PathBuf>,
    },
}

/// `polymorph rollback <verb>`.
#[derive(Debug, Subcommand)]
pub enum RollbackCmd {
    /// Restore modified/created files recorded in active rollback journal(s).
    Recover {
        /// Repository root directory containing `.polymorph/active-rollback/` (default: cwd).
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    /// Remove active rollback journal(s) without modifying repository files.
    Discard {
        /// Repository root directory containing `.polymorph/active-rollback/` (default: cwd).
        #[arg(long)]
        repo: Option<PathBuf>,
    },
}

/// Enriched trust record reported by `polymorph trust list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustListEntry {
    pub canonical_root: PathBuf,
    pub config_sha256: String,
    pub trusted_at: String,
    pub trusted_by: String,
    pub valid: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_config_sha256: Option<String>,
}

/// Dispatch `polymorph trust` against the default user trust store.
pub fn run_trust(cmd: TrustCmd) -> anyhow::Result<()> {
    let store = TrustStore::default_store();
    run_trust_with_store(&store, cmd)
}

/// Dispatch `polymorph trust` against an explicit [`TrustStore`].
pub fn run_trust_with_store(store: &TrustStore, cmd: TrustCmd) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let is_interactive = stdin.is_terminal();
    let mut reader = stdin.lock();
    let mut stdout = std::io::stdout().lock();
    run_trust_with_io(store, cmd, is_interactive, &mut reader, &mut stdout)
}

fn run_trust_with_io(
    store: &TrustStore,
    cmd: TrustCmd,
    is_interactive: bool,
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match cmd {
        TrustCmd::Add { dir, yes } => {
            let target = resolve_dir(dir)?;
            let config_path = target.join(".polymorph").join("config.toml");
            if !config_path.is_file() {
                anyhow::bail!(
                    "no project config found at {} (expected .polymorph/config.toml)",
                    config_path.display()
                );
            }
            let canonical_root = std::fs::canonicalize(&target)
                .map_err(|e| anyhow::anyhow!("cannot canonicalize {}: {e}", target.display()))?;
            let config_sha256 = hash_file_sha256(&config_path)?;
            writeln!(out, "repository   {}", canonical_root.display())?;
            writeln!(out, "config       {}", config_path.display())?;
            writeln!(out, "sha256       {config_sha256}")?;
            if !yes {
                confirm_trust_prompt(is_interactive, reader, out)?;
            }
            let record = store.add_with_config_path(&canonical_root, &config_path)?;
            writeln!(
                out,
                "trusted {} ({})",
                record.canonical_root.display(),
                record.config_sha256
            )?;
            Ok(())
        }
        TrustCmd::List { json } => {
            let entries = build_trust_list_entries(store)?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&entries)?)?;
            } else if entries.is_empty() {
                writeln!(out, "no trusted repositories in {}", store.path().display())?;
            } else {
                writeln!(
                    out,
                    "{:<9} {:<71} {:<25} CANONICAL_ROOT",
                    "STATUS", "CONFIG_SHA256", "TRUSTED_AT"
                )?;
                for entry in &entries {
                    writeln!(
                        out,
                        "{:<9} {:<71} {:<25} {}",
                        entry.status,
                        entry.config_sha256,
                        entry.trusted_at,
                        entry.canonical_root.display()
                    )?;
                }
            }
            Ok(())
        }
        TrustCmd::Revoke { dir } => {
            let target = resolve_dir(dir)?;
            let display_target = std::fs::canonicalize(&target).unwrap_or(target.clone());
            let removed = store.revoke(&target)?;
            if removed {
                writeln!(out, "revoked trust for {}", display_target.display())?;
            } else {
                writeln!(
                    out,
                    "not trusted (no record found for {})",
                    display_target.display()
                )?;
            }
            Ok(())
        }
    }
}

/// Evaluate each persisted trust record against the current on-disk config hash.
pub fn build_trust_list_entries(store: &TrustStore) -> anyhow::Result<Vec<TrustListEntry>> {
    let records = store.list()?;
    let mut entries = Vec::with_capacity(records.len());
    for rec in records {
        let config_path = rec.canonical_root.join(".polymorph").join("config.toml");
        let (valid, status, current_config_sha256) = if !config_path.is_file() {
            (false, "missing".to_string(), None)
        } else {
            match hash_file_sha256(&config_path) {
                Ok(current) if current == rec.config_sha256 => {
                    (true, "valid".to_string(), Some(current))
                }
                Ok(current) => (false, "modified".to_string(), Some(current)),
                Err(_) => (false, "unreadable".to_string(), None),
            }
        };
        entries.push(TrustListEntry {
            canonical_root: rec.canonical_root,
            config_sha256: rec.config_sha256,
            trusted_at: rec.trusted_at,
            trusted_by: rec.trusted_by,
            valid,
            status,
            current_config_sha256,
        });
    }
    Ok(entries)
}

fn confirm_trust_prompt(
    is_interactive: bool,
    reader: &mut dyn BufRead,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    if !is_interactive {
        anyhow::bail!(
            "refusing to trust repository without interactive confirmation; re-run with --yes"
        );
    }
    write!(out, "Trust this repository config? [y/N]: ")?;
    out.flush()?;
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        anyhow::bail!("confirmation aborted (EOF on stdin); re-run with --yes");
    }
    let answer = line.trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(())
    } else {
        anyhow::bail!("trust cancelled by user (re-run with --yes to approve non-interactively)")
    }
}

/// Dispatch `polymorph rollback` defaulting `--repo` to the current directory.
pub fn run_rollback(cmd: RollbackCmd) -> anyhow::Result<()> {
    let cwd = std::env::current_dir()?;
    run_rollback_with_default_repo(cmd, &cwd)
}

/// Dispatch `polymorph rollback` with an explicit default repository directory.
pub fn run_rollback_with_default_repo(cmd: RollbackCmd, default_repo: &Path) -> anyhow::Result<()> {
    let mut stdout = std::io::stdout().lock();
    run_rollback_with_io(cmd, default_repo, &mut stdout)
}

fn run_rollback_with_io(
    cmd: RollbackCmd,
    default_repo: &Path,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    match cmd {
        RollbackCmd::Recover { repo } => {
            let root = repo.unwrap_or_else(|| default_repo.to_path_buf());
            let journals = list_active_journals(&root)?;
            if journals.is_empty() {
                writeln!(out, "no active rollback journals in {}", root.display())?;
                return Ok(());
            }
            let count = journals.len();
            let report = recover_journal(&root, None)?;
            writeln!(
                out,
                "recovered {count} journal(s) in {}: {} restored, {} removed, {} dir(s) removed, {} unrestorable, {} failed",
                root.display(),
                report.restored.len(),
                report.removed.len(),
                report.removed_dirs.len(),
                report.unrestorable.len(),
                report.failed.len()
            )?;
            for (path, reason) in &report.unrestorable {
                writeln!(out, "  unrestorable: {path} — {reason}")?;
            }
            for (path, reason) in &report.failed {
                writeln!(out, "  failed: {path} — {reason}")?;
            }
            if !report.failed.is_empty() {
                anyhow::bail!(
                    "rollback recovery finished with {} failure(s)",
                    report.failed.len()
                );
            }
            Ok(())
        }
        RollbackCmd::Discard { repo } => {
            let root = repo.unwrap_or_else(|| default_repo.to_path_buf());
            let journals = list_active_journals(&root)?;
            if journals.is_empty() {
                writeln!(out, "no active rollback journals in {}", root.display())?;
                return Ok(());
            }
            let discarded = discard_journal(&root, None)?;
            writeln!(
                out,
                "discarded {discarded} active rollback journal(s) in {}",
                root.display()
            )?;
            Ok(())
        }
    }
}

fn resolve_dir(dir: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    match dir {
        Some(p) => Ok(p),
        None => std::env::current_dir()
            .map_err(|e| anyhow::anyhow!("cannot determine current directory: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn make_repo_with_config(contents: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join(".polymorph");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), contents).unwrap();
        dir
    }

    #[test]
    fn trust_add_list_single_byte_invalidation_and_revoke() {
        let store_dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(store_dir.path().join("trusted-repos.toml"));
        let repo = make_repo_with_config("[options]\ndebug = false\n");

        let mut out = Vec::new();
        let mut input = Cursor::new(b"" as &[u8]);
        run_trust_with_io(
            &store,
            TrustCmd::Add {
                dir: Some(repo.path().to_path_buf()),
                yes: true,
            },
            false,
            &mut input,
            &mut out,
        )
        .unwrap();
        let add_text = String::from_utf8(out).unwrap();
        assert!(add_text.contains("sha256:"), "{add_text}");
        assert!(add_text.contains("trusted "), "{add_text}");

        // List JSON while config is unchanged -> valid.
        let mut out = Vec::new();
        run_trust_with_io(
            &store,
            TrustCmd::List { json: true },
            false,
            &mut Cursor::new(b"" as &[u8]),
            &mut out,
        )
        .unwrap();
        let list: Vec<TrustListEntry> = serde_json::from_slice(&out).unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].valid);
        assert_eq!(list[0].status, "valid");
        assert_eq!(
            list[0].current_config_sha256.as_deref(),
            Some(list[0].config_sha256.as_str())
        );

        // Single-byte edit invalidates pinned trust.
        let cfg_path = repo.path().join(".polymorph").join("config.toml");
        std::fs::write(&cfg_path, "[options]\ndebug = true \n").unwrap();
        let entries = build_trust_list_entries(&store).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(!entries[0].valid);
        assert_eq!(entries[0].status, "modified");
        assert_ne!(
            entries[0].current_config_sha256.as_deref(),
            Some(entries[0].config_sha256.as_str())
        );

        // Revoke removes the record and second revoke reports not trusted.
        let mut out = Vec::new();
        run_trust_with_io(
            &store,
            TrustCmd::Revoke {
                dir: Some(repo.path().to_path_buf()),
            },
            false,
            &mut Cursor::new(b"" as &[u8]),
            &mut out,
        )
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("revoked trust"));
        assert!(store.list().unwrap().is_empty());

        let mut out = Vec::new();
        run_trust_with_io(
            &store,
            TrustCmd::Revoke {
                dir: Some(repo.path().to_path_buf()),
            },
            false,
            &mut Cursor::new(b"" as &[u8]),
            &mut out,
        )
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("not trusted"));
    }

    #[test]
    fn trust_add_requires_confirmation_or_yes() {
        let store_dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(store_dir.path().join("trusted-repos.toml"));
        let repo = make_repo_with_config("[options]\ndebug = false\n");

        // Non-interactive without --yes fails clearly.
        let mut out = Vec::new();
        let err = run_trust_with_io(
            &store,
            TrustCmd::Add {
                dir: Some(repo.path().to_path_buf()),
                yes: false,
            },
            false,
            &mut Cursor::new(b"" as &[u8]),
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--yes"), "unexpected err: {err}");

        // Interactive decline fails clearly and stores nothing.
        let mut out = Vec::new();
        let err = run_trust_with_io(
            &store,
            TrustCmd::Add {
                dir: Some(repo.path().to_path_buf()),
                yes: false,
            },
            true,
            &mut Cursor::new(b"n\n" as &[u8]),
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--yes"), "unexpected err: {err}");
        assert!(store.list().unwrap().is_empty());

        // Interactive approval succeeds.
        let mut out = Vec::new();
        run_trust_with_io(
            &store,
            TrustCmd::Add {
                dir: Some(repo.path().to_path_buf()),
                yes: false,
            },
            true,
            &mut Cursor::new(b"yes\n" as &[u8]),
            &mut out,
        )
        .unwrap();
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn trust_add_fails_when_config_missing() {
        let store_dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(store_dir.path().join("trusted-repos.toml"));
        let repo = tempfile::tempdir().unwrap();

        let err = run_trust_with_io(
            &store,
            TrustCmd::Add {
                dir: Some(repo.path().to_path_buf()),
                yes: true,
            },
            false,
            &mut Cursor::new(b"" as &[u8]),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains(".polymorph/config.toml"));
    }

    fn write_synthetic_journal(repo: &Path, run_id: &str, rel_path: &str, original: &[u8]) {
        use sha2::{Digest, Sha256};
        let journal_dir = repo.join(".polymorph").join("active-rollback").join(run_id);
        let blobs_dir = journal_dir.join("blobs");
        std::fs::create_dir_all(&blobs_dir).unwrap();
        std::fs::write(blobs_dir.join("0000"), original).unwrap();
        let mut h = Sha256::new();
        h.update(original);
        let digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        let manifest = serde_json::json!({
            "schema_version": 1,
            "run_id": run_id,
            "created_at_unix_secs": 1700000000u64,
            "pre_drive_tracked": [],
            "entries": [{
                "rel_path": rel_path,
                "key": rel_path,
                "existed": true,
                "backup_blob": "0000",
                "original_sha256": digest,
                "created_dirs": [],
                "source": "tool",
                "git_spec": null,
                "before_len": original.len() as u64
            }],
            "command_dirs": []
        });
        std::fs::write(
            journal_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn rollback_recover_restores_original_and_clears_journal() {
        let repo = tempfile::tempdir().unwrap();
        let target = repo.path().join("file.txt");
        std::fs::write(&target, b"corrupted by crash").unwrap();
        write_synthetic_journal(repo.path(), "run-recover-1", "file.txt", b"original bytes");

        let mut out = Vec::new();
        run_rollback_with_io(
            RollbackCmd::Recover {
                repo: Some(repo.path().to_path_buf()),
            },
            repo.path(),
            &mut out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"original bytes");
        assert!(list_active_journals(repo.path()).unwrap().is_empty());
        assert!(String::from_utf8(out).unwrap().contains("1 restored"));
    }

    #[test]
    fn rollback_discard_clears_journal_without_restoring() {
        let repo = tempfile::tempdir().unwrap();
        let target = repo.path().join("file.txt");
        std::fs::write(&target, b"keep my edits").unwrap();
        write_synthetic_journal(repo.path(), "run-discard-1", "file.txt", b"old bytes");

        let mut out = Vec::new();
        run_rollback_with_io(
            RollbackCmd::Discard {
                repo: Some(repo.path().to_path_buf()),
            },
            repo.path(),
            &mut out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep my edits");
        assert!(list_active_journals(repo.path()).unwrap().is_empty());
        assert!(String::from_utf8(out).unwrap().contains("discarded 1"));
    }
}

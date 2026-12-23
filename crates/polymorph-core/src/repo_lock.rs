//! Advisory repository lock and private-state permission helpers.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use fs2::FileExt;

/// Relative path of the repository advisory lock file under a repository root.
pub const LOCK_REL_PATH: &str = ".polymorph/drive.lock";

/// Errors returned while preparing or acquiring a [`RepoLock`].
#[derive(Debug, thiserror::Error)]
pub enum RepoLockError {
    #[error("repository lock is busy: {}", path.display())]
    Busy { path: PathBuf },
    #[error("failed to prepare lock directory {}: {detail}", path.display())]
    CreateDir { path: PathBuf, detail: String },
    #[error("failed to acquire repository lock {}: {detail}", path.display())]
    Io { path: PathBuf, detail: String },
}

/// Ensures `path` exists as a directory and restricts its permissions to `0o700` on Unix.
pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Ensures `parent` exists as a directory without tightening permissions on
/// pre-existing shared directories such as `/tmp` or `.`.
///
/// Restricts permissions to `0o700` on Unix only when `parent` does not yet exist
/// or when its leaf directory name is a dedicated Polymorph private state directory
/// (`.polymorph`, `polymorph`, or a `backup-*` snapshot directory).
pub fn ensure_parent_dir_safely(parent: &Path) -> io::Result<()> {
    if parent.as_os_str().is_empty() || parent == Path::new(".") {
        return Ok(());
    }
    let parent_existed = parent.exists();
    let is_private_state_dir = parent.file_name().is_some_and(|n| {
        n == ".polymorph" || n == "polymorph" || n.to_string_lossy().starts_with("backup-")
    });
    if !parent_existed || is_private_state_dir {
        ensure_private_dir(parent)
    } else {
        fs::create_dir_all(parent)
    }
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn reject_symlink(path: &Path, message: &str) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => {
            Err(io::Error::new(io::ErrorKind::InvalidInput, message))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Restricts an existing file's permissions to `0o600` on Unix. No-op on non-Unix platforms.
pub fn set_private_file_perms(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Opens a file with read access and the requested flags, enforcing mode `0o600` on Unix.
///
/// Tightens permissions on the opened handle so pre-existing files also become private.
/// Does not modify permissions on parent directories.
pub fn open_private_file(
    path: &Path,
    write: bool,
    create: bool,
    truncate: bool,
) -> io::Result<File> {
    reject_symlink(path, "refusing to open symlink as private file")?;
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(write)
        .create(create)
        .truncate(truncate);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Returns the default advisory lock path for `repo_root`.
pub fn lock_path_for(repo_root: &Path) -> PathBuf {
    repo_root.join(".polymorph").join("drive.lock")
}

/// Cross-process advisory exclusive lock guard for a repository.
///
/// Releasing the lock unlocks the underlying file descriptor without removing
/// the lock file, avoiding unlink races with concurrent acquirers.
pub struct RepoLock {
    file: File,
    path: PathBuf,
}

impl fmt::Debug for RepoLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepoLock")
            .field("path", &self.path)
            .finish()
    }
}

impl RepoLock {
    /// Acquires the exclusive repository lock at `<repo_root>/.polymorph/drive.lock`.
    pub fn acquire(repo_root: &Path) -> Result<Self, RepoLockError> {
        let state_dir = repo_root.join(".polymorph");
        reject_symlink(
            &state_dir,
            "refusing to use symlink as private state directory",
        )
        .map_err(|err| RepoLockError::CreateDir {
            path: state_dir.clone(),
            detail: err.to_string(),
        })?;
        ensure_private_dir(&state_dir).map_err(|err| RepoLockError::CreateDir {
            path: state_dir,
            detail: err.to_string(),
        })?;
        Self::acquire_at(&lock_path_for(repo_root))
    }

    /// Acquires an exclusive lock at an explicit `lock_path`.
    pub fn acquire_at(lock_path: &Path) -> Result<Self, RepoLockError> {
        if let Some(parent) = lock_path.parent() {
            ensure_parent_dir_safely(parent).map_err(|err| RepoLockError::CreateDir {
                path: parent.to_path_buf(),
                detail: err.to_string(),
            })?;
        }
        let file =
            open_private_file(lock_path, true, true, false).map_err(|err| RepoLockError::Io {
                path: lock_path.to_path_buf(),
                detail: err.to_string(),
            })?;
        if let Err(err) = file.try_lock_exclusive() {
            if is_lock_contended(&err) {
                return Err(RepoLockError::Busy {
                    path: lock_path.to_path_buf(),
                });
            }
            return Err(RepoLockError::Io {
                path: lock_path.to_path_buf(),
                detail: err.to_string(),
            });
        }
        Ok(Self {
            file,
            path: lock_path.to_path_buf(),
        })
    }

    /// Returns the path of the held lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for RepoLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
    }
}

fn is_lock_contended(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    if let (Some(code), Some(contended)) = (
        err.raw_os_error(),
        fs2::lock_contended_error().raw_os_error(),
    ) {
        if code == contended {
            return true;
        }
    }
    #[cfg(windows)]
    {
        err.raw_os_error() == Some(33)
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const HELPER_ENV: &str = "POLYMORPH_REPO_LOCK_HELPER_TARGET";
    const HELPER_BUSY_EXIT: i32 = 42;
    const HELPER_ERR_EXIT: i32 = 43;

    #[test]
    fn acquire_and_release_reacquires_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let expected_path = lock_path_for(dir.path());
        assert_eq!(expected_path, dir.path().join(LOCK_REL_PATH));

        let lock = RepoLock::acquire(dir.path()).unwrap();
        assert_eq!(lock.path(), expected_path.as_path());
        assert!(expected_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(dir.path().join(".polymorph"))
                .unwrap()
                .permissions()
                .mode();
            let file_mode = fs::metadata(&expected_path).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700);
            assert_eq!(file_mode & 0o777, 0o600);
        }

        drop(lock);

        let reacquired = RepoLock::acquire(dir.path()).unwrap();
        assert_eq!(reacquired.path(), expected_path.as_path());
    }

    #[test]
    fn dual_handle_exclusive_contention_returns_busy() {
        let dir = tempfile::tempdir().unwrap();
        let expected_path = lock_path_for(dir.path());

        let first = RepoLock::acquire(dir.path()).unwrap();
        let err = RepoLock::acquire(dir.path()).unwrap_err();
        match err {
            RepoLockError::Busy { path } => assert_eq!(path, expected_path),
            other => panic!("expected RepoLockError::Busy, got {other:?}"),
        }

        drop(first);

        let third = RepoLock::acquire(dir.path()).unwrap();
        assert_eq!(third.path(), expected_path.as_path());
    }

    #[test]
    fn cross_process_exclusive_contention_returns_busy() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = lock_path_for(dir.path());
        let exe = std::env::current_exe().unwrap();

        let held = RepoLock::acquire(dir.path()).unwrap();
        let busy_status = Command::new(&exe)
            .args([
                "--exact",
                "repo_lock::tests::helper_try_acquire_child",
                "--nocapture",
            ])
            .env(HELPER_ENV, &lock_path)
            .status()
            .unwrap();
        assert_eq!(
            busy_status.code(),
            Some(HELPER_BUSY_EXIT),
            "expected child process to report busy lock"
        );

        drop(held);

        let free_status = Command::new(&exe)
            .args([
                "--exact",
                "repo_lock::tests::helper_try_acquire_child",
                "--nocapture",
            ])
            .env(HELPER_ENV, &lock_path)
            .status()
            .unwrap();
        assert_eq!(
            free_status.code(),
            Some(0),
            "expected child process to acquire released lock cleanly"
        );
    }

    #[test]
    fn helper_try_acquire_child() {
        let Ok(target) = std::env::var(HELPER_ENV) else {
            return;
        };
        match RepoLock::acquire_at(Path::new(&target)) {
            Ok(_lock) => std::process::exit(0),
            Err(RepoLockError::Busy { .. }) => std::process::exit(HELPER_BUSY_EXIT),
            Err(err) => {
                eprintln!("unexpected lock error in child helper: {err}");
                std::process::exit(HELPER_ERR_EXIT);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_private_file_tightens_existing_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("secret.dat");
        fs::write(&file_path, b"data").unwrap();
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();

        let _file = open_private_file(&file_path, true, false, false).unwrap();
        let mode = fs::metadata(&file_path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn ensure_parent_dir_safely_preserves_existing_shared_dir() {
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        fs::create_dir_all(&shared).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        }

        ensure_parent_dir_safely(&shared).unwrap();
        ensure_parent_dir_safely(Path::new(".")).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&shared).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }

        let lock = RepoLock::acquire_at(&shared.join("drive.lock")).unwrap();
        drop(lock);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&shared).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
    }

    #[test]
    fn acquire_rejects_symlink_or_junction_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let state_link = repo.join(".polymorph");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &state_link).unwrap();

        #[cfg(windows)]
        {
            let status = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&state_link)
                .arg(&outside)
                .status()
                .expect("run mklink /J");
            assert!(status.success(), "mklink /J failed with {status:?}");
        }

        let err = RepoLock::acquire(&repo).expect_err("symlinked .polymorph must be rejected");
        match err {
            RepoLockError::CreateDir { detail, .. } => {
                assert!(
                    detail.contains("refusing to use symlink as private state directory"),
                    "unexpected CreateDir detail: {detail}"
                );
            }
            other => panic!("expected CreateDir error, got {other:?}"),
        }
        assert!(
            !outside.join("drive.lock").exists(),
            "lock file must not be created through symlinked state dir"
        );
    }

    #[test]
    fn acquire_at_rejects_symlink_lock_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("victim.txt");
        fs::write(&target, b"do not touch").unwrap();
        let state_dir = dir.path().join(".polymorph");
        fs::create_dir_all(&state_dir).unwrap();
        let lock_link = state_dir.join("drive.lock");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &lock_link).unwrap();

        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&target, &lock_link).is_err() {
                return;
            }
        }

        let err = RepoLock::acquire_at(&lock_link).expect_err("symlink lock file must be rejected");
        assert!(
            matches!(err, RepoLockError::Io { .. }),
            "expected Io error, got {err:?}"
        );
    }
}

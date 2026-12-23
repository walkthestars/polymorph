//! Cross-platform process-tree spawning and reaping helpers.
//!
//! Ensures subprocesses and all descendants they spawn are terminated together
//! on timeout, explicit cancellation, clean parent exit, or guard drop.
//!
//! - On Windows, each spawned process tree is placed in an anonymous Win32 Job
//!   Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (with breakaway
//!   disallowed).
//! - On Unix, each spawned child is placed in its own process group
//!   (`process_group(0)`) and reaped with `SIGKILL` to `-pgid` (always guarding
//!   `pgid > 1`).

use std::fmt;
use std::io::{self, Read};
use std::process::{ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;

/// Default per-stream capture ceiling (16 MiB).
const DEFAULT_OUTPUT_LIMIT_BYTES: usize = 16 * 1024 * 1024;

/// Read buffer chunk size for pipe drainers.
const DRAIN_CHUNK_BYTES: usize = 8 * 1024;

/// Safety deadline when waiting for the direct child to be reaped after kill.
const CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Safety deadline when waiting for pipe drainers after terminating the tree.
const DRAIN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Initial and maximum backoff intervals for synchronous `try_wait` polling.
const INITIAL_POLL_INTERVAL: Duration = Duration::from_millis(1);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Guard owning an OS process tree (a Win32 Job Object on Windows or a POSIX
/// process group on Unix).
///
/// Dropping this guard terminates any surviving processes in the tree and
/// releases underlying OS resources.
pub struct ProcessTreeGuard {
    inner: platform::InnerGuard,
}

impl ProcessTreeGuard {
    /// Terminate the root process and every descendant belonging to this tree.
    ///
    /// Calling this method multiple times is idempotent and returns `Ok(())`
    /// once the tree has been terminated.
    pub fn kill_tree(&self) -> io::Result<()> {
        self.inner.kill_tree()
    }

    /// Disarm this guard so subsequent [`Self::kill_tree`] calls and [`Drop`]
    /// do not issue an explicit termination signal.
    ///
    /// On Unix, callers that manage a spawned child directly must call
    /// [`Self::kill_tree`] *before* reaping the direct child (while the zombie
    /// still pins the process group ID) and then call `disarm()` after reaping
    /// so dropping the guard can never send `SIGKILL` to a recycled PGID.
    ///
    /// On Windows, Job Objects are kernel handles immune to PID reuse; calling
    /// `disarm()` marks the guard inactive so subsequent `kill_tree()` calls
    /// and drop skip `TerminateJobObject`, while `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
    /// remains configured on the handle until it is closed on drop.
    pub fn disarm(&self) {
        self.inner.disarm();
    }
}

impl fmt::Debug for ProcessTreeGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProcessTreeGuard").finish_non_exhaustive()
    }
}

/// Per-stream in-memory retention limits for captured child output.
///
/// Bytes beyond these ceilings are still drained until EOF so a verbose child
/// cannot deadlock on a full OS pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputLimit {
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

impl Default for OutputLimit {
    fn default() -> Self {
        Self {
            max_stdout_bytes: DEFAULT_OUTPUT_LIMIT_BYTES,
            max_stderr_bytes: DEFAULT_OUTPUT_LIMIT_BYTES,
        }
    }
}

/// Output captured from running a command inside a managed process tree.
#[derive(Debug, Clone)]
pub struct TreeOutput {
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
}

/// Spawn a `std::process::Command` attached to a new [`ProcessTreeGuard`].
///
/// On failure to attach a live child to the process tree, the child is killed
/// and reaped before the OS error is returned (fail-closed, zero leaked handles).
///
/// # Unix kill-before-reap contract
///
/// Callers that wait on the returned child directly must call
/// [`ProcessTreeGuard::kill_tree`] *before* reaping the direct child so the
/// exited zombie still pins its process group ID against POSIX PID reuse, and
/// then call [`ProcessTreeGuard::disarm`] after reaping so dropping the guard
/// cannot signal a recycled PGID.
///
/// # Windows post-spawn assignment window
///
/// Rust's `std::process::Command::spawn` starts the child running immediately
/// and exposes only the process handle, not the primary thread handle needed
/// for suspended-process creation (`CREATE_SUSPENDED` / `ResumeThread`). A
/// narrow race window therefore exists between spawn and
/// `AssignProcessToJobObject` during which an immediately-spawning child
/// could launch a descendant before attachment or exit before assignment (in
/// which case an empty guard is returned).
pub fn spawn_std_in_tree(
    cmd: &mut std::process::Command,
) -> io::Result<(std::process::Child, ProcessTreeGuard)> {
    platform::spawn_std(cmd).map(|(child, inner)| (child, ProcessTreeGuard { inner }))
}

/// Spawn a `tokio::process::Command` attached to a new [`ProcessTreeGuard`].
///
/// Sets `cmd.kill_on_drop(true)` in addition to OS process-tree containment.
/// On failure to attach a live child to the process tree, termination is
/// initiated before returning the OS error (fail-closed, zero leaked handles).
///
/// # Unix kill-before-reap contract
///
/// Callers that wait on the returned child directly must call
/// [`ProcessTreeGuard::kill_tree`] *before* reaping the direct child so the
/// exited zombie still pins its process group ID against POSIX PID reuse, and
/// then call [`ProcessTreeGuard::disarm`] after reaping so dropping the guard
/// cannot signal a recycled PGID.
///
/// # Windows post-spawn assignment window
///
/// Rust's `Command::spawn` starts the child running immediately and exposes
/// only the process handle, not the primary thread handle needed for
/// suspended-process creation (`CREATE_SUSPENDED` / `ResumeThread`). A narrow
/// race window therefore exists between spawn and `AssignProcessToJobObject`
/// during which an immediately-spawning child could launch a descendant before
/// attachment or exit before assignment (in which case an empty guard is
/// returned).
pub fn spawn_tokio_in_tree(
    cmd: &mut tokio::process::Command,
) -> io::Result<(tokio::process::Child, ProcessTreeGuard)> {
    cmd.kill_on_drop(true);
    platform::spawn_tokio(cmd).map(|(child, inner)| (child, ProcessTreeGuard { inner }))
}

/// Run a `std::process::Command` inside a process tree with a wall-clock timeout
/// and bounded concurrent draining of stdout and stderr.
///
/// Configures `stdin(null)`, `stdout(piped)`, and `stderr(piped)`. The process
/// tree is always terminated before joining pipe drainers so orphaned
/// descendants holding inherited handles cannot hang the caller.
pub fn run_std_with_timeout(
    cmd: &mut std::process::Command,
    timeout: Duration,
    limit: OutputLimit,
) -> io::Result<TreeOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (mut child, guard) = spawn_std_in_tree(cmd)?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_state = Arc::new(Mutex::new(DrainState::default()));
    let stderr_state = Arc::new(Mutex::new(DrainState::default()));

    let stdout_drainer = stdout_pipe
        .map(|pipe| spawn_std_drainer(pipe, limit.max_stdout_bytes, Arc::clone(&stdout_state)));
    let stderr_drainer = stderr_pipe
        .map(|pipe| spawn_std_drainer(pipe, limit.max_stderr_bytes, Arc::clone(&stderr_state)));

    let status;
    let timed_out;

    #[cfg(unix)]
    {
        let pid = child.id();
        let deadline = Instant::now().checked_add(timeout);
        let mut poll = INITIAL_POLL_INTERVAL;
        let mut exited = false;

        loop {
            if platform::child_exited_nowait(pid)? {
                exited = true;
                break;
            }
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    break;
                }
                let remaining = dl.saturating_duration_since(now);
                std::thread::sleep(remaining.min(poll));
            } else {
                std::thread::sleep(poll);
            }
            poll = (poll * 2).min(MAX_POLL_INTERVAL);
        }

        // Terminate the process group while an exited direct child still sits
        // as a zombie pinning `pgid`, preventing POSIX PID reuse before SIGKILL.
        let _ = guard.kill_tree();

        if exited {
            status = wait_std_reap(&mut child, CHILD_REAP_TIMEOUT);
            timed_out = false;
        } else {
            let _ = wait_std_reap(&mut child, CHILD_REAP_TIMEOUT);
            status = None;
            timed_out = true;
        }
        guard.disarm();
    }

    #[cfg(not(unix))]
    {
        let deadline = Instant::now().checked_add(timeout);
        let mut poll = INITIAL_POLL_INTERVAL;
        let mut exit_status = None;
        let mut did_timeout = false;

        loop {
            match child.try_wait()? {
                Some(s) => {
                    exit_status = Some(s);
                    break;
                }
                None => {
                    if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl {
                            did_timeout = true;
                            break;
                        }
                        let remaining = dl.saturating_duration_since(now);
                        std::thread::sleep(remaining.min(poll));
                    } else {
                        std::thread::sleep(poll);
                    }
                    poll = (poll * 2).min(MAX_POLL_INTERVAL);
                }
            }
        }

        // Tear down any surviving descendants before joining drainers so inherited
        // pipe handles cannot block EOF after the direct child exits or times out.
        let _ = guard.kill_tree();

        if did_timeout {
            let _ = wait_std_reap(&mut child, CHILD_REAP_TIMEOUT);
        }
        guard.disarm();

        status = exit_status;
        timed_out = did_timeout;
    }

    if let Some(drainer) = stdout_drainer {
        finish_std_drainer(drainer, DRAIN_JOIN_TIMEOUT);
    }
    if let Some(drainer) = stderr_drainer {
        finish_std_drainer(drainer, DRAIN_JOIN_TIMEOUT);
    }

    let stdout = take_drain_state(&stdout_state);
    let stderr = take_drain_state(&stderr_state);

    Ok(TreeOutput {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_truncated: stdout.truncated,
        stderr_truncated: stderr.truncated,
        timed_out,
    })
}

/// Run a `tokio::process::Command` inside a process tree with a wall-clock
/// timeout and bounded concurrent draining of stdout and stderr.
///
/// Configures `stdin(null)`, `stdout(piped)`, and `stderr(piped)`. The process
/// tree is always terminated before awaiting pipe drainers so orphaned
/// descendants holding inherited handles cannot hang the caller.
pub async fn run_tokio_with_timeout(
    cmd: &mut tokio::process::Command,
    timeout: Duration,
    limit: OutputLimit,
) -> io::Result<TreeOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let (mut child, guard) = spawn_tokio_in_tree(cmd)?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_state = Arc::new(Mutex::new(DrainState::default()));
    let stderr_state = Arc::new(Mutex::new(DrainState::default()));

    let mut stdout_task = stdout_pipe.map(|pipe| {
        let state = Arc::clone(&stdout_state);
        AbortOnDrop::new(tokio::spawn(async move {
            drain_tokio(pipe, limit.max_stdout_bytes, state).await;
        }))
    });
    let mut stderr_task = stderr_pipe.map(|pipe| {
        let state = Arc::clone(&stderr_state);
        AbortOnDrop::new(tokio::spawn(async move {
            drain_tokio(pipe, limit.max_stderr_bytes, state).await;
        }))
    });

    #[cfg(unix)]
    let (status, timed_out) = {
        let Some(pid) = child.id() else {
            guard.disarm();
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "child PID unavailable",
            ));
        };

        let did_timeout =
            match tokio::time::timeout(timeout, wait_tokio_unix_exit_nowait(pid)).await {
                Ok(Ok(())) => false,
                Ok(Err(err)) => {
                    let _ = guard.kill_tree();
                    let _ = tokio::time::timeout(CHILD_REAP_TIMEOUT, child.wait()).await;
                    guard.disarm();
                    return Err(err);
                }
                Err(_) => true,
            };

        // Terminate the process group while an exited direct child still sits
        // as a zombie pinning `pgid`, preventing POSIX PID reuse before SIGKILL.
        let _ = guard.kill_tree();

        let exit_status = if did_timeout {
            let _ = tokio::time::timeout(CHILD_REAP_TIMEOUT, child.wait()).await;
            None
        } else {
            match tokio::time::timeout(CHILD_REAP_TIMEOUT, child.wait()).await {
                Ok(Ok(s)) => Some(s),
                Ok(Err(_)) | Err(_) => None,
            }
        };
        guard.disarm();
        (exit_status, did_timeout)
    };

    #[cfg(not(unix))]
    let (status, timed_out) = {
        let (exit_status, did_timeout) = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(s)) => (Some(s), false),
            Ok(Err(err)) => {
                let _ = guard.kill_tree();
                guard.disarm();
                return Err(err);
            }
            Err(_) => (None, true),
        };

        // Tear down any surviving descendants before awaiting drainers so inherited
        // pipe handles cannot block EOF after the direct child exits or times out.
        let _ = guard.kill_tree();

        if did_timeout {
            let _ = tokio::time::timeout(CHILD_REAP_TIMEOUT, child.wait()).await;
        }
        guard.disarm();
        (exit_status, did_timeout)
    };

    if let Some(task) = stdout_task.take() {
        await_tokio_drainer(task, DRAIN_JOIN_TIMEOUT).await;
    }
    if let Some(task) = stderr_task.take() {
        await_tokio_drainer(task, DRAIN_JOIN_TIMEOUT).await;
    }

    let stdout = take_drain_state(&stdout_state);
    let stderr = take_drain_state(&stderr_state);

    Ok(TreeOutput {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
        stdout_truncated: stdout.truncated,
        stderr_truncated: stderr.truncated,
        timed_out,
    })
}

#[derive(Default)]
struct DrainState {
    bytes: Vec<u8>,
    truncated: bool,
}

fn append_bounded(state: &mut DrainState, chunk: &[u8], limit: usize) {
    if state.bytes.len() >= limit {
        if !chunk.is_empty() {
            state.truncated = true;
        }
        return;
    }
    let remaining = limit - state.bytes.len();
    if chunk.len() <= remaining {
        state.bytes.extend_from_slice(chunk);
    } else {
        state.bytes.extend_from_slice(&chunk[..remaining]);
        state.truncated = true;
    }
}

fn take_drain_state(state: &Arc<Mutex<DrainState>>) -> DrainState {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *guard)
}

struct StdDrainer {
    handle: std::thread::JoinHandle<()>,
    done: mpsc::Receiver<()>,
}

fn spawn_std_drainer<R>(mut reader: R, limit: usize, state: Arc<Mutex<DrainState>>) -> StdDrainer
where
    R: Read + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut buf = vec![0u8; DRAIN_CHUNK_BYTES];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    append_bounded(&mut guard, &buf[..n], limit);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(());
    });
    StdDrainer { handle, done: rx }
}

fn finish_std_drainer(drainer: StdDrainer, timeout: Duration) {
    if drainer.done.recv_timeout(timeout).is_ok() {
        let _ = drainer.handle.join();
    }
}

fn wait_std_reap(child: &mut std::process::Child, timeout: Duration) -> Option<ExitStatus> {
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return child.wait().ok();
    };
    let mut poll = INITIAL_POLL_INTERVAL;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                let remaining = deadline.saturating_duration_since(now);
                std::thread::sleep(remaining.min(poll));
                poll = (poll * 2).min(MAX_POLL_INTERVAL);
            }
            Err(_) => return None,
        }
    }
}

#[cfg(unix)]
async fn wait_tokio_unix_exit_nowait(pid: u32) -> io::Result<()> {
    let mut poll = INITIAL_POLL_INTERVAL;
    loop {
        if platform::child_exited_nowait(pid)? {
            return Ok(());
        }
        tokio::time::sleep(poll).await;
        poll = (poll * 2).min(MAX_POLL_INTERVAL);
    }
}

async fn drain_tokio<R>(mut reader: R, limit: usize, state: Arc<Mutex<DrainState>>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = vec![0u8; DRAIN_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                append_bounded(&mut guard, &buf[..n], limit);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

struct AbortOnDrop {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    fn take(mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.handle.take()
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn await_tokio_drainer(task: AbortOnDrop, timeout: Duration) {
    if let Some(handle) = task.take() {
        let abort = handle.abort_handle();
        if tokio::time::timeout(timeout, handle).await.is_err() {
            abort.abort();
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::sync::Mutex;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    struct WinJob {
        handle: HANDLE,
        terminated: bool,
    }

    // Safety: Win32 job object handles are not thread-affine; all access to
    // `WinJob` is serialized by the `Mutex` inside `InnerGuard`.
    unsafe impl Send for WinJob {}

    impl WinJob {
        fn create() -> io::Result<Self> {
            // SAFETY: null security attributes and name create a private anonymous job.
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let mut job = Self {
                handle,
                terminated: false,
            };

            // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C struct.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            // Kill all processes in the job when the last handle closes.
            // Breakaway limit flags remain clear so descendants cannot escape.
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            // SAFETY: `job.handle` is valid and `info` outlives the call.
            let ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                // No process has been assigned; skip TerminateJobObject on drop.
                job.terminated = true;
                return Err(io::Error::last_os_error());
            }
            Ok(job)
        }

        fn assign(&self, process_handle: HANDLE) -> io::Result<()> {
            if process_handle.is_null() || process_handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid child process handle",
                ));
            }
            // SAFETY: `self.handle` is an owned live job handle and
            // `process_handle` is borrowed from a live child object.
            let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        fn terminate(&mut self) -> io::Result<()> {
            if self.terminated {
                return Ok(());
            }
            // SAFETY: `self.handle` is an owned live job handle.
            let ok = unsafe { TerminateJobObject(self.handle, 1) };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            self.terminated = true;
            Ok(())
        }

        fn disarm(&mut self) {
            self.terminated = true;
        }
    }

    impl Drop for WinJob {
        fn drop(&mut self) {
            if !self.terminated {
                // SAFETY: `self.handle` remains valid until `CloseHandle` below.
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                }
                self.terminated = true;
            }
            // SAFETY: `self.handle` is uniquely owned by this `WinJob` and closed once.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }

    pub(crate) struct InnerGuard {
        job: Mutex<Option<WinJob>>,
    }

    impl InnerGuard {
        fn new(job: WinJob) -> Self {
            Self {
                job: Mutex::new(Some(job)),
            }
        }

        fn empty() -> Self {
            Self {
                job: Mutex::new(None),
            }
        }

        pub(crate) fn kill_tree(&self) -> io::Result<()> {
            let mut guard = self.job.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(job) = guard.as_mut() {
                job.terminate()?;
            }
            Ok(())
        }

        pub(crate) fn disarm(&self) {
            let mut guard = self.job.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(job) = guard.as_mut() {
                job.disarm();
            }
        }
    }

    pub(crate) fn spawn_std(
        cmd: &mut std::process::Command,
    ) -> io::Result<(std::process::Child, InnerGuard)> {
        let mut job = WinJob::create()?;
        let mut child = cmd.spawn()?;
        let raw_handle = child.as_raw_handle() as HANDLE;

        if let Err(err) = job.assign(raw_handle) {
            job.disarm();
            match child.try_wait() {
                Ok(Some(_)) => return Ok((child, InnerGuard::empty())),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
            }
        }

        Ok((child, InnerGuard::new(job)))
    }

    pub(crate) fn spawn_tokio(
        cmd: &mut tokio::process::Command,
    ) -> io::Result<(tokio::process::Child, InnerGuard)> {
        let mut job = WinJob::create()?;
        let mut child = cmd.spawn()?;

        let assign_res = match child.raw_handle() {
            Some(raw) => job.assign(raw as HANDLE),
            None => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "child process handle unavailable",
            )),
        };

        if let Err(err) = assign_res {
            job.disarm();
            match child.try_wait() {
                Ok(Some(_)) => return Ok((child, InnerGuard::empty())),
                _ => {
                    let _ = child.start_kill();
                    return Err(err);
                }
            }
        }

        Ok((child, InnerGuard::new(job)))
    }
}

#[cfg(unix)]
mod platform {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(crate) struct InnerGuard {
        pgid: i32,
        active: AtomicBool,
    }

    impl InnerGuard {
        fn new(pgid: i32) -> Self {
            Self {
                pgid,
                active: AtomicBool::new(pgid > 1),
            }
        }

        pub(crate) fn kill_tree(&self) -> io::Result<()> {
            if !self.active.swap(false, Ordering::AcqRel) {
                return Ok(());
            }
            if self.pgid <= 1 {
                return Ok(());
            }
            // SAFETY: `self.pgid > 1` is enforced above so `-self.pgid` never
            // addresses pid 0 (caller's group) or -1 (all reachable processes).
            let rc = unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
            if rc == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                Ok(())
            } else {
                Err(err)
            }
        }

        pub(crate) fn disarm(&self) {
            self.active.store(false, Ordering::Release);
        }
    }

    pub(crate) fn child_exited_nowait(pid: u32) -> io::Result<bool> {
        if pid == 0 || i32::try_from(pid).is_err() {
            return Ok(true);
        }
        let id = pid as libc::id_t;
        loop {
            // SAFETY: `siginfo_t` is a plain C struct; zero-initialization guarantees
            // `si_signo` stays 0 when `WNOHANG` observes no state change.
            let mut siginfo: libc::siginfo_t = unsafe { std::mem::zeroed() };
            // SAFETY: `siginfo` is valid writable memory outliving the call.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    id,
                    &mut siginfo,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                return Ok(siginfo.si_signo != 0);
            }
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::ECHILD) => return Ok(true),
                _ => return Err(err),
            }
        }
    }

    impl Drop for InnerGuard {
        fn drop(&mut self) {
            let _ = self.kill_tree();
        }
    }

    pub(crate) fn spawn_std(
        cmd: &mut std::process::Command,
    ) -> io::Result<(std::process::Child, InnerGuard)> {
        cmd.process_group(0);
        let child = cmd.spawn()?;
        let pgid = i32::try_from(child.id()).unwrap_or(0);
        Ok((child, InnerGuard::new(pgid)))
    }

    pub(crate) fn spawn_tokio(
        cmd: &mut tokio::process::Command,
    ) -> io::Result<(tokio::process::Child, InnerGuard)> {
        cmd.as_std_mut().process_group(0);
        let child = cmd.spawn()?;
        let pgid = child
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .unwrap_or(0);
        Ok((child, InnerGuard::new(pgid)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;

    fn assert_send_sync<T: Send + Sync>() {}

    #[cfg(windows)]
    fn is_pid_alive(pid: u32) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        if pid == 0 {
            return false;
        }
        // SAFETY: Opening and querying a PID with limited rights is safe and
        // the returned handle is closed before returning.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            let _ = CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE as u32
        }
    }

    #[cfg(unix)]
    fn is_pid_alive(pid: u32) -> bool {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return false;
        };
        if pid_i32 <= 0 {
            return false;
        }
        // SAFETY: signal 0 only probes process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid_i32, 0) };
        if rc == 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    fn wait_until_dead(pid: u32, max_wait: Duration) -> bool {
        let deadline = Instant::now() + max_wait;
        loop {
            if !is_pid_alive(pid) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn parse_grandchild_pid(stdout: &[u8]) -> u32 {
        let text = String::from_utf8_lossy(stdout);
        let first_line = text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or_else(|| panic!("expected grandchild PID on stdout, got: {text:?}"));
        let pid: u32 = first_line
            .parse()
            .unwrap_or_else(|e| panic!("failed to parse grandchild PID {first_line:?}: {e}"));
        assert!(pid > 0, "grandchild PID must be positive, got {pid}");
        pid
    }

    #[cfg(windows)]
    fn sleeping_grandchild_std_cmd(parent_sleeps: bool) -> std::process::Command {
        let tail = if parent_sleeps {
            "Start-Sleep -Seconds 60"
        } else {
            "exit 0"
        };
        let script = format!(
            "$psi = New-Object System.Diagnostics.ProcessStartInfo 'powershell', '-NoProfile -Command \"Start-Sleep -Seconds 60\"'; \
             $psi.UseShellExecute = $false; \
             $psi.CreateNoWindow = $true; \
             $p = [System.Diagnostics.Process]::Start($psi); \
             [Console]::Out.WriteLine($p.Id); \
             [Console]::Out.Flush(); \
             {tail}"
        );
        let mut cmd = std::process::Command::new("powershell");
        cmd.current_dir(std::env::temp_dir());
        cmd.args(["-NoProfile", "-Command", &script]);
        cmd
    }

    #[cfg(unix)]
    fn sleeping_grandchild_std_cmd(parent_sleeps: bool) -> std::process::Command {
        let script = if parent_sleeps {
            "sleep 60 & echo $!; wait"
        } else {
            "sleep 60 & echo $!"
        };
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[cfg(windows)]
    fn sleeping_grandchild_tokio_cmd() -> tokio::process::Command {
        let script = "\
            $psi = New-Object System.Diagnostics.ProcessStartInfo 'powershell', '-NoProfile -Command \"Start-Sleep -Seconds 60\"'; \
            $psi.UseShellExecute = $false; \
            $psi.CreateNoWindow = $true; \
            $p = [System.Diagnostics.Process]::Start($psi); \
            [Console]::Out.WriteLine($p.Id); \
            [Console]::Out.Flush(); \
            Start-Sleep -Seconds 60";
        let mut cmd = tokio::process::Command::new("powershell");
        cmd.current_dir(std::env::temp_dir());
        cmd.args(["-NoProfile", "-Command", script]);
        cmd
    }

    #[cfg(unix)]
    fn sleeping_grandchild_tokio_cmd() -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "sleep 60 & echo $!; wait"]);
        cmd
    }

    #[cfg(windows)]
    fn noisy_std_cmd(bytes_per_stream: usize) -> std::process::Command {
        let script = format!(
            "$chunk = ('a' * 1024); \
             $err_chunk = ('b' * 1024); \
             $iters = {iters}; \
             for ($i = 0; $i -lt $iters; $i++) {{ \
                 [Console]::Out.Write($chunk); \
                 [Console]::Error.Write($err_chunk); \
             }} \
             [Console]::Out.Flush(); \
             [Console]::Error.Flush()",
            iters = bytes_per_stream / 1024
        );
        let mut cmd = std::process::Command::new("powershell");
        cmd.current_dir(std::env::temp_dir());
        cmd.args(["-NoProfile", "-Command", &script]);
        cmd
    }

    #[cfg(unix)]
    fn noisy_std_cmd(bytes_per_stream: usize) -> std::process::Command {
        let script = format!(
            "head -c {bytes_per_stream} /dev/zero | tr '\\0' 'a' & \
             head -c {bytes_per_stream} /dev/zero | tr '\\0' 'b' >&2 & \
             wait"
        );
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", &script]);
        cmd
    }

    #[cfg(windows)]
    fn noisy_tokio_cmd(bytes_per_stream: usize) -> tokio::process::Command {
        let script = format!(
            "$chunk = ('a' * 1024); \
             $err_chunk = ('b' * 1024); \
             $iters = {iters}; \
             for ($i = 0; $i -lt $iters; $i++) {{ \
                 [Console]::Out.Write($chunk); \
                 [Console]::Error.Write($err_chunk); \
             }} \
             [Console]::Out.Flush(); \
             [Console]::Error.Flush()",
            iters = bytes_per_stream / 1024
        );
        let mut cmd = tokio::process::Command::new("powershell");
        cmd.current_dir(std::env::temp_dir());
        cmd.args(["-NoProfile", "-Command", &script]);
        cmd
    }

    #[cfg(unix)]
    fn noisy_tokio_cmd(bytes_per_stream: usize) -> tokio::process::Command {
        let script = format!(
            "head -c {bytes_per_stream} /dev/zero | tr '\\0' 'a' & \
             head -c {bytes_per_stream} /dev/zero | tr '\\0' 'b' >&2 & \
             wait"
        );
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", &script]);
        cmd
    }

    #[test]
    fn guard_is_send_sync_and_redacts_debug() {
        assert_send_sync::<ProcessTreeGuard>();
        let guard = ProcessTreeGuard {
            inner: {
                #[cfg(windows)]
                {
                    let mut cmd = std::process::Command::new("cmd");
                    cmd.args(["/C", "exit 0"]);
                    cmd.stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    let (mut child, guard) = spawn_std_in_tree(&mut cmd).unwrap();
                    let _ = child.wait();
                    guard.inner
                }
                #[cfg(unix)]
                {
                    let mut cmd = std::process::Command::new("true");
                    let (mut child, guard) = spawn_std_in_tree(&mut cmd).unwrap();
                    let _ = guard.kill_tree();
                    let _ = child.wait();
                    guard.disarm();
                    guard.inner
                }
            },
        };
        let dbg = format!("{guard:?}");
        assert_eq!(dbg, "ProcessTreeGuard { .. }");
        assert!(guard.kill_tree().is_ok());
        assert!(guard.kill_tree().is_ok());
    }

    #[test]
    fn guard_disarm_prevents_explicit_kill() {
        #[cfg(windows)]
        let mut cmd = {
            let mut c = std::process::Command::new("powershell");
            c.current_dir(std::env::temp_dir());
            c.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"]);
            c
        };
        #[cfg(unix)]
        let mut cmd = {
            let mut c = std::process::Command::new("sleep");
            c.arg("30");
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let (mut child, guard) = spawn_std_in_tree(&mut cmd).expect("spawn_std_in_tree failed");
        let child_pid = child.id();
        assert!(is_pid_alive(child_pid), "child should be alive after spawn");

        guard.disarm();
        assert!(
            guard.kill_tree().is_ok(),
            "kill_tree after disarm must be a no-op returning Ok"
        );
        assert!(
            is_pid_alive(child_pid),
            "disarmed guard must not terminate the live child via kill_tree"
        );

        #[cfg(unix)]
        {
            drop(guard);
            assert!(
                is_pid_alive(child_pid),
                "dropping a disarmed Unix guard must not signal the child process group"
            );
        }

        let _ = child.kill();
        let _ = child.wait();
        assert!(
            wait_until_dead(child_pid, Duration::from_millis(500)),
            "child PID {child_pid} should be dead after explicit cleanup"
        );
    }

    #[test]
    fn std_timeout_kills_sleeping_grandchild() {
        let mut cmd = sleeping_grandchild_std_cmd(true);
        let start = Instant::now();
        let out = run_std_with_timeout(&mut cmd, Duration::from_secs(3), OutputLimit::default())
            .expect("run_std_with_timeout should succeed");
        let elapsed = start.elapsed();

        assert!(out.timed_out, "expected command to time out");
        assert!(out.status.is_none(), "timed-out run must not report status");
        assert!(
            elapsed < Duration::from_secs(15),
            "timeout teardown took too long: {elapsed:?}"
        );

        let grandchild_pid = parse_grandchild_pid(&out.stdout);
        assert!(
            wait_until_dead(grandchild_pid, Duration::from_millis(500)),
            "grandchild PID {grandchild_pid} survived std timeout kill"
        );
    }

    #[tokio::test]
    async fn tokio_timeout_kills_sleeping_grandchild() {
        let mut cmd = sleeping_grandchild_tokio_cmd();
        let start = Instant::now();
        let out = run_tokio_with_timeout(&mut cmd, Duration::from_secs(3), OutputLimit::default())
            .await
            .expect("run_tokio_with_timeout should succeed");
        let elapsed = start.elapsed();

        assert!(out.timed_out, "expected command to time out");
        assert!(out.status.is_none(), "timed-out run must not report status");
        assert!(
            elapsed < Duration::from_secs(15),
            "timeout teardown took too long: {elapsed:?}"
        );

        let grandchild_pid = parse_grandchild_pid(&out.stdout);
        assert!(
            wait_until_dead(grandchild_pid, Duration::from_millis(500)),
            "grandchild PID {grandchild_pid} survived tokio timeout kill"
        );
    }

    #[test]
    fn guard_drop_kills_sleeping_grandchild() {
        let mut cmd = sleeping_grandchild_std_cmd(true);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let (mut child, guard) = spawn_std_in_tree(&mut cmd).expect("spawn_std_in_tree failed");
        let stdout = child.stdout.take().expect("stdout pipe missing");
        let mut reader = io::BufReader::new(stdout);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .expect("failed reading grandchild PID");
        let grandchild_pid: u32 = line
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("invalid grandchild PID {line:?}: {e}"));
        assert!(grandchild_pid > 0);
        assert!(
            is_pid_alive(grandchild_pid),
            "grandchild PID {grandchild_pid} should be alive before guard drop"
        );

        drop(guard);
        let _ = child.wait();

        assert!(
            wait_until_dead(grandchild_pid, Duration::from_millis(500)),
            "grandchild PID {grandchild_pid} survived guard drop"
        );
    }

    #[test]
    fn clean_exit_reaps_lingering_grandchild() {
        let mut cmd = sleeping_grandchild_std_cmd(false);
        let start = Instant::now();
        let out = run_std_with_timeout(&mut cmd, Duration::from_secs(10), OutputLimit::default())
            .expect("run_std_with_timeout should succeed");
        let elapsed = start.elapsed();

        assert!(!out.timed_out, "expected clean parent exit");
        assert!(
            out.status.is_some_and(|s| s.success()),
            "expected zero exit status, got {:?}",
            out.status
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "clean exit hung waiting on lingering grandchild: {elapsed:?}"
        );

        let grandchild_pid = parse_grandchild_pid(&out.stdout);
        assert!(
            wait_until_dead(grandchild_pid, Duration::from_millis(500)),
            "grandchild PID {grandchild_pid} survived clean parent exit"
        );
    }

    #[test]
    fn large_pipe_output_does_not_deadlock_and_respects_limit() {
        const TOTAL_BYTES: usize = 160 * 1024;
        const SMALL_LIMIT: usize = 4 * 1024;

        let mut full_cmd = noisy_std_cmd(TOTAL_BYTES);
        let full = run_std_with_timeout(
            &mut full_cmd,
            Duration::from_secs(15),
            OutputLimit::default(),
        )
        .expect("full std output capture failed");
        assert!(!full.timed_out);
        assert!(full.status.is_some_and(|s| s.success()));
        assert!(!full.stdout_truncated);
        assert!(!full.stderr_truncated);
        assert_eq!(full.stdout.len(), TOTAL_BYTES);
        assert_eq!(full.stderr.len(), TOTAL_BYTES);

        let mut bounded_cmd = noisy_std_cmd(TOTAL_BYTES);
        let bounded = run_std_with_timeout(
            &mut bounded_cmd,
            Duration::from_secs(15),
            OutputLimit {
                max_stdout_bytes: SMALL_LIMIT,
                max_stderr_bytes: SMALL_LIMIT,
            },
        )
        .expect("bounded std output capture failed");
        assert!(!bounded.timed_out);
        assert!(bounded.status.is_some_and(|s| s.success()));
        assert!(bounded.stdout_truncated);
        assert!(bounded.stderr_truncated);
        assert_eq!(bounded.stdout.len(), SMALL_LIMIT);
        assert_eq!(bounded.stderr.len(), SMALL_LIMIT);
    }

    #[tokio::test]
    async fn tokio_large_pipe_output_does_not_deadlock_and_respects_limit() {
        const TOTAL_BYTES: usize = 160 * 1024;
        const SMALL_LIMIT: usize = 4 * 1024;

        let mut bounded_cmd = noisy_tokio_cmd(TOTAL_BYTES);
        let bounded = run_tokio_with_timeout(
            &mut bounded_cmd,
            Duration::from_secs(15),
            OutputLimit {
                max_stdout_bytes: SMALL_LIMIT,
                max_stderr_bytes: SMALL_LIMIT,
            },
        )
        .await
        .expect("bounded tokio output capture failed");
        assert!(!bounded.timed_out);
        assert!(bounded.status.is_some_and(|s| s.success()));
        assert!(bounded.stdout_truncated);
        assert!(bounded.stderr_truncated);
        assert_eq!(bounded.stdout.len(), SMALL_LIMIT);
        assert_eq!(bounded.stderr.len(), SMALL_LIMIT);
    }

    #[test]
    fn append_bounded_tracks_exact_boundary() {
        let mut zero = DrainState::default();
        append_bounded(&mut zero, b"", 0);
        assert!(!zero.truncated);
        assert!(zero.bytes.is_empty());
        append_bounded(&mut zero, b"x", 0);
        assert!(zero.truncated);
        assert!(zero.bytes.is_empty());

        let mut exact = DrainState::default();
        append_bounded(&mut exact, b"abcd", 4);
        assert!(!exact.truncated);
        assert_eq!(exact.bytes, b"abcd");
        append_bounded(&mut exact, b"", 4);
        assert!(!exact.truncated);
        append_bounded(&mut exact, b"e", 4);
        assert!(exact.truncated);
        assert_eq!(exact.bytes, b"abcd");
    }
}

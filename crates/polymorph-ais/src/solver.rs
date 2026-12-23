//! The checker: a sandboxed SMT-LIB2 subprocess and the parsing of its verdict.
//!
//! Trust boundary: the *backend binary, pinned by digest* is trusted;
//! everything else (the proposer, the refiner, and this crate's logic) is untrusted.
//! The checker therefore runs the query exactly as written, in a scratch
//! directory it creates, with a scrubbed environment and a wall-clock kill, and
//! reports the solver's own words back verbatim in the transcript digest.
//!
//! One invocation can carry a whole round's obligations: scripts are separated
//! by `(echo "@@ais <index>")` markers and scoped by `push`/`pop`, so a round
//! costs one process instead of one per obligation. The per-obligation script is
//! still the artifact — the certificate carries it verbatim, and a re-check
//! replays it standalone.

use std::collections::VecDeque;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::smt::Query;
use crate::types::Probe;

/// Maximum stderr tail bytes retained for diagnostics.
pub const STDERR_TAIL_BYTES: usize = 4 * 1024;

/// Maximum stdout bytes retained in memory while draining to EOF.
const MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;

/// Chunk size for threaded pipe readers.
const DRAIN_CHUNK_BYTES: usize = 8 * 1024;

/// Bound on waiting for the direct child to be reaped after tree termination.
const CHILD_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Bound on waiting for pipe drainers after tree termination.
const DRAIN_JOIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Hard wall-clock cap for probing a solver binary's `--version` / `-version`.
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Result of running a subprocess inside the standalone sandbox.
#[derive(Debug, Clone)]
pub struct SandboxedOutput {
    /// Captured stdout bytes (bounded to avoid OOM; drained to EOF).
    pub stdout: Vec<u8>,
    /// True when stdout exceeded the retention cap.
    pub stdout_truncated: bool,
    /// Bounded tail of stderr bytes (at most [`STDERR_TAIL_BYTES`]).
    pub stderr_tail_bytes: Vec<u8>,
    /// Lossy UTF-8 rendering of `stderr_tail_bytes`.
    pub stderr_tail: String,
    /// Exit code when the process terminated without timing out.
    pub exit_code: Option<i32>,
    /// True when the wall-clock deadline fired and the process tree was killed.
    pub timed_out: bool,
    /// Wall clock elapsed in milliseconds.
    pub elapsed_ms: u64,
}

/// A solver's answer to one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sat {
    /// The negation is satisfiable: a counterexample exists.
    Sat,
    /// The negation is unsatisfiable: the obligation holds.
    Unsat,
    /// The solver could not decide (`unknown`).
    Unknown,
    /// The wall-clock kill fired before the solver answered.
    Timeout,
    /// The solver could not be started, crashed without a verdict, or emitted
    /// something that is not a verdict.
    Error(String),
}

/// One execution of one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverRun {
    /// The answer.
    pub sat: Sat,
    /// Model values, when `sat` and probes were requested.
    pub values: Vec<(String, String)>,
    /// Raw stdout of this query's segment (bounded).
    pub stdout: String,
    /// `sha256:` of the exact segment bytes.
    pub stdout_digest: String,
    /// Wall clock attributed to this query.
    pub elapsed_ms: u64,
    /// Process exit code, when the process exited on its own.
    pub exit_code: Option<i32>,
    /// `(reason-unknown ...)` text when the solver explained itself.
    pub reason_unknown: Option<String>,
}

/// One script in a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchItem {
    /// Self-contained SMT-LIB2, ending with `check-sat` (and `get-value` probes).
    pub script: String,
    /// Symbols to read from a model if the script is satisfiable.
    pub probes: Vec<Probe>,
}

/// Which solver to run, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverSpec {
    /// Command template. `{input}` is replaced by the query file path. Every
    /// other token is passed verbatim.
    pub command: Vec<String>,
    /// Hard wall-clock cap for one invocation.
    pub timeout: Duration,
}

impl SolverSpec {
    /// The default: `z3 -smt2 {input}`, resolved from `PATH`.
    pub fn z3(timeout: Duration) -> Self {
        Self {
            command: vec!["z3".into(), "-smt2".into(), "{input}".into()],
            timeout,
        }
    }

    /// A command line split on whitespace, with `{input}` preserved. Quotes are
    /// honoured so a path with spaces survives.
    pub fn from_command_line(line: &str, timeout: Duration) -> Result<Self, String> {
        let mut command = Vec::new();
        let mut cur = String::new();
        let mut quote: Option<char> = None;
        for c in line.chars() {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => cur.push(c),
                None if c == '"' || c == '\'' => quote = Some(c),
                None if c.is_whitespace() => {
                    if !cur.is_empty() {
                        command.push(std::mem::take(&mut cur));
                    }
                }
                None => cur.push(c),
            }
        }
        if quote.is_some() {
            return Err(format!("unbalanced quote in solver command {line:?}"));
        }
        if !cur.is_empty() {
            command.push(cur);
        }
        if command.is_empty() {
            return Err("solver command is empty".into());
        }
        if !command.iter().any(|t| t.contains("{input}")) {
            return Err(format!(
                "solver command {line:?} has no {{input}} placeholder; one is required so the query is passed as a file"
            ));
        }
        Ok(Self { command, timeout })
    }

    /// Resolve the executable the first token names (absolute or `PATH`).
    pub fn executable(&self) -> Result<PathBuf, String> {
        let first = self
            .command
            .first()
            .ok_or_else(|| "solver command is empty".to_string())?;
        let direct = Path::new(first);
        if direct.is_file() {
            return Ok(direct.to_path_buf());
        }
        which(first).ok_or_else(|| not_found_message(first))
    }
}

/// The error for a solver that is neither a file nor on `PATH`. For the
/// default solver it says how to install it, because the release binaries do
/// not bundle one.
fn not_found_message(first: &str) -> String {
    let mut message = format!("solver executable {first:?} was not found.");
    if first == "z3" {
        message.push_str(concat!(
            " The proof commands need the z3 SMT solver, which is not bundled.",
            " Install it (Windows: `scoop install z3`; macOS: `brew install z3`;",
            " Debian or Ubuntu: `sudo apt install z3`; or a release from",
            " https://github.com/Z3Prover/z3/releases) and check with `z3 --version`.",
        ));
    }
    message.push_str(concat!(
        " Where another solver is accepted, set POLYMORPH_AIS_SOLVER to a command",
        " line containing {input} (docs/PROOF.md, section 2).",
    ));
    message
}

/// Follow a scoop-style launcher shim to its target.
///
/// Scoop puts one identical launcher (`<name>.exe`) on `PATH` per app, next to
/// a `<name>.shim` text file whose `path = "..."` line names the real binary.
/// Pinning the launcher would give every shimmed solver the same digest — z3
/// and cvc5 would be indistinguishable to the backend check — and killing it
/// on a timeout need not stop the solver it started. So the target is pinned
/// and run directly. A shim that also passes `args` is left alone (its target
/// alone is not the command it runs), as is anything that is not a shim.
pub fn follow_shim(binary: &Path) -> PathBuf {
    let shim = binary.with_extension("shim");
    let Ok(text) = std::fs::read_to_string(&shim) else {
        return binary.to_path_buf();
    };
    let mut target = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "path" => target = Some(value.trim().trim_matches('"').to_string()),
            "args" if !value.trim().is_empty() => return binary.to_path_buf(),
            _ => {}
        }
    }
    match target.map(PathBuf::from) {
        Some(t) if t.is_file() => t,
        _ => binary.to_path_buf(),
    }
}

/// Look up `name` on `PATH` (Windows honours `PATHEXT`).
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|s| s.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        for ext in &exts {
            let with = dir.join(format!("{name}{ext}"));
            if with.is_file() {
                return Some(with);
            }
        }
    }
    None
}

/// A resolved checker: the executable, its digest and its self-reported version.
#[derive(Debug, Clone)]
pub struct Checker {
    /// The command template.
    pub spec: SolverSpec,
    /// Absolute path of the executable.
    pub binary: PathBuf,
    /// `sha256:` of the executable's bytes.
    pub binary_digest: String,
    /// First line of the version probe output, or `unknown`.
    pub version: String,
}

impl Checker {
    /// Resolve the executable and pin it. A launcher shim is followed to the
    /// binary it starts (see [`follow_shim`]), so the pin names the solver.
    pub fn resolve(spec: SolverSpec) -> Result<Self, String> {
        let binary = follow_shim(&spec.executable()?);
        let bytes = std::fs::read(&binary)
            .map_err(|e| format!("cannot read solver binary {}: {e}", binary.display()))?;
        let binary_digest = crate::cert::sha256_bytes(&bytes);
        let version = probe_version(&binary);
        Ok(Self {
            spec,
            binary,
            binary_digest,
            version,
        })
    }

    /// Run one query.
    pub fn run(&self, query: &Query) -> SolverRun {
        self.run_script(&query.text(), &query.probes)
    }

    /// Run one self-contained SMT-LIB2 script.
    pub fn run_script(&self, script: &str, probes: &[Probe]) -> SolverRun {
        let mut out = self.run_batch(&[BatchItem {
            script: script.to_string(),
            probes: probes.to_vec(),
        }]);
        out.pop().unwrap_or_else(|| SolverRun {
            sat: Sat::Error("the checker produced no output".into()),
            values: Vec::new(),
            stdout: String::new(),
            stdout_digest: crate::cert::sha256_tag(""),
            elapsed_ms: 0,
            exit_code: None,
            reason_unknown: None,
        })
    }

    /// Run a whole round in one process. Each item is wrapped in `push`/`pop`
    /// and announced with `(echo "@@ais <index>")`; the verdicts are matched to
    /// items by position.
    pub fn run_batch(&self, items: &[BatchItem]) -> Vec<SolverRun> {
        self.run_batch_with_seed(items, None)
    }

    /// Run a whole round in one process with an explicit `:random-seed` in the
    /// shared preamble, matching single-query replay. When `seed` is `None`,
    /// the seed is taken from the first item containing `(set-option :random-seed <n>)`.
    pub fn run_batch_with_seed(&self, items: &[BatchItem], seed: Option<u64>) -> Vec<SolverRun> {
        if items.is_empty() {
            return Vec::new();
        }
        let dir = match tempfile::Builder::new().prefix("ais-check-").tempdir() {
            Ok(d) => d,
            Err(e) => {
                return self.failure(
                    &format!("cannot create scratch directory: {e}"),
                    items.len(),
                )
            }
        };
        let script = build_batch_script(items, seed);
        let input = dir.path().join("round.smt2");
        if let Err(e) = std::fs::write(&input, script.as_bytes()) {
            return self.failure(&format!("cannot write query: {e}"), items.len());
        }

        let path_str = input.to_string_lossy().to_string();
        let args: Vec<String> = self
            .spec
            .command
            .iter()
            .skip(1)
            .map(|tok| tok.replace("{input}", &path_str))
            .collect();
        let out = match run_sandboxed(&self.binary, &args, dir.path(), self.spec.timeout) {
            Ok(o) => o,
            Err(e) => {
                return self.failure(
                    &format!("cannot start solver {}: {e}", self.binary.display()),
                    items.len(),
                );
            }
        };
        if out.timed_out {
            return items
                .iter()
                .map(|_| SolverRun {
                    sat: Sat::Timeout,
                    values: Vec::new(),
                    stdout: String::new(),
                    stdout_digest: crate::cert::sha256_tag(""),
                    elapsed_ms: out.elapsed_ms,
                    exit_code: None,
                    reason_unknown: None,
                })
                .collect();
        }

        let stdout = String::from_utf8_lossy(&out.stdout);
        let segments = split_segments(&stdout, items.len());
        let per_item = out.elapsed_ms / u64::try_from(items.len()).unwrap_or(1).max(1);
        items
            .iter()
            .zip(segments)
            .map(|(item, seg)| {
                parse_segment(
                    &seg,
                    &item.probes,
                    per_item,
                    out.exit_code,
                    &out.stderr_tail,
                )
            })
            .collect()
    }

    fn failure(&self, message: &str, n: usize) -> Vec<SolverRun> {
        (0..n)
            .map(|_| SolverRun {
                sat: Sat::Error(message.to_string()),
                values: Vec::new(),
                stdout: String::new(),
                stdout_digest: crate::cert::sha256_tag(""),
                elapsed_ms: 0,
                exit_code: None,
                reason_unknown: None,
            })
            .collect()
    }
}

/// Run `binary` with `args` inside `cwd` under a hard sandbox:
///
/// - Follows scoop-style launcher shims (`follow_shim`) so the real executable runs.
/// - Scrubs secret environment variables and limits inherited vars to a runtime allowlist.
/// - Places the child in an OS process tree (Unix process group or Windows Job Object
///   with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and hard-kills the whole tree on timeout
///   or after exit to reap orphaned descendants holding inherited pipes.
/// - Drains stdout and stderr concurrently on background threads so large outputs cannot
///   deadlock on full OS pipe buffers.
/// - Retains a bounded tail (at most [`STDERR_TAIL_BYTES`]) of stderr for diagnostics.
pub fn run_sandboxed(
    binary: &Path,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<SandboxedOutput, String> {
    run_sandboxed_with_env(binary, args, cwd, timeout, &[])
}

/// Variant of [`run_sandboxed`] that merges non-secret `extra_env` overrides
/// into the scrubbed child environment.
///
/// Any entry whose key matches the secret environment variable filter is
/// silently dropped so callers cannot bypass scrubbing.
pub fn run_sandboxed_with_env(
    binary: &Path,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    extra_env: &[(&str, &str)],
) -> Result<SandboxedOutput, String> {
    let resolved = follow_shim(binary);
    let mut cmd = Command::new(&resolved);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    scrub_env(&mut cmd);
    for (key, value) in extra_env {
        if !key.is_empty() && !is_secret_env_name(key) {
            cmd.env(key, value);
        }
    }

    let started = Instant::now();
    let (mut child, guard) = platform::spawn_in_tree(&mut cmd).map_err(|e| format!("{e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_state = Arc::new(Mutex::new(StdoutState::default()));
    let stderr_state = Arc::new(Mutex::new(StderrTail::new(STDERR_TAIL_BYTES)));

    let stdout_drainer = stdout_pipe.map(|pipe| {
        let state = Arc::clone(&stdout_state);
        spawn_drainer(pipe, move |chunk| {
            let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
            g.push(chunk, MAX_STDOUT_BYTES);
        })
    });
    let stderr_drainer = stderr_pipe.map(|pipe| {
        let state = Arc::clone(&stderr_state);
        spawn_drainer(pipe, move |chunk| {
            let mut g = state.lock().unwrap_or_else(|e| e.into_inner());
            g.push(chunk);
        })
    });

    let (exit_code, timed_out) = wait_tree_with_deadline(&mut child, &guard, timeout);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if let Some(d) = stdout_drainer {
        finish_drainer(d, DRAIN_JOIN_TIMEOUT);
    }
    if let Some(d) = stderr_drainer {
        finish_drainer(d, DRAIN_JOIN_TIMEOUT);
    }

    let stdout_taken = {
        let mut g = stdout_state.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *g)
    };
    let stderr_tail_bytes = {
        let mut g = stderr_state.lock().unwrap_or_else(|e| e.into_inner());
        g.take()
    };
    let stderr_tail = utf8_tail_string(&stderr_tail_bytes);

    Ok(SandboxedOutput {
        stdout: stdout_taken.bytes,
        stdout_truncated: stdout_taken.truncated,
        stderr_tail_bytes,
        stderr_tail,
        exit_code,
        timed_out,
        elapsed_ms,
    })
}

fn wait_tree_with_deadline(
    child: &mut std::process::Child,
    guard: &platform::TreeGuard,
    timeout: Duration,
) -> (Option<i32>, bool) {
    let deadline = Instant::now().checked_add(timeout);
    let mut poll = Duration::from_millis(1);
    let max_poll = Duration::from_millis(10);

    #[cfg(unix)]
    {
        let pid = child.id();
        let mut exited = false;
        loop {
            match platform::child_exited_nowait(pid) {
                Ok(true) => {
                    exited = true;
                    break;
                }
                Ok(false) => {
                    if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl {
                            break;
                        }
                        std::thread::sleep(dl.saturating_duration_since(now).min(poll));
                    } else {
                        std::thread::sleep(poll);
                    }
                    poll = (poll * 2).min(max_poll);
                }
                Err(_) => break,
            }
        }
        // Kill the process group while the direct child zombie still pins pgid,
        // preventing POSIX PID reuse before SIGKILL.
        let _ = guard.kill_tree();
        let status = wait_reap(child, CHILD_REAP_TIMEOUT);
        guard.disarm();
        if exited {
            (status.and_then(|s| s.code()), false)
        } else {
            (None, true)
        }
    }

    #[cfg(not(unix))]
    {
        let mut exit_status: Option<ExitStatus> = None;
        let mut did_timeout = false;
        loop {
            match child.try_wait() {
                Ok(Some(s)) => {
                    exit_status = Some(s);
                    break;
                }
                Ok(None) => {
                    if let Some(dl) = deadline {
                        let now = Instant::now();
                        if now >= dl {
                            did_timeout = true;
                            break;
                        }
                        std::thread::sleep(dl.saturating_duration_since(now).min(poll));
                    } else {
                        std::thread::sleep(poll);
                    }
                    poll = (poll * 2).min(max_poll);
                }
                Err(_) => {
                    did_timeout = true;
                    break;
                }
            }
        }
        // Tear down surviving descendants before joining drainers so inherited
        // pipe handles cannot block EOF.
        let _ = guard.kill_tree();
        if did_timeout {
            let _ = wait_reap(child, CHILD_REAP_TIMEOUT);
        }
        guard.disarm();
        (exit_status.and_then(|s| s.code()), did_timeout)
    }
}

fn wait_reap(child: &mut std::process::Child, timeout: Duration) -> Option<ExitStatus> {
    let Some(deadline) = Instant::now().checked_add(timeout) else {
        return child.wait().ok();
    };
    let mut poll = Duration::from_millis(1);
    let max_poll = Duration::from_millis(10);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                std::thread::sleep(deadline.saturating_duration_since(now).min(poll));
                poll = (poll * 2).min(max_poll);
            }
            Err(_) => return None,
        }
    }
}

#[derive(Default)]
struct StdoutState {
    bytes: Vec<u8>,
    truncated: bool,
}

impl StdoutState {
    fn push(&mut self, chunk: &[u8], limit: usize) {
        if self.bytes.len() >= limit {
            if !chunk.is_empty() {
                self.truncated = true;
            }
            return;
        }
        let remaining = limit - self.bytes.len();
        if chunk.len() <= remaining {
            self.bytes.extend_from_slice(chunk);
        } else {
            self.bytes.extend_from_slice(&chunk[..remaining]);
            self.truncated = true;
        }
    }
}

struct StderrTail {
    cap: usize,
    buf: VecDeque<u8>,
}

impl StderrTail {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            buf: VecDeque::new(),
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        if self.cap == 0 || chunk.is_empty() {
            return;
        }
        if chunk.len() >= self.cap {
            self.buf.clear();
            self.buf.extend(&chunk[chunk.len() - self.cap..]);
            return;
        }
        let overflow = (self.buf.len() + chunk.len()).saturating_sub(self.cap);
        for _ in 0..overflow {
            self.buf.pop_front();
        }
        self.buf.extend(chunk);
    }

    fn take(&mut self) -> Vec<u8> {
        let out: Vec<u8> = self.buf.iter().copied().collect();
        self.buf.clear();
        out
    }
}

fn utf8_tail_string(bytes: &[u8]) -> String {
    let mut start = 0;
    while start < bytes.len() && (bytes[start] & 0b1100_0000) == 0b1000_0000 {
        start += 1;
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

struct Drainer {
    handle: std::thread::JoinHandle<()>,
    done: mpsc::Receiver<()>,
}

fn spawn_drainer<R, F>(mut pipe: R, mut on_chunk: F) -> Drainer
where
    R: Read + Send + 'static,
    F: FnMut(&[u8]) + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = std::thread::spawn(move || {
        let mut buf = vec![0u8; DRAIN_CHUNK_BYTES];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => on_chunk(&buf[..n]),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(());
    });
    Drainer { handle, done: rx }
}

fn finish_drainer(drainer: Drainer, timeout: Duration) {
    if drainer.done.recv_timeout(timeout).is_ok() {
        let _ = drainer.handle.join();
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

    // SAFETY: Win32 job object handles are not thread-affine and access is
    // serialized by the Mutex inside TreeGuard.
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
            // SAFETY: JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a plain C struct.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: job.handle is live and info outlives the call.
            let ok = unsafe {
                SetInformationJobObject(
                    job.handle,
                    JobObjectExtendedLimitInformation,
                    (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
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
            // SAFETY: both handles are valid and live for the duration of the call.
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
            // SAFETY: self.handle is an owned live job handle.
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
                // SAFETY: self.handle remains valid until CloseHandle below.
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                }
                self.terminated = true;
            }
            // SAFETY: self.handle is uniquely owned and closed once.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }

    pub(crate) struct TreeGuard {
        job: Mutex<Option<WinJob>>,
    }

    impl TreeGuard {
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

    pub(crate) fn spawn_in_tree(
        cmd: &mut std::process::Command,
    ) -> io::Result<(std::process::Child, TreeGuard)> {
        let mut job = WinJob::create()?;
        let mut child = cmd.spawn()?;
        let raw_handle = child.as_raw_handle() as HANDLE;
        if let Err(err) = job.assign(raw_handle) {
            job.disarm();
            match child.try_wait() {
                Ok(Some(_)) => {
                    return Ok((
                        child,
                        TreeGuard {
                            job: Mutex::new(None),
                        },
                    ));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err);
                }
            }
        }
        Ok((
            child,
            TreeGuard {
                job: Mutex::new(Some(job)),
            },
        ))
    }
}

#[cfg(unix)]
mod platform {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(crate) struct TreeGuard {
        pgid: i32,
        active: AtomicBool,
    }

    impl TreeGuard {
        pub(crate) fn kill_tree(&self) -> io::Result<()> {
            if !self.active.swap(false, Ordering::AcqRel) {
                return Ok(());
            }
            if self.pgid <= 1 {
                return Ok(());
            }
            // SAFETY: pgid > 1 ensures -pgid never addresses pid 0 or -1.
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

    impl Drop for TreeGuard {
        fn drop(&mut self) {
            let _ = self.kill_tree();
        }
    }

    pub(crate) fn child_exited_nowait(pid: u32) -> io::Result<bool> {
        let Ok(pid_i32) = i32::try_from(pid) else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "pid overflow"));
        };
        // SAFETY: siginfo_t is a plain C struct; zero-init ensures si_pid() == 0 if waitid leaves it unset.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            // SAFETY: waitid with WEXITED | WNOHANG | WNOWAIT peeks exit state without reaping.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid_i32 as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                // SAFETY: waitid returned 0 and populated `info`; si_pid() reads the union field for exited children.
                return Ok(unsafe { info.si_pid() } != 0);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                return Ok(true);
            }
            return Err(err);
        }
    }

    pub(crate) fn spawn_in_tree(
        cmd: &mut std::process::Command,
    ) -> io::Result<(std::process::Child, TreeGuard)> {
        cmd.process_group(0);
        let child = cmd.spawn()?;
        let pgid = i32::try_from(child.id()).unwrap_or(0);
        Ok((
            child,
            TreeGuard {
                pgid,
                active: AtomicBool::new(pgid > 1),
            },
        ))
    }
}

/// Build the combined batch SMT-LIB2 script with optional `:random-seed` parity.
pub(crate) fn build_batch_script(items: &[BatchItem], seed: Option<u64>) -> String {
    let resolved_seed = seed.or_else(|| {
        items
            .iter()
            .find_map(|item| extract_random_seed(&item.script))
    });
    let mut script = String::new();
    script.push_str("(set-logic ALL)\n");
    if let Some(s) = resolved_seed {
        script.push_str(&format!("(set-option :random-seed {s})\n"));
    }
    script.push_str("(set-option :print-success false)\n");
    for (i, item) in items.iter().enumerate() {
        // The item's own preamble (`set-logic`/`set-option`) is global-only in
        // SMT-LIB2, so it is stripped here and re-applied once above.
        let body = strip_preamble(&item.script);
        script.push_str(&format!(
            "(echo \"@@ais {i}\")\n(push 1)\n{body}\n(pop 1)\n"
        ));
    }
    script
}

/// Extract the numeric argument from `(set-option :random-seed <n>)` if present.
fn extract_random_seed(script: &str) -> Option<u64> {
    for line in script.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("(set-option :random-seed") {
            let num = rest.trim().strip_suffix(')')?.trim();
            if let Ok(seed) = num.parse::<u64>() {
                return Some(seed);
            }
        }
    }
    None
}

/// Drop `set-logic`/`set-option` lines: they are global and already emitted.
fn strip_preamble(script: &str) -> String {
    script
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !(t.starts_with("(set-logic") || t.starts_with("(set-option"))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Cut the batch stdout into per-item segments using the `@@ais <n>` markers.
fn split_segments(stdout: &str, n: usize) -> Vec<String> {
    let mut segments = vec![String::new(); n];
    let mut cur: Option<usize> = None;
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("@@ais ") {
            if let Ok(i) = rest.trim().parse::<usize>() {
                cur = if i < n { Some(i) } else { None };
                continue;
            }
        }
        if let Some(i) = cur {
            segments[i].push_str(line);
            segments[i].push('\n');
        }
    }
    segments
}

fn parse_segment(
    segment: &str,
    probes: &[Probe],
    elapsed_ms: u64,
    exit_code: Option<i32>,
    stderr_tail: &str,
) -> SolverRun {
    let stdout = truncate(segment.to_string(), 64 * 1024);
    let stdout_digest = crate::cert::sha256_tag(&stdout);
    // `success` and `unsupported` are SMT-LIB2's standard replies to commands
    // other than `check-sat` (cvc5 answers `unsupported` to z3's `:timeout`
    // option); they are never a verdict, so the verdict is the first other line.
    let first = stdout
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && *l != "success" && *l != "unsupported")
        .unwrap_or("");
    let reason_unknown = stdout
        .lines()
        .find(|l| l.contains(":reason-unknown"))
        .map(|l| l.trim().to_string());
    let sat = match first {
        "sat" => Sat::Sat,
        "unsat" => Sat::Unsat,
        "unknown" => Sat::Unknown,
        other => {
            let trimmed_stderr = stderr_tail.trim();
            let detail = if trimmed_stderr.is_empty() {
                format!("solver produced no verdict (first line {other:?})")
            } else {
                format!(
                    "solver produced no verdict (first line {other:?}; stderr tail: {trimmed_stderr})"
                )
            };
            return SolverRun {
                sat: Sat::Error(detail),
                values: Vec::new(),
                stdout,
                stdout_digest,
                elapsed_ms,
                exit_code,
                reason_unknown,
            };
        }
    };
    let values = if sat == Sat::Sat {
        parse_values(&stdout, probes)
    } else {
        Vec::new()
    };
    SolverRun {
        sat,
        values,
        stdout,
        stdout_digest,
        elapsed_ms,
        exit_code,
        reason_unknown,
    }
}

/// Standalone secret environment variable matcher (ASCII case-insensitive).
pub(crate) fn is_secret_env_name(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "API_KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PRIVATE_KEY",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "NPM_TOKEN",
        "PYPI_TOKEN",
        "CARGO_REGISTRY_TOKEN",
        "DOCKER_PASSWORD",
        "OPENAI_KEY",
        "ANTHROPIC_KEY",
        "GEMINI_KEY",
        "HF_TOKEN",
        "HUGGING_FACE_HUB_TOKEN",
        "POLYMORPH_LEDGER_SIGNING_KEY",
    ];
    const SUFFIXES: &[&str] = &[
        "_API_KEY",
        "_TOKEN",
        "_SECRET",
        "_PASSWORD",
        "_PASSWD",
        "_PRIVATE_KEY",
        "_ACCESS_KEY",
        "_SECRET_KEY",
        "_AUTH_TOKEN",
        "_BEARER",
    ];
    const PREFIXES: &[&str] = &[
        "AWS_",
        "AZURE_",
        "GCP_",
        "OPENAI_",
        "ANTHROPIC_",
        "GEMINI_",
        "GOOGLE_API_",
        "DEEPSEEK_",
        "GROQ_",
        "OPENROUTER_",
        "ZAI_",
        "OPENCODE_",
        "XAI_",
        "MISTRAL_",
        "COHERE_",
        "TOGETHER_",
        "PERPLEXITY_",
        "FIREWORKS_",
    ];
    let upper = name.to_ascii_uppercase();
    EXACT.contains(&upper.as_str())
        || SUFFIXES.iter().any(|s| upper.ends_with(s))
        || PREFIXES.iter().any(|p| upper.starts_with(p))
}

/// Minimal environment so a sandboxed verifier cannot read secrets: allowlist
/// only essential runtime variables and explicitly drop any secret pattern.
fn scrub_env(cmd: &mut Command) {
    cmd.env_clear();
    for key in [
        "PATH",
        "PATHEXT",
        "SystemRoot",
        "SystemDrive",
        "windir",
        "COMSPEC",
        "INCLUDE",
        "LIB",
        "TEMP",
        "TMP",
        "TMPDIR",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramFiles",
        "ProgramData",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "HOME",
        "USER",
        "USERNAME",
        "SHELL",
        "TERM",
        "LANG",
        "TZ",
        "XDG_CONFIG_HOME",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if !is_secret_env_name(key) {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
    }
}

fn probe_version(binary: &Path) -> String {
    let dir = tempfile::Builder::new().prefix("ais-probe-").tempdir().ok();
    let fallback = std::env::temp_dir();
    let cwd = dir.as_ref().map(|d| d.path()).unwrap_or(fallback.as_path());
    probe_version_with_timeout(binary, cwd, VERSION_PROBE_TIMEOUT)
}

fn probe_version_with_timeout(binary: &Path, cwd: &Path, timeout: Duration) -> String {
    // `-version` is Z3's spelling; cvc5 uses `--version`. Try both inside the
    // sandbox (scrubbed env, bounded timeout, process-tree reaping) so probing
    // an untrusted binary never leaks ambient secrets or hangs indefinitely.
    for flag in ["-version", "--version"] {
        let args = [flag.to_string()];
        if let Ok(out) = run_sandboxed(binary, &args, cwd, timeout) {
            if out.timed_out {
                return "unknown".into();
            }
            let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if let Some(first) = text.lines().next() {
                if !first.is_empty() {
                    return first.to_string();
                }
            }
        }
    }
    "unknown".into()
}

fn truncate(mut s: String, cap: usize) -> String {
    if s.len() > cap {
        let mut cut = cap;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}

/// Parse the `get-value` reply: `((i 3) (r (- 6)) (a ((as const (Array Int Int)) 0)))`.
/// Returns `(symbol, rendered-value)` pairs for the probes that appeared.
pub fn parse_values(stdout: &str, probes: &[Probe]) -> Vec<(String, String)> {
    let Some(sexpr) = first_sexpr_after(stdout, "sat") else {
        return Vec::new();
    };
    let Some(items) = sexpr_list(&sexpr) else {
        return Vec::new();
    };
    let wanted: std::collections::BTreeSet<&str> =
        probes.iter().map(|p| p.symbol.as_str()).collect();
    let mut out = Vec::new();
    for item in items {
        let Some(pair) = sexpr_list(&item) else {
            continue;
        };
        if pair.len() < 2 {
            continue;
        }
        let sym = pair[0].trim();
        if !wanted.contains(sym) {
            continue;
        }
        out.push((sym.to_string(), simplify_value(pair[1].trim())));
    }
    out
}

/// Find the first balanced s-expression that starts after the verdict line.
fn first_sexpr_after(stdout: &str, verdict: &str) -> Option<String> {
    let lines: Vec<&str> = stdout.lines().collect();
    let start = lines.iter().position(|l| l.trim() == verdict)?;
    let rest = lines[start + 1..].join("\n");
    let rest = rest.trim_start();
    if !rest.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(rest[..=i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

/// Split one level of a parenthesized list into its elements.
fn sexpr_list(s: &str) -> Option<Vec<String>> {
    let s = s.trim();
    if !s.starts_with('(') || !s.ends_with(')') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut cur = String::new();
    for c in inner.chars() {
        match c {
            '(' => {
                depth += 1;
                cur.push(c);
            }
            ')' => {
                depth -= 1;
                cur.push(c);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Some(out)
}

/// Read a value s-expression as a source-level literal where possible:
/// `3` → `3`, `(- 6)` → `-6`, `true` → `true`, anything else kept verbatim.
fn simplify_value(v: &str) -> String {
    let v = v.trim();
    if let Ok(n) = v.parse::<i64>() {
        return n.to_string();
    }
    if let Some(items) = sexpr_list(v) {
        if items.len() == 2 && items[0] == "-" {
            if let Ok(n) = items[1].parse::<i64>() {
                return (-n).to_string();
            }
        }
    }
    v.to_string()
}

/// Write a script verbatim to a scratch file and run it standalone. Used by the
/// certificate replay, which must send exactly the bytes the certificate carries.
/// The replay gets the same sandbox as a batch: scratch directory, scrubbed
/// environment, wall-clock kill.
pub fn run_verbatim(checker: &Checker, script: &str) -> Option<SolverRun> {
    let dir = tempfile::Builder::new()
        .prefix("ais-replay-")
        .tempdir()
        .ok()?;
    let input = dir.path().join("replay.smt2");
    std::fs::write(&input, script).ok()?;
    let path = input.to_string_lossy().to_string();
    let args: Vec<String> = checker
        .spec
        .command
        .iter()
        .skip(1)
        .map(|tok| tok.replace("{input}", &path))
        .collect();
    let out = run_sandboxed(&checker.binary, &args, dir.path(), checker.spec.timeout).ok()?;
    if out.timed_out {
        return Some(SolverRun {
            sat: Sat::Timeout,
            values: Vec::new(),
            stdout: String::new(),
            stdout_digest: crate::cert::sha256_tag(""),
            elapsed_ms: out.elapsed_ms,
            exit_code: None,
            reason_unknown: None,
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Some(parse_segment(
        &stdout,
        &[],
        out.elapsed_ms,
        out.exit_code,
        &out.stderr_tail,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_default_solver_says_how_to_install_it() {
        let message = not_found_message("z3");
        assert!(message.contains("\"z3\" was not found"), "{message}");
        assert!(message.contains("brew install z3"), "{message}");
        assert!(message.contains("z3 --version"), "{message}");
        assert!(message.contains("POLYMORPH_AIS_SOLVER"), "{message}");
        assert!(!message.contains("  "), "{message}");
    }

    #[test]
    fn a_missing_custom_solver_gets_no_install_advice() {
        let message = not_found_message("cvc5");
        assert!(message.contains("\"cvc5\" was not found"), "{message}");
        assert!(!message.contains("install"), "{message}");
        assert!(message.contains("POLYMORPH_AIS_SOLVER"), "{message}");
    }

    #[test]
    fn batch_preamble_emits_random_seed_explicit_and_inferred() {
        let items = vec![BatchItem {
            script: "(set-logic ALL)\n(set-option :random-seed 1337)\n(set-option :print-success false)\n(check-sat)\n".into(),
            probes: Vec::new(),
        }];
        let explicit = build_batch_script(&items, Some(42));
        assert!(
            explicit.contains("(set-option :random-seed 42)\n"),
            "{explicit}"
        );
        assert!(
            !explicit.contains("1337"),
            "explicit seed must override item preamble: {explicit}"
        );

        let inferred = build_batch_script(&items, None);
        assert!(
            inferred.contains("(set-option :random-seed 1337)\n"),
            "{inferred}"
        );
        let no_seed = build_batch_script(
            &[BatchItem {
                script: "(check-sat)\n".into(),
                probes: Vec::new(),
            }],
            None,
        );
        assert!(!no_seed.contains(":random-seed"), "{no_seed}");
    }

    #[test]
    fn secret_env_matcher_catches_standard_patterns() {
        for name in [
            "OPENAI_API_KEY",
            "CUSTOM_API_KEY",
            "my_service_token",
            "APP_SECRET",
            "DB_PASSWORD",
            "DEPLOY_PRIVATE_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AZURE_CLIENT_SECRET",
            "GCP_PROJECT_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GITHUB_TOKEN",
            "GH_TOKEN",
        ] {
            assert!(is_secret_env_name(name), "expected secret match: {name}");
        }
        for name in ["PATH", "HOME", "RUSTUP_HOME", "CARGO_HOME", "TEMP", "TMP"] {
            assert!(
                !is_secret_env_name(name),
                "essential runtime var must not match secret rule: {name}"
            );
        }
    }

    #[test]
    fn stderr_tail_retains_bounded_utf8_suffix() {
        let mut tail = StderrTail::new(STDERR_TAIL_BYTES);
        let prefix = format!("UNIQUE-HEAD-0001\n{}", "x".repeat(6000));
        let suffix = "TAIL-MARKER-99";
        tail.push(prefix.as_bytes());
        tail.push(suffix.as_bytes());
        let bytes = tail.take();
        assert_eq!(bytes.len(), STDERR_TAIL_BYTES);
        let rendered = utf8_tail_string(&bytes);
        assert!(rendered.ends_with(suffix), "missing tail marker");
        assert!(!rendered.contains("UNIQUE-HEAD-0001"));
    }

    #[test]
    fn parse_segment_surfaces_stderr_tail_on_missing_verdict() {
        let run = parse_segment("", &[], 12, Some(2), "fatal solver error\n");
        match run.sat {
            Sat::Error(msg) => assert!(msg.contains("fatal solver error"), "{msg}"),
            other => panic!("expected Sat::Error, got {other:?}"),
        }
    }

    #[test]
    fn probe_version_scrubs_env_and_enforces_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("probe_bin.rs");
        let exe = dir.path().join(if cfg!(windows) {
            "probe_bin.exe"
        } else {
            "probe_bin"
        });
        std::fs::write(
            &src,
            r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-version") {
        if std::env::var_os("POLYMORPH_PROBE_SECRET_TOKEN").is_some() {
            println!("LEAKED");
        } else {
            println!("stub-solver 1.2.3");
        }
    }
}
"#,
        )
        .unwrap();
        let status = Command::new("rustc")
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .expect("rustc must compile version probe test binary");
        assert!(status.success(), "failed to compile version probe binary");

        std::env::set_var("POLYMORPH_PROBE_SECRET_TOKEN", "should-be-scrubbed");
        let ver = probe_version_with_timeout(&exe, dir.path(), Duration::from_secs(5));
        std::env::remove_var("POLYMORPH_PROBE_SECRET_TOKEN");
        assert_eq!(ver, "stub-solver 1.2.3");

        let hang_src = dir.path().join("hang_bin.rs");
        let hang_exe = dir.path().join(if cfg!(windows) {
            "hang_bin.exe"
        } else {
            "hang_bin"
        });
        std::fs::write(
            &hang_src,
            "fn main() { std::thread::sleep(std::time::Duration::from_secs(10)); }\n",
        )
        .unwrap();
        let status = Command::new("rustc")
            .arg(&hang_src)
            .arg("-o")
            .arg(&hang_exe)
            .status()
            .expect("rustc must compile hanging probe test binary");
        assert!(status.success(), "failed to compile hanging probe binary");

        let started = Instant::now();
        let timed = probe_version_with_timeout(&hang_exe, dir.path(), Duration::from_millis(250));
        assert_eq!(timed, "unknown");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "probe_version did not enforce timeout: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn run_sandboxed_with_env_allows_non_secret_and_drops_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("env_check.rs");
        let exe = dir.path().join(if cfg!(windows) {
            "env_check.exe"
        } else {
            "env_check"
        });
        std::fs::write(
            &src,
            r#"
fn main() {
    let ok = std::env::var("POLYMORPH_BUILD_VAR").unwrap_or_default();
    let bad1 = std::env::var_os("OPENAI_API_KEY").is_some();
    let bad2 = std::env::var_os("CUSTOM_SECRET_TOKEN").is_some();
    println!("ok={ok};bad1={bad1};bad2={bad2}");
}
"#,
        )
        .unwrap();
        let status = Command::new("rustc")
            .arg(&src)
            .arg("-o")
            .arg(&exe)
            .status()
            .expect("rustc must compile env check binary");
        assert!(status.success(), "failed to compile env check binary");

        let out = run_sandboxed_with_env(
            &exe,
            &[],
            dir.path(),
            Duration::from_secs(5),
            &[
                ("POLYMORPH_BUILD_VAR", "enabled"),
                ("OPENAI_API_KEY", "must-not-leak"),
                ("CUSTOM_SECRET_TOKEN", "must-not-leak"),
            ],
        )
        .expect("run_sandboxed_with_env should succeed");
        assert_eq!(out.exit_code, Some(0));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(stdout.trim(), "ok=enabled;bad1=false;bad2=false");
    }
}

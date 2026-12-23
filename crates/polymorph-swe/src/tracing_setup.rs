//! Tracing setup: stderr ANSI layer for humans + JSON daily-rolling file layer for forensics,
//! private directory/file permissions on Unix, secrets never logged.
//!
//! The secrecy guarantee is STRUCTURAL (key material never enters an event)
//! plus MECHANICAL (the `secrets_never_logged` test below scans every
//! workspace `.rs` file for multi-line tracing-macro invocations mentioning
//! secret key material).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::{fmt, prelude::*, EnvFilter, Layer};

/// Log-file retention: a week of daily forensics, then the roller deletes.
/// Used by the builder below AND pinned by test — bump in one place.
pub(crate) const RETENTION_FILES: usize = 7;

/// Log file prefix passed to the rolling appender and matched when tightening permissions.
const LOG_FILE_PREFIX: &str = "polymorph";

/// Console filter when `RUST_LOG` is unset: warnings and up, except the model
/// client's stream reader, which is held to errors.
const CONSOLE_FILTER: &str = "warn,genai::adapter::adapters::openai::streamer=error";

/// Held guards — dropping the file guard loses buffered log lines.
/// `main` must keep this alive for the whole process.
pub struct LoggingGuards {
    _file: tracing_appender::non_blocking::WorkerGuard,
}

/// Thin wrapper around `RollingFileAppender` that enforces private file
/// permissions (`0o600` on Unix) when the initial log file or a new daily
/// rotation file is created.
struct PrivateRollingWriter {
    inner: RollingFileAppender,
    log_dir: PathBuf,
    last_tightened_day: Option<u64>,
}

impl PrivateRollingWriter {
    fn new(inner: RollingFileAppender, log_dir: PathBuf) -> Self {
        tighten_log_files(&log_dir);
        Self {
            inner,
            log_dir,
            last_tightened_day: None,
        }
    }

    fn maybe_tighten(&mut self) {
        let day = current_utc_day();
        if self.last_tightened_day != Some(day) {
            tighten_log_files(&self.log_dir);
            self.last_tightened_day = Some(day);
        }
    }
}

impl Write for PrivateRollingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.maybe_tighten();
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn current_utc_day() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 86_400)
        .unwrap_or(0)
}

fn tighten_log_files(log_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(log_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_log = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.starts_with(LOG_FILE_PREFIX));
        if is_log {
            let _ = polymorph_core::repo_lock::set_private_file_perms(&path);
        }
    }
}

/// Build the combined subscriber.
/// - When `enable_stderr` is true (CLI modes), stderr ANSI prints for humans.
/// - When false (non-CLI callers), the stderr layer is omitted so background library logs
///   (e.g. genai streamer warnings) stay off the caller's output.
/// - Rolling JSON file logs always record forensics in `log_dir` (`0o700` dir / `0o600` files on Unix).
pub fn build_subscriber(
    log_dir: &Path,
    enable_stderr: bool,
) -> anyhow::Result<(impl tracing::Subscriber + Send + Sync, LoggingGuards)> {
    polymorph_core::repo_lock::ensure_private_dir(log_dir)
        .map_err(|e| anyhow::anyhow!("cannot create log dir {}: {e}", log_dir.display()))?;
    let file_appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(LOG_FILE_PREFIX)
        .max_log_files(RETENTION_FILES)
        .build(log_dir)
        .map_err(|e| anyhow::anyhow!("cannot open log files in {}: {e}", log_dir.display()))?;
    let private_writer = PrivateRollingWriter::new(file_appender, log_dir.to_path_buf());
    let (file_writer, file_guard) = tracing_appender::non_blocking(private_writer);

    let stderr_layer = if enable_stderr {
        // The model client's stream reader warns once per content-free chunk,
        // which some gateways send by the hundred. Those lines stay in the
        // log file; the console shows that module's errors only.
        let stderr_filter =
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(CONSOLE_FILTER));
        Some(
            fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(stderr_filter),
        )
    } else {
        None
    };

    // File layer floor is DEBUG for polymorph targets (forensics needs the trail
    // even when the console stays quiet); an explicit RUST_LOG overrides
    // both layers identically.
    let file_filter = std::env::var("RUST_LOG")
        .ok()
        .and_then(|v| EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| EnvFilter::new("polymorph=debug,warn"));

    let subscriber = tracing_subscriber::registry().with(stderr_layer).with(
        fmt::layer()
            .json()
            .with_writer(file_writer)
            .with_filter(file_filter),
    );
    Ok((subscriber, LoggingGuards { _file: file_guard }))
}

/// Default log dir: `./.polymorph/logs`.
pub fn default_log_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(".polymorph").join("logs")
}

/// Scan Rust source `content` for any single-line or multi-line tracing macro
/// invocation mentioning secret key material unless explicitly tagged
/// `GREP_GUARD_SELF_OK`.
///
/// Respects `//` line comments, nested `/* ... */` block comments, regular
/// strings `"..."`, byte strings `b"..."`, raw strings `r#"..."#` / `br#"..."#`,
/// and character literals while balancing `( )`, `[ ]`, and `{ }`.
#[cfg(test)]
fn find_secret_log_violations(path: &Path, content: &str) -> Vec<String> {
    let needle: String = concat!("api_", "key").into();
    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut violations = Vec::new();
    let mut i = 0;

    while i < len {
        // Skip line comments, nested block comments, strings, raw strings, and char literals.
        if let Some(next) = skip_comment_or_literal(bytes, i) {
            i = next;
            continue;
        }

        // Check for a tracing macro invocation at an identifier boundary (allowing leading `::`).
        if is_ident_start(bytes[i]) {
            let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
            let prev_is_path = i >= 2
                && bytes[i - 1] == b':'
                && bytes[i - 2] == b':'
                && !(i == 2 || (i > 2 && !is_ident_continue(bytes[i - 3])));
            let macro_start_candidate =
                if i >= 2 && bytes[i - 1] == b':' && bytes[i - 2] == b':' && !prev_is_path {
                    i - 2
                } else {
                    i
                };
            if !prev_is_ident && !prev_is_path {
                if let Some((macro_start, open_idx, open_delim)) =
                    match_tracing_macro(bytes, i, macro_start_candidate)
                {
                    if let Some(end_idx) = find_balanced_end(bytes, open_idx, open_delim) {
                        let span = &content[macro_start..=end_idx];
                        let line_end = content[macro_start..]
                            .find('\n')
                            .map(|off| macro_start + off)
                            .unwrap_or(len);
                        let start_line = &content[macro_start..line_end];
                        let tail_line_end = content[end_idx..]
                            .find('\n')
                            .map(|off| end_idx + off)
                            .unwrap_or(len);
                        let end_line_tail = &content[end_idx..tail_line_end];
                        let is_exempt = span.contains("GREP_GUARD_SELF_OK")
                            || start_line.contains("GREP_GUARD_SELF_OK")
                            || end_line_tail.contains("GREP_GUARD_SELF_OK");
                        if !is_exempt && span.contains(&needle) {
                            let line_no = content[..macro_start]
                                .bytes()
                                .filter(|&b| b == b'\n')
                                .count()
                                + 1;
                            let snippet = span.lines().next().unwrap_or(span).trim();
                            violations.push(format!("{}:{line_no}: {snippet}", path.display()));
                        }
                        i = end_idx + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }

    violations
}

#[cfg(test)]
fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[cfg(test)]
fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
fn match_tracing_macro(
    bytes: &[u8],
    ident_start: usize,
    macro_start: usize,
) -> Option<(usize, usize, u8)> {
    const NAMES: &[&[u8]] = &[
        b"trace_span",
        b"debug_span",
        b"info_span",
        b"warn_span",
        b"error_span",
        b"trace",
        b"debug",
        b"info",
        b"warn",
        b"error",
        b"event",
        b"span",
    ];

    let skip_ws = |mut idx: usize| {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        idx
    };

    let mut j = ident_start;
    // Optional `tracing ::` prefix (with optional whitespace around `::`).
    let after_name = if bytes[j..].starts_with(b"tracing")
        && bytes.get(j + 7).is_some_and(|&b| !is_ident_continue(b))
    {
        let mut k = skip_ws(j + 7);
        if bytes.get(k..k + 2) != Some(b"::") {
            return None;
        }
        k = skip_ws(k + 2);
        j = k;
        NAMES
            .iter()
            .find(|pat| {
                bytes[j..].starts_with(pat)
                    && bytes
                        .get(j + pat.len())
                        .is_some_and(|&b| !is_ident_continue(b))
            })
            .map(|pat| j + pat.len())?
    } else {
        NAMES
            .iter()
            .find(|pat| {
                bytes[j..].starts_with(pat)
                    && bytes
                        .get(j + pat.len())
                        .is_some_and(|&b| !is_ident_continue(b))
            })
            .map(|pat| j + pat.len())?
    };

    let bang_idx = skip_ws(after_name);
    if bytes.get(bang_idx) != Some(&b'!') {
        return None;
    }
    let open_idx = skip_ws(bang_idx + 1);
    if open_idx < bytes.len() && matches!(bytes[open_idx], b'(' | b'[' | b'{') {
        Some((macro_start, open_idx, bytes[open_idx]))
    } else {
        None
    }
}

#[cfg(test)]
fn find_balanced_end(bytes: &[u8], open_idx: usize, open_delim: u8) -> Option<usize> {
    let mut stack = vec![closing_delim(open_delim)];
    let mut i = open_idx + 1;
    while i < bytes.len() {
        if let Some(next) = skip_comment_or_literal(bytes, i) {
            i = next;
            continue;
        }
        let b = bytes[i];
        match b {
            b'(' | b'[' | b'{' => stack.push(closing_delim(b)),
            b')' | b']' | b'}' => {
                if stack.last() == Some(&b) {
                    stack.pop();
                    if stack.is_empty() {
                        return Some(i);
                    }
                } else {
                    return None;
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[cfg(test)]
fn closing_delim(open: u8) -> u8 {
    match open {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        other => other,
    }
}

#[cfg(test)]
fn skip_comment_or_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let b = bytes[i];

    // `//` line comment.
    if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
        let mut j = i + 2;
        while j < len && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }

    // Nested `/* ... */` block comment.
    if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
        let mut j = i + 2;
        let mut depth = 1usize;
        while j + 1 < len && depth > 0 {
            if bytes[j] == b'/' && bytes[j + 1] == b'*' {
                depth += 1;
                j += 2;
            } else if bytes[j] == b'*' && bytes[j + 1] == b'/' {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(if depth == 0 { j } else { len });
    }

    // Raw string literal: `r#"..."#` or `br#"..."#` (or `cr#"..."#`).
    if let Some(after_raw) = try_skip_raw_string(bytes, i) {
        return Some(after_raw);
    }

    // Byte / C-string / regular string literal: `b"..."`, `c"..."`, or `"..."`.
    if b == b'"'
        || ((b == b'b' || b == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'"'
            && !(i > 0 && is_ident_continue(bytes[i - 1])))
    {
        let mut j = if b == b'"' { i + 1 } else { i + 2 };
        while j < len {
            if bytes[j] == b'\\' {
                j = (j + 2).min(len);
                continue;
            }
            if bytes[j] == b'"' {
                return Some(j + 1);
            }
            j += 1;
        }
        return Some(len);
    }

    // Character / byte-char literal (avoids swallowing Rust lifetimes like `'a`).
    if b == b'\'' || (b == b'b' && i + 1 < len && bytes[i + 1] == b'\'') {
        if let Some(after_char) = try_skip_char_literal(bytes, i) {
            return Some(after_char);
        }
    }

    None
}

#[cfg(test)]
fn try_skip_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let prev_is_ident = i > 0 && is_ident_continue(bytes[i - 1]);
    if prev_is_ident {
        return None;
    }
    let r_pos = if bytes[i] == b'r' {
        i
    } else if matches!(bytes[i], b'b' | b'c') && i + 1 < len && bytes[i + 1] == b'r' {
        i + 1
    } else {
        return None;
    };
    let mut j = r_pos + 1;
    let mut hashes = 0usize;
    while j < len && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= len || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    while j < len {
        if bytes[j] == b'"' && j + hashes < len {
            let mut ok = true;
            for k in 1..=hashes {
                if bytes[j + k] != b'#' {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some(j + hashes + 1);
            }
        }
        j += 1;
    }
    Some(len)
}

#[cfg(test)]
fn try_skip_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let q_pos = if bytes[i] == b'\'' {
        i
    } else if bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
        if i > 0 && is_ident_continue(bytes[i - 1]) {
            return None;
        }
        i + 1
    } else {
        return None;
    };
    let start = q_pos + 1;
    if start >= len {
        return None;
    }
    if bytes[start] == b'\\' {
        // Escaped char literal: '\n', '\x41', '\u{1234}', etc.
        let mut j = start + 2;
        if start + 1 < len && bytes[start + 1] == b'u' && j < len && bytes[j] == b'{' {
            while j < len && bytes[j] != b'}' {
                j += 1;
            }
            if j < len {
                j += 1;
            }
        } else if start + 1 < len && bytes[start + 1] == b'x' {
            j = (start + 4).min(len);
        }
        if j < len && bytes[j] == b'\'' {
            return Some(j + 1);
        }
        return None;
    }
    // Single UTF-8 scalar followed immediately by closing `'`.
    let rest = std::str::from_utf8(&bytes[start..]).ok()?;
    let ch = rest.chars().next()?;
    let close = start + ch.len_utf8();
    if close < len && bytes[close] == b'\'' {
        Some(close + 1)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_layer_writes_json() {
        let dir = tempfile::tempdir().unwrap();
        let (subscriber, _guards) = build_subscriber(dir.path(), true).unwrap();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "polymorph", answer = 42, "hello-log");
        });
        drop(_guards); // flush the non-blocking worker
        std::thread::sleep(std::time::Duration::from_millis(200));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(dir.path()).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700, "log dir must be 0o700 on Unix");
        }

        let mut found = false;
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let file_mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(file_mode & 0o777, 0o600, "log file must be 0o600 on Unix");
            }
            let content = std::fs::read_to_string(&path).unwrap();
            if content.contains("hello-log") && content.contains("\"answer\":42") {
                // JSON shape: fields as JSON values, not debug strings.
                found = true;
            }
            assert!(
                !content.contains(concat!("api_", "key")),
                "log output must never contain secret key material"
            );
        }
        assert!(found, "expected the JSON log line in the log dir");
    }

    #[test]
    fn console_filter_parses_and_quiets_the_stream_reader() {
        EnvFilter::try_new(CONSOLE_FILTER).unwrap();
        assert!(CONSOLE_FILTER.starts_with("warn,"));
        assert!(CONSOLE_FILTER.contains("streamer=error"));
    }

    #[test]
    fn retention_weeks_worth() {
        // Decision pin: a week of daily forensics. The builder consumes
        // super::RETENTION_FILES (same file, visible in review); this test
        // makes a casual numeric bump fail loudly.
        assert_eq!(super::RETENTION_FILES, 7);
    }

    #[test]
    fn secrets_never_logged_catches_multiline_invocation() {
        let needle = concat!("api_", "key");
        let multiline = format!(
            "fn f({needle}: &str) {{\n    tracing::info!(\n        target: \"polymorph\",\n        \")}}\",\n        secret = {needle},\n        \"hello\"\n    );\n}}\n"
        );
        let hits = find_secret_log_violations(Path::new("synthetic.rs"), &multiline);
        assert_eq!(hits.len(), 1, "expected multi-line violation: {hits:?}");

        let bare_macro = format!(
            "fn g({needle}: &str) {{\n    warn!(\n        /* nested /* comment */ */\n        \"{needle}={{}}\",\n        {needle}\n    );\n}}\n"
        );
        let hits = find_secret_log_violations(Path::new("synthetic.rs"), &bare_macro);
        assert_eq!(
            hits.len(),
            1,
            "expected bare multi-line violation: {hits:?}"
        );

        let safe = format!(
            "// tracing::info!({needle});\n\
             /*\n  error!({needle});\n*/\n\
             let s = r#\"tracing::debug!({needle})\"#;\n\
             let cs = c\"tracing::warn!({needle})\";\n\
             let c = ')';\n\
             println!(\"{{{needle}}}\");\n\
             tracing::info!(ok = %\"{needle}\"); // GREP_GUARD_SELF_OK\n"
        );
        let hits = find_secret_log_violations(Path::new("safe.rs"), &safe);
        assert!(hits.is_empty(), "unexpected false positives: {hits:?}");

        // Leading `::`, whitespace around `::` / `!`, and span macros must all be caught.
        let variants = [
            format!("fn a({needle}: &str) {{ ::tracing::info!({needle}); }}"),
            format!("fn b({needle}: &str) {{ tracing :: debug !({needle}); }}"),
            format!("fn c({needle}: &str) {{ tracing::info_span!(\"op\", k = %{needle}); }}"),
            format!("fn d({needle}: &str) {{ debug_span!(\"op\", k = %{needle}); }}"),
            format!(
                "fn e({needle}: &str) {{ span!(tracing::Level::INFO, \"op\", k = %{needle}); }}"
            ),
            format!(
                "fn f({needle}: &str) {{ ::tracing :: error_span ! (\"op\", k = %{needle}); }}"
            ),
        ];
        for src in &variants {
            let hits = find_secret_log_violations(Path::new("bypass.rs"), src);
            assert_eq!(
                hits.len(),
                1,
                "expected violation for `{src}`, got: {hits:?}"
            );
        }
    }

    #[test]
    fn secrets_never_logged() {
        // GREP-GUARD: no single-line or multi-line tracing-macro call site may
        // mention secret key material. Walks every workspace .rs file
        // (excluding target/, target-test/, and .git/).
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        let mut hits = Vec::new();
        visit_rs_files(&root, &mut |path, content| {
            hits.extend(find_secret_log_violations(path, content));
        });
        assert!(
            hits.is_empty(),
            "tracing call sites mentioning secret key material:\n{}",
            hits.join("\n")
        );
    }

    fn visit_rs_files(dir: &Path, f: &mut dyn FnMut(&Path, &str)) {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.filter_map(|e| e.ok()) {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if matches!(name, "target" | "target-test" | ".git") {
                    continue;
                }
            }
            if path.is_dir() {
                visit_rs_files(&path, f);
            } else if path.extension().and_then(|x| x.to_str()) == Some("rs") {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    f(&path, &content);
                }
            }
        }
    }
}

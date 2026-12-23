//! Runtime `str_replace` edit tool and deterministic edit-format selection.
//!
//! Keeps the canonical tool name `"edit"` with schema
//! `{ path, old_string, new_string }`. Enforces canonical workdir containment,
//! permission gating (`edit:<path>`), and protected-path rules BEFORE any file
//! I/O. Preserves UTF-8 BOM, CRLF/LF line endings, and trailing EOF newlines
//! without stripping trailing `\n` prior to matching.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use polymorph_core::config::{EditFormat, ProviderEntry};
use polymorph_core::path_guard::{contain_within, ProtectedPaths, ProtectedPathsOptions};

use crate::gate::{Denied, Gate};

/// Local coder model prefixes that default to `str_replace` under
/// [`EditFormat::Auto`].
pub const LOCAL_CODER_MODEL_PREFIXES: &[&str] = &[
    "qwen",
    "llama",
    "deepseek-coder",
    "codellama",
    "mistral",
    "gemma",
    "phi",
    "starcoder",
];

/// Callback invoked with the exact pre-edit file bytes immediately before an
/// atomic write so rollback ledgers can snapshot the original state.
pub type PreEditSnapshot<'a> = &'a (dyn Fn(&Path, &[u8]) -> anyhow::Result<()> + Send + Sync);

/// Result of a successful `str_replace` edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrReplaceReport {
    pub path: String,
    pub canonical_path: PathBuf,
    pub bytes_before: usize,
    pub bytes_after: usize,
}

/// Typed errors returned by [`apply_str_replace`].
#[derive(Debug, thiserror::Error)]
pub enum StrReplaceError {
    #[error(transparent)]
    Denied(#[from] Denied),
    #[error("edit: `old_string` must be non-empty")]
    EmptyOldString,
    #[error("edit: path rejected for {path:?}: {detail}")]
    PathRejected { path: String, detail: String },
    #[error("edit: `old_string` occurred 0 times in {path:?} (want exactly 1)")]
    MissingOld { path: String },
    #[error("edit: `old_string` occurred {count} times in {path:?} (want exactly 1)")]
    AmbiguousOld { path: String, count: usize },
    #[error("edit: pre-edit snapshot failed for {path:?}: {detail}")]
    SnapshotFailed { path: String, detail: String },
    #[error("edit: I/O error on {path:?}: {detail}")]
    Io { path: String, detail: String },
}

/// Text normalized to LF while preserving BOM, line-ending style, and trailing
/// EOF newline verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEofText {
    pub bom: bool,
    pub crlf: bool,
    pub text: String,
}

/// Normalize CRLF line endings to LF while preserving UTF-8 BOM metadata and
/// every trailing EOF newline intact (never stripping a final `\n`).
pub fn normalize_crlf_preserving_eof(bytes: &[u8]) -> Result<NormalizedEofText, String> {
    let (bom, rest) = match bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        Some(r) => (true, r),
        None => (false, bytes),
    };
    let text = std::str::from_utf8(rest).map_err(|e| format!("file is not valid UTF-8: {e}"))?;
    let crlf = text.contains("\r\n");
    let lf = if crlf {
        text.replace("\r\n", "\n")
    } else {
        text.to_string()
    };
    Ok(NormalizedEofText {
        bom,
        crlf,
        text: lf,
    })
}

/// Restore BOM and original CRLF/LF line endings after an LF-domain replacement.
pub fn denormalize_preserving_eof(meta: &NormalizedEofText, updated_lf: &str) -> Vec<u8> {
    let body_lf = updated_lf.replace("\r\n", "\n");
    let mut out = Vec::with_capacity(body_lf.len() + if meta.bom { 3 } else { 0 });
    if meta.bom {
        out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    }
    if meta.crlf {
        out.extend_from_slice(body_lf.replace('\n', "\r\n").as_bytes());
    } else {
        out.extend_from_slice(body_lf.as_bytes());
    }
    out
}

/// Resolve [`EditFormat::Auto`] deterministically into `StrReplace` or
/// `Hashline`.
///
/// Selects `StrReplace` for Ollama (`ollama::*` prefix or `id == "ollama"` or
/// `:11434` loopback), keyless loopback provider entries, or known local coder
/// model prefixes. Cloud frontier models resolve to `Hashline`.
pub fn resolve_edit_format(
    format: EditFormat,
    model: &str,
    providers: &[ProviderEntry],
) -> EditFormat {
    match format {
        EditFormat::Hashline => EditFormat::Hashline,
        EditFormat::StrReplace => EditFormat::StrReplace,
        EditFormat::Auto => {
            let trimmed = model.trim();
            let (provider_prefix, bare_model) = match trimmed.split_once("::") {
                Some((p, m)) => (Some(p.trim()), m.trim()),
                None => (None, trimmed),
            };

            if provider_prefix.is_some_and(|p| p.eq_ignore_ascii_case("ollama")) {
                return EditFormat::StrReplace;
            }

            if let Some(entry) =
                find_provider_entry(provider_prefix, trimmed, bare_model, providers)
            {
                if entry.id.eq_ignore_ascii_case("ollama") {
                    return EditFormat::StrReplace;
                }
                if is_keyless_loopback_provider(entry) || is_ollama_loopback_url(&entry.base_url) {
                    return EditFormat::StrReplace;
                }
            }

            if is_local_coder_model(bare_model) {
                return EditFormat::StrReplace;
            }

            EditFormat::Hashline
        }
    }
}

fn find_provider_entry<'a>(
    provider_prefix: Option<&str>,
    full_model: &str,
    bare_model: &str,
    providers: &'a [ProviderEntry],
) -> Option<&'a ProviderEntry> {
    if let Some(prefix) = provider_prefix {
        if let Some(entry) = providers.iter().find(|p| p.id.eq_ignore_ascii_case(prefix)) {
            return Some(entry);
        }
    }
    if let Some(entry) = providers
        .iter()
        .find(|p| p.models.iter().any(|m| m == full_model || m == bare_model))
    {
        return Some(entry);
    }
    if provider_prefix.is_some_and(|p| p.eq_ignore_ascii_case("ollama")) {
        if let Some(entry) = providers.iter().find(|p| {
            p.models.is_empty()
                && (p.id.eq_ignore_ascii_case("ollama") || is_ollama_loopback_url(&p.base_url))
        }) {
            return Some(entry);
        }
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.eq_ignore_ascii_case("localhost") || trimmed == "127.0.0.1" || trimmed == "::1"
}

fn is_ollama_loopback_url(base_url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(base_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    is_loopback_host(host) && parsed.port() == Some(11434)
}

fn is_keyless_loopback_provider(entry: &ProviderEntry) -> bool {
    let Ok(parsed) = url::Url::parse(entry.base_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if !is_loopback_host(host) {
        return false;
    }
    let has_env = entry
        .api_key_env
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_envs = entry.api_key_envs.iter().any(|s| !s.trim().is_empty());
    let has_cmd = entry
        .api_key_cmd
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    !(has_env || has_envs || has_cmd)
}

fn is_local_coder_model(bare_model: &str) -> bool {
    let lower = bare_model.to_ascii_lowercase();
    let tail = lower.rsplit('/').next().unwrap_or(&lower);
    LOCAL_CODER_MODEL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix) || tail.starts_with(prefix))
}

/// JSON Schema for the runtime `str_replace` `"edit"` tool.
pub fn edit_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "File path, workdir-relative or contained absolute path"},
            "old_string": {"type": "string", "description": "Exact existing text to replace (must occur exactly once and be non-empty)"},
            "new_string": {"type": "string", "description": "Replacement text"},
        },
        "required": ["path", "old_string", "new_string"],
    })
}

/// Count occurrences of non-empty `needle` in `haystack`, short-circuiting once
/// a second match is found (including overlapping matches).
fn count_occurrences(haystack: &str, needle: &str) -> usize {
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        count += 1;
        if count > 1 {
            return count;
        }
        let step = haystack[start + pos..]
            .chars()
            .next()
            .map_or(1, char::len_utf8);
        start += pos + step;
    }
    count
}

/// Apply a single exact `str_replace` edit atomically.
///
/// Order of checks (strictly before any file I/O):
/// 1. Non-empty `old_string`.
/// 2. Permission gate `edit:<path>`.
/// 3. Canonical containment inside `workdir` and protected-path deny.
#[allow(clippy::too_many_arguments)]
pub fn apply_str_replace(
    workdir: &Path,
    gate: &Gate,
    protected: Option<&ProtectedPaths>,
    path: &str,
    old_string: &str,
    new_string: &str,
    snapshot: Option<PreEditSnapshot<'_>>,
) -> Result<StrReplaceReport, StrReplaceError> {
    if old_string.is_empty() {
        return Err(StrReplaceError::EmptyOldString);
    }

    gate.check(&format!("edit:{path}"))?;

    let candidate = Path::new(path);
    let canon_target = match protected {
        Some(rules) => rules.check_writable(workdir, candidate),
        None => {
            let default_rules = ProtectedPaths::compile(workdir, &ProtectedPathsOptions::default())
                .map_err(|e| StrReplaceError::PathRejected {
                    path: path.to_string(),
                    detail: e.to_string(),
                })?;
            default_rules.check_writable(workdir, candidate)
        }
    }
    .map_err(|e| StrReplaceError::PathRejected {
        path: path.to_string(),
        detail: e.to_string(),
    })?;

    // Redundant containment check guarantees non-bypass even with custom callers.
    let _ = contain_within(workdir, &canon_target).map_err(|e| StrReplaceError::PathRejected {
        path: path.to_string(),
        detail: e.to_string(),
    })?;

    let original_bytes = std::fs::read(&canon_target).map_err(|e| StrReplaceError::Io {
        path: path.to_string(),
        detail: format!("read failed: {e}"),
    })?;

    let normalized =
        normalize_crlf_preserving_eof(&original_bytes).map_err(|detail| StrReplaceError::Io {
            path: path.to_string(),
            detail,
        })?;

    let old_lf = old_string.replace("\r\n", "\n");
    let new_lf = new_string.replace("\r\n", "\n");

    let count = count_occurrences(&normalized.text, &old_lf);
    if count == 0 {
        return Err(StrReplaceError::MissingOld {
            path: path.to_string(),
        });
    }
    if count > 1 {
        return Err(StrReplaceError::AmbiguousOld {
            path: path.to_string(),
            count,
        });
    }

    let updated_lf = normalized.text.replacen(&old_lf, &new_lf, 1);
    let new_bytes = denormalize_preserving_eof(&normalized, &updated_lf);

    if let Some(cb) = snapshot {
        cb(&canon_target, &original_bytes).map_err(|e| StrReplaceError::SnapshotFailed {
            path: path.to_string(),
            detail: format!("{e:#}"),
        })?;
    }

    let parent = canon_target.parent().unwrap_or(workdir);
    let mut tmp = tempfile::Builder::new()
        .prefix(".polymorph-tmp-")
        .tempfile_in(parent)
        .map_err(|e| StrReplaceError::Io {
            path: path.to_string(),
            detail: format!("temp create failed: {e}"),
        })?;
    tmp.write_all(&new_bytes).map_err(|e| StrReplaceError::Io {
        path: path.to_string(),
        detail: format!("temp write failed: {e}"),
    })?;
    tmp.as_file().sync_all().map_err(|e| StrReplaceError::Io {
        path: path.to_string(),
        detail: format!("temp sync failed: {e}"),
    })?;
    tmp.persist(&canon_target)
        .map_err(|e| StrReplaceError::Io {
            path: path.to_string(),
            detail: format!("atomic persist failed: {}", e.error),
        })?;

    Ok(StrReplaceReport {
        path: path.to_string(),
        canonical_path: canon_target,
        bytes_before: original_bytes.len(),
        bytes_after: new_bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn open_gate() -> Gate {
        Gate::new(vec![], vec![])
    }

    #[test]
    fn str_replace_rejects_empty_missing_ambiguous_and_preserves_crlf_bom_and_eof_newline() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // File with UTF-8 BOM, CRLF line endings, and trailing CRLF.
        let bom_crlf = b"\xEF\xBB\xBFalpha\r\nbeta\r\ngamma\r\n";
        let target = root.join("sample.txt");
        std::fs::write(&target, bom_crlf).unwrap();

        // Empty old_string rejected before I/O.
        let err =
            apply_str_replace(root, &open_gate(), None, "sample.txt", "", "x", None).unwrap_err();
        assert!(matches!(err, StrReplaceError::EmptyOldString), "{err:?}");

        // Missing old_string rejected.
        let err = apply_str_replace(root, &open_gate(), None, "sample.txt", "nope", "x", None)
            .unwrap_err();
        assert!(matches!(err, StrReplaceError::MissingOld { .. }), "{err:?}");

        // Ambiguous old_string rejected.
        let dup_path = root.join("dup.txt");
        std::fs::write(&dup_path, "aaa\n").unwrap();
        let err =
            apply_str_replace(root, &open_gate(), None, "dup.txt", "aa", "bb", None).unwrap_err();
        assert!(
            matches!(err, StrReplaceError::AmbiguousOld { count: 2, .. }),
            "{err:?}"
        );

        // Trailing EOF newline is never stripped prior to matching: matching
        // `gamma\n` succeeds and preserves BOM + CRLF + trailing CRLF.
        type SnapshotLog = Arc<Mutex<Vec<(PathBuf, Vec<u8>)>>>;
        let captured: SnapshotLog = Arc::new(Mutex::new(Vec::new()));
        let captured_c = Arc::clone(&captured);
        let snap = move |p: &Path, bytes: &[u8]| -> anyhow::Result<()> {
            captured_c
                .lock()
                .unwrap()
                .push((p.to_path_buf(), bytes.to_vec()));
            Ok(())
        };

        let report = apply_str_replace(
            root,
            &open_gate(),
            None,
            "sample.txt",
            "beta\ngamma\n",
            "BETA\ngamma\n",
            Some(&snap),
        )
        .unwrap();
        assert_eq!(report.bytes_before, bom_crlf.len());
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"\xEF\xBB\xBFalpha\r\nBETA\r\ngamma\r\n"
        );
        assert_eq!(captured.lock().unwrap()[0].1, bom_crlf);

        // File without trailing newline stays without trailing newline.
        let no_eof = root.join("no_eof.txt");
        std::fs::write(&no_eof, b"one\r\ntwo").unwrap();
        let err = apply_str_replace(
            root,
            &open_gate(),
            None,
            "no_eof.txt",
            "two\n",
            "TWO\n",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, StrReplaceError::MissingOld { .. }), "{err:?}");
        apply_str_replace(root, &open_gate(), None, "no_eof.txt", "two", "TWO", None).unwrap();
        assert_eq!(std::fs::read(&no_eof).unwrap(), b"one\r\nTWO");

        // Protected path and containment escape rejected before I/O.
        let git_file = root.join(".gitignore");
        std::fs::write(&git_file, "target/\n").unwrap();
        assert!(matches!(
            apply_str_replace(
                root,
                &open_gate(),
                None,
                ".gitignore",
                "target/",
                "x/",
                None
            ),
            Err(StrReplaceError::PathRejected { .. })
        ));
        assert!(matches!(
            apply_str_replace(root, &open_gate(), None, "../escape.txt", "a", "b", None),
            Err(StrReplaceError::PathRejected { .. })
        ));

        // Zero stranded temp files.
        let temps: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".polymorph-tmp-")
            })
            .collect();
        assert!(temps.is_empty(), "leftover temp files: {temps:?}");
    }

    #[test]
    fn edit_format_auto_selects_str_replace_for_ollama_and_hashline_for_cloud() {
        let ollama = ProviderEntry {
            id: "ollama".into(),
            base_url: "http://127.0.0.1:11434".into(),
            ..Default::default()
        };
        let keyless_loopback = ProviderEntry {
            id: "local-vllm".into(),
            base_url: "http://localhost:8000/v1".into(),
            models: vec!["custom-local".into()],
            ..Default::default()
        };
        let cloud = ProviderEntry {
            id: "openai".into(),
            base_url: "https://api.openai.com/v1".into(),
            api_key_env: Some("OPENAI_API_KEY".into()),
            models: vec!["gpt-5".into()],
            ..Default::default()
        };
        let keyed_loopback = ProviderEntry {
            id: "local-proxy".into(),
            base_url: "http://127.0.0.1:9000/v1".into(),
            api_key_env: Some("PROXY_KEY".into()),
            models: vec!["cloud-proxied".into()],
            ..Default::default()
        };
        let providers = vec![ollama, keyless_loopback, cloud, keyed_loopback];

        // Ollama / keyless loopback / local coder prefixes -> StrReplace.
        assert_eq!(
            resolve_edit_format(EditFormat::Auto, "ollama::my-model", &providers),
            EditFormat::StrReplace
        );
        assert_eq!(
            resolve_edit_format(EditFormat::Auto, "custom-local", &providers),
            EditFormat::StrReplace
        );
        for model in [
            "qwen3-coder:30b",
            "llama3.1:8b",
            "deepseek-coder-v2",
            "codellama:13b",
            "mistral-nemo",
            "gemma2:9b",
            "phi4",
            "starcoder2",
            "hf.co/org/qwen-coder",
        ] {
            assert_eq!(
                resolve_edit_format(EditFormat::Auto, model, &[]),
                EditFormat::StrReplace,
                "expected StrReplace for {model}"
            );
        }

        // Cloud frontier models -> Hashline EVEN when a wildcard ollama entry is present.
        for model in [
            "gpt-5",
            "openai::gpt-5",
            "claude-sonnet-4",
            "anthropic::claude-sonnet-4",
            "gemini-2.5-pro",
            "glm-5.3",
        ] {
            assert_eq!(
                resolve_edit_format(EditFormat::Auto, model, &providers),
                EditFormat::Hashline,
                "expected Hashline for {model}"
            );
        }

        // Qualified model list entries also match against the combined slice containing ollama.
        let qualified_cloud = vec![
            ProviderEntry {
                id: "ollama".into(),
                base_url: "http://127.0.0.1:11434".into(),
                ..Default::default()
            },
            ProviderEntry {
                id: "openai".into(),
                base_url: "https://api.openai.com/v1".into(),
                api_key_env: Some("OPENAI_API_KEY".into()),
                models: vec!["openai::gpt-5".into()],
                ..Default::default()
            },
        ];
        assert_eq!(
            resolve_edit_format(EditFormat::Auto, "openai::gpt-5", &qualified_cloud),
            EditFormat::Hashline
        );
        assert_eq!(
            resolve_edit_format(EditFormat::Auto, "gpt-5", &qualified_cloud),
            EditFormat::Hashline
        );

        // Keyed loopback proxy with non-local model -> Hashline against combined slice.
        assert_eq!(
            resolve_edit_format(EditFormat::Auto, "cloud-proxied", &providers),
            EditFormat::Hashline
        );

        // Explicit overrides always win.
        assert_eq!(
            resolve_edit_format(EditFormat::Hashline, "ollama::qwen3-coder:30b", &providers),
            EditFormat::Hashline
        );
        assert_eq!(
            resolve_edit_format(EditFormat::StrReplace, "gpt-5", &providers),
            EditFormat::StrReplace
        );
    }
}

//! Repository path containment, NTFS hazard rejection, and protected path rules.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};

/// Errors produced by path normalization, containment, and protection checks.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathGuardError {
    #[error("path is empty")]
    EmptyPath,
    #[error("path contains NUL byte: {path:?}")]
    NullByte { path: String },
    #[error("unsafe NTFS path component in {path:?}: {reason}")]
    NtfsHazard { path: String, reason: String },
    #[error("path {target:?} escapes repository root {root:?}")]
    OutsideRoot { root: PathBuf, target: PathBuf },
    #[error("symlink escape at {path:?}: {detail}")]
    SymlinkEscape { path: PathBuf, detail: String },
    #[error("path {path:?} is protected by rule {rule:?}")]
    ProtectedPath { path: String, rule: String },
    #[error("invalid glob pattern {pattern:?}: {detail}")]
    InvalidGlob { pattern: String, detail: String },
    #[error("I/O error at {path:?}: {detail}")]
    Io { path: PathBuf, detail: String },
}

/// Normalize a relative path string into canonical `/`-separated form.
///
/// Replaces `\` with `/`, collapses repeated `/`, strips leading `/` and
/// `.` segments, and trims trailing `/`. Parent traversal segments (`..`) are
/// intentionally preserved so callers can reject them explicitly.
pub fn normalize_rel_path(raw: &str) -> String {
    let mut parts = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

/// Lexically collapse `.` and `..` segments in a relative path.
///
/// Returns `None` if a `..` segment would traverse above the root.
fn collapse_rel_path(raw: &str) -> Option<String> {
    let mut parts = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop()?;
            continue;
        }
        parts.push(seg);
    }
    Some(parts.join("/"))
}

/// Validate a single path component against Windows NTFS hazards on all platforms.
///
/// Rejects NUL bytes, alternate data stream colons, trailing dots or ASCII
/// spaces, and reserved Windows device names (bare or with extensions).
/// Lexical navigation components (`.` and `..`) are allowed here and must be
/// checked by callers that enforce traversal rules.
pub fn validate_ntfs_component(component: &str) -> Result<(), PathGuardError> {
    if component.contains('\0') {
        return Err(PathGuardError::NullByte {
            path: component.to_string(),
        });
    }
    if component.is_empty() || component == "." || component == ".." {
        return Ok(());
    }
    if component.contains(':') {
        return Err(PathGuardError::NtfsHazard {
            path: component.to_string(),
            reason: "alternate data stream or colon in path component".to_string(),
        });
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(PathGuardError::NtfsHazard {
            path: component.to_string(),
            reason: "trailing dot or space is unsafe on NTFS".to_string(),
        });
    }
    let stem = component
        .split(['.', ':'])
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    if is_windows_reserved_device(stem) {
        return Err(PathGuardError::NtfsHazard {
            path: component.to_string(),
            reason: format!("reserved Windows device name {stem:?}"),
        });
    }
    Ok(())
}

/// Validate a relative path string for lexical hygiene and NTFS safety.
///
/// Rejects empty paths, NUL bytes, leading `/` or `\`, colons (including drive
/// prefixes and ADS), `..` traversal components, trailing dots/spaces, and
/// reserved Windows device names across all `/`- and `\`-separated components.
/// Returns the normalized `/`-separated relative path.
pub fn validate_rel_path_hygiene(raw: &str) -> Result<String, PathGuardError> {
    if raw.contains('\0') {
        return Err(PathGuardError::NullByte {
            path: raw.to_string(),
        });
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(PathGuardError::OutsideRoot {
            root: PathBuf::from("."),
            target: PathBuf::from(raw),
        });
    }
    let mut parts = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(PathGuardError::OutsideRoot {
                root: PathBuf::from("."),
                target: PathBuf::from(raw),
            });
        }
        validate_ntfs_component(seg).map_err(|err| match err {
            PathGuardError::NtfsHazard { reason, .. } => PathGuardError::NtfsHazard {
                path: raw.to_string(),
                reason,
            },
            other => other,
        })?;
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(PathGuardError::EmptyPath);
    }
    Ok(parts.join("/"))
}

fn is_windows_reserved_device(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[derive(Debug, Clone)]
enum PathStep {
    CurDir,
    ParentDir,
    Normal(std::ffi::OsString),
}

#[cfg(windows)]
fn windows_prefix_matches(a: std::path::Prefix<'_>, b: std::path::Prefix<'_>) -> bool {
    use std::path::Prefix;
    match (a, b) {
        (Prefix::Disk(da), Prefix::Disk(db))
        | (Prefix::VerbatimDisk(da), Prefix::VerbatimDisk(db))
        | (Prefix::Disk(da), Prefix::VerbatimDisk(db))
        | (Prefix::VerbatimDisk(da), Prefix::Disk(db)) => da.eq_ignore_ascii_case(&db),
        (Prefix::UNC(sa, sha), Prefix::UNC(sb, shb))
        | (Prefix::VerbatimUNC(sa, sha), Prefix::VerbatimUNC(sb, shb))
        | (Prefix::UNC(sa, sha), Prefix::VerbatimUNC(sb, shb))
        | (Prefix::VerbatimUNC(sa, sha), Prefix::UNC(sb, shb)) => {
            sa.to_string_lossy().to_lowercase() == sb.to_string_lossy().to_lowercase()
                && sha.to_string_lossy().to_lowercase() == shb.to_string_lossy().to_lowercase()
        }
        (Prefix::Verbatim(va), Prefix::Verbatim(vb)) => {
            va.to_string_lossy().to_lowercase() == vb.to_string_lossy().to_lowercase()
        }
        _ => false,
    }
}

#[cfg(windows)]
fn path_prefix_kind(path: &Path) -> Option<std::path::Prefix<'_>> {
    path.components().find_map(|c| match c {
        Component::Prefix(p) => Some(p.kind()),
        _ => None,
    })
}

#[cfg(windows)]
fn has_double_slash_prefix(raw: &str) -> bool {
    matches!(raw.as_bytes().get(..2), Some([b'\\' | b'/', b'\\' | b'/']))
}

#[cfg(windows)]
fn is_local_disk_prefix(kind: std::path::Prefix<'_>) -> bool {
    matches!(
        kind,
        std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
    )
}

#[cfg(windows)]
fn is_forbidden_windows_link_prefix(canon_root: &Path, target: &Path) -> bool {
    use std::path::Prefix;
    let Some(kind) = path_prefix_kind(target) else {
        let raw = target.to_string_lossy();
        return has_double_slash_prefix(&raw);
    };
    match kind {
        Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_) => true,
        Prefix::Verbatim(_) => {
            !path_prefix_kind(canon_root).is_some_and(|rk| windows_prefix_matches(rk, kind))
        }
        Prefix::Disk(_) | Prefix::VerbatimDisk(_) => false,
    }
}

#[cfg(windows)]
fn check_windows_candidate_prefix(
    canon_root: &Path,
    alt_root: Option<&Path>,
    candidate: &Path,
) -> Result<(), PathGuardError> {
    use std::path::Prefix;
    let Some(cand_kind) = path_prefix_kind(candidate) else {
        let raw = candidate.to_string_lossy();
        if has_double_slash_prefix(&raw) {
            return Err(PathGuardError::OutsideRoot {
                root: canon_root.to_path_buf(),
                target: candidate.to_path_buf(),
            });
        }
        return Ok(());
    };
    match cand_kind {
        Prefix::DeviceNS(_) => Err(PathGuardError::NtfsHazard {
            path: candidate.to_string_lossy().into_owned(),
            reason: "Windows device namespace path is forbidden".to_string(),
        }),
        Prefix::UNC(_, _)
        | Prefix::VerbatimUNC(_, _)
        | Prefix::Verbatim(_)
        | Prefix::Disk(_)
        | Prefix::VerbatimDisk(_) => {
            let matches_canon = path_prefix_kind(canon_root)
                .is_some_and(|rk| windows_prefix_matches(rk, cand_kind));
            let matches_alt = alt_root
                .and_then(path_prefix_kind)
                .filter(|rk| is_local_disk_prefix(*rk))
                .is_some_and(|rk| windows_prefix_matches(rk, cand_kind));
            if !matches_canon && !matches_alt {
                return Err(PathGuardError::OutsideRoot {
                    root: canon_root.to_path_buf(),
                    target: candidate.to_path_buf(),
                });
            }
            Ok(())
        }
    }
}

#[cfg(windows)]
const MAX_WINDOWS_REPARSE_HOPS: usize = 32;

#[cfg(windows)]
fn validate_windows_link_target(
    canon_root: &Path,
    root: &Path,
    link_path: &Path,
    link_target: &Path,
    in_root: bool,
) -> Result<(), PathGuardError> {
    if in_root {
        if let Err(err) = check_windows_candidate_prefix(canon_root, Some(root), link_target) {
            return Err(PathGuardError::SymlinkEscape {
                path: link_path.to_path_buf(),
                detail: format!("symlink target has disallowed prefix {link_target:?}: {err}"),
            });
        }
    } else if is_forbidden_windows_link_prefix(canon_root, link_target) {
        return Err(PathGuardError::SymlinkEscape {
            path: link_path.to_path_buf(),
            detail: format!(
                "symlink target uses forbidden network or device prefix {link_target:?}"
            ),
        });
    }
    let has_prefix = path_prefix_kind(link_target).is_some();
    let has_root = link_target
        .components()
        .any(|c| matches!(c, Component::RootDir));
    if has_prefix && !has_root {
        return Err(PathGuardError::SymlinkEscape {
            path: link_path.to_path_buf(),
            detail: format!("drive-relative symlink target is forbidden: {link_target:?}"),
        });
    }
    let mut seen_anchor = false;
    for comp in link_target.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                seen_anchor = true;
            }
            Component::Normal(seg) => {
                seen_anchor = true;
                validate_ntfs_component(&seg.to_string_lossy()).map_err(|err| {
                    PathGuardError::SymlinkEscape {
                        path: link_path.to_path_buf(),
                        detail: format!(
                            "symlink target contains unsafe NTFS component {link_target:?}: {err}"
                        ),
                    }
                })?;
            }
            Component::CurDir => {}
            Component::ParentDir if seen_anchor => {
                return Err(PathGuardError::SymlinkEscape {
                    path: link_path.to_path_buf(),
                    detail: "symlink target contains non-leading parent traversal".to_string(),
                });
            }
            Component::ParentDir => {}
        }
    }
    Ok(())
}

#[cfg(windows)]
fn split_windows_link_target(
    current_link: &Path,
    canon_root: &Path,
    link_target: &Path,
) -> (PathBuf, std::collections::VecDeque<std::ffi::OsString>) {
    use std::collections::VecDeque;
    let mut base = PathBuf::new();
    let mut saw_prefix = false;
    let mut saw_root = false;
    let mut rest = VecDeque::new();

    for comp in link_target.components() {
        match comp {
            Component::Prefix(p) => {
                saw_prefix = true;
                base.push(p.as_os_str());
            }
            Component::RootDir => {
                saw_root = true;
                base.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => rest.push_back(std::ffi::OsString::from("..")),
            Component::Normal(s) => rest.push_back(s.to_os_string()),
        }
    }

    if saw_prefix {
        (base, rest)
    } else if saw_root {
        let mut anchored = PathBuf::new();
        if let Some(p) = current_link.components().find_map(|c| match c {
            Component::Prefix(p) => Some(p.as_os_str()),
            _ => None,
        }) {
            anchored.push(p);
        } else if let Some(p) = canon_root.components().find_map(|c| match c {
            Component::Prefix(p) => Some(p.as_os_str()),
            _ => None,
        }) {
            anchored.push(p);
        }
        anchored.push(std::path::MAIN_SEPARATOR_STR);
        (anchored, rest)
    } else {
        (
            current_link.parent().unwrap_or(canon_root).to_path_buf(),
            rest,
        )
    }
}

/// Inspect a Windows symlink/reparse chain locally via `read_link` before
/// `std::fs::canonicalize` follows it, preventing SMB/NTLMv2 egress on links
/// targeting UNC or device paths.
#[cfg(windows)]
fn preflight_windows_reparse_chain(
    canon_root: &Path,
    root: &Path,
    start: &Path,
    in_root: bool,
) -> Result<(), PathGuardError> {
    let mut hops: usize = 0;
    let mut probe = start.to_path_buf();
    let mut remaining: std::collections::VecDeque<std::ffi::OsString> =
        std::collections::VecDeque::new();
    let mut check_probe = true;

    loop {
        if check_probe {
            match std::fs::symlink_metadata(&probe) {
                Ok(meta) if is_symlink_or_reparse(&meta) => {
                    hops += 1;
                    if hops > MAX_WINDOWS_REPARSE_HOPS {
                        return Err(PathGuardError::SymlinkEscape {
                            path: start.to_path_buf(),
                            detail: "symlink hop limit exceeded".to_string(),
                        });
                    }
                    let link_target = match std::fs::read_link(&probe) {
                        Ok(target) => target,
                        Err(e) => {
                            if meta.file_type().is_symlink() {
                                return Err(PathGuardError::SymlinkEscape {
                                    path: probe,
                                    detail: format!("failed to read symlink target: {e}"),
                                });
                            }
                            return Ok(());
                        }
                    };
                    validate_windows_link_target(canon_root, root, &probe, &link_target, in_root)?;
                    let (new_base, mut new_rest) =
                        split_windows_link_target(&probe, canon_root, &link_target);
                    new_rest.append(&mut remaining);
                    probe = new_base;
                    remaining = new_rest;
                    check_probe = false;
                    continue;
                }
                Ok(_) => {
                    if remaining.is_empty() {
                        return Ok(());
                    }
                }
                Err(_) => {
                    if remaining.iter().any(|seg| seg == "..") {
                        return Err(PathGuardError::SymlinkEscape {
                            path: start.to_path_buf(),
                            detail: "unresolvable symlink target contains parent traversal"
                                .to_string(),
                        });
                    }
                    // A non-existent or unreadable component ends local probing;
                    // `canonicalize` will fail closed locally.
                    return Ok(());
                }
            }
        }

        let Some(next_seg) = remaining.pop_front() else {
            return Ok(());
        };
        if next_seg == ".." {
            probe.pop();
            check_probe = false;
        } else {
            probe.push(next_seg);
            check_probe = true;
        }
    }
}

fn split_steps(
    path: &Path,
    #[cfg_attr(not(windows), allow(unused_variables))] canon_root: Option<&Path>,
    #[cfg_attr(not(windows), allow(unused_variables))] alt_root: Option<&Path>,
) -> Result<(Option<PathBuf>, Vec<PathStep>), PathGuardError> {
    let raw = path.to_string_lossy();
    let mut prefix_root: Option<PathBuf> = None;
    let mut steps = Vec::new();

    #[cfg(windows)]
    {
        use std::path::Prefix;
        if let Some(root) = canon_root {
            check_windows_candidate_prefix(root, alt_root, path)?;
        }
        let mut saw_prefix = false;
        let mut saw_root = false;
        let mut base = PathBuf::new();

        for comp in path.components() {
            match comp {
                Component::Prefix(prefix) => {
                    if matches!(prefix.kind(), Prefix::DeviceNS(_)) {
                        return Err(PathGuardError::NtfsHazard {
                            path: raw.as_ref().to_string(),
                            reason: "Windows device namespace path is forbidden".to_string(),
                        });
                    }
                    saw_prefix = true;
                    base.push(comp.as_os_str());
                }
                Component::RootDir => {
                    saw_root = true;
                    base.push(comp.as_os_str());
                }
                Component::CurDir => steps.push(PathStep::CurDir),
                Component::ParentDir => steps.push(PathStep::ParentDir),
                Component::Normal(seg) => {
                    let seg_str = seg.to_string_lossy();
                    validate_ntfs_component(&seg_str).map_err(|err| match err {
                        PathGuardError::NtfsHazard { reason, .. } => PathGuardError::NtfsHazard {
                            path: raw.as_ref().to_string(),
                            reason,
                        },
                        other => other,
                    })?;
                    steps.push(PathStep::Normal(seg.to_os_string()));
                }
            }
        }

        if saw_prefix && !saw_root {
            return Err(PathGuardError::NtfsHazard {
                path: raw.as_ref().to_string(),
                reason: "drive-relative Windows path is forbidden".to_string(),
            });
        }
        if saw_root {
            prefix_root = Some(base);
        }
    }

    #[cfg(not(windows))]
    {
        let mut base = PathBuf::new();
        let mut saw_root = false;
        for comp in path.components() {
            match comp {
                Component::Prefix(_) => {
                    return Err(PathGuardError::NtfsHazard {
                        path: raw.as_ref().to_string(),
                        reason: "Windows path prefix is forbidden".to_string(),
                    });
                }
                Component::RootDir => {
                    saw_root = true;
                    base.push(comp.as_os_str());
                }
                Component::CurDir => steps.push(PathStep::CurDir),
                Component::ParentDir => steps.push(PathStep::ParentDir),
                Component::Normal(seg) => {
                    let seg_str = seg.to_string_lossy();
                    if seg_str.contains('\\') {
                        for sub in seg_str.split('\\') {
                            if sub.is_empty() || sub == "." {
                                continue;
                            }
                            if sub == ".." {
                                steps.push(PathStep::ParentDir);
                                continue;
                            }
                            validate_ntfs_component(sub).map_err(|err| match err {
                                PathGuardError::NtfsHazard { reason, .. } => {
                                    PathGuardError::NtfsHazard {
                                        path: raw.as_ref().to_string(),
                                        reason,
                                    }
                                }
                                other => other,
                            })?;
                            steps.push(PathStep::Normal(std::ffi::OsString::from(sub)));
                        }
                    } else {
                        validate_ntfs_component(&seg_str).map_err(|err| match err {
                            PathGuardError::NtfsHazard { reason, .. } => {
                                PathGuardError::NtfsHazard {
                                    path: raw.as_ref().to_string(),
                                    reason,
                                }
                            }
                            other => other,
                        })?;
                        steps.push(PathStep::Normal(seg.to_os_string()));
                    }
                }
            }
        }
        if saw_root {
            prefix_root = Some(base);
        }
    }

    Ok((prefix_root, steps))
}

#[cfg(windows)]
fn component_eq(a: &Component<'_>, b: &Component<'_>) -> bool {
    match (a, b) {
        (Component::Prefix(pa), Component::Prefix(pb)) => {
            windows_prefix_matches(pa.kind(), pb.kind())
        }
        (Component::RootDir, Component::RootDir)
        | (Component::CurDir, Component::CurDir)
        | (Component::ParentDir, Component::ParentDir) => true,
        (Component::Normal(sa), Component::Normal(sb)) => {
            sa.to_string_lossy().to_lowercase() == sb.to_string_lossy().to_lowercase()
        }
        _ => false,
    }
}

#[cfg(not(windows))]
fn component_eq(a: &Component<'_>, b: &Component<'_>) -> bool {
    a == b
}

fn strip_canonical_prefix(prefix: &Path, target: &Path) -> Option<PathBuf> {
    let mut prefix_iter = prefix
        .components()
        .filter(|c| !matches!(c, Component::CurDir));
    let mut target_iter = target
        .components()
        .filter(|c| !matches!(c, Component::CurDir));

    for pc in &mut prefix_iter {
        let tc = target_iter.next()?;
        if !component_eq(&pc, &tc) {
            return None;
        }
    }

    let mut remainder = PathBuf::new();
    for tc in target_iter {
        remainder.push(tc.as_os_str());
    }
    Some(remainder)
}

fn starts_with_canonical(target: &Path, root: &Path) -> bool {
    strip_canonical_prefix(root, target).is_some()
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    strip_canonical_prefix(a, b).is_some_and(|rem| rem.as_os_str().is_empty())
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Resolve `candidate` relative to `root` and prove it remains canonically
/// contained within `root`.
///
/// Steps component by component without lexically collapsing `..` across
/// symlinks or NTFS junctions, fails closed on dangling symlinks/junctions,
/// resolves Windows 8.3 short names on existing segments, and rejects NTFS
/// hazards on all platforms.
pub fn contain_within(root: &Path, candidate: &Path) -> Result<PathBuf, PathGuardError> {
    let canon_root = std::fs::canonicalize(root).map_err(|e| PathGuardError::Io {
        path: root.to_path_buf(),
        detail: format!("failed to canonicalize repository root: {e}"),
    })?;

    if candidate.as_os_str().is_empty() {
        return Err(PathGuardError::EmptyPath);
    }
    let raw = candidate.to_string_lossy();
    if raw.contains('\0') {
        return Err(PathGuardError::NullByte {
            path: raw.into_owned(),
        });
    }

    #[cfg(not(windows))]
    if raw.starts_with("\\\\") {
        return Err(PathGuardError::OutsideRoot {
            root: canon_root,
            target: candidate.to_path_buf(),
        });
    }

    let (prefix_root, raw_steps) = split_steps(candidate, Some(&canon_root), Some(root))?;

    let (mut cur, steps, mut in_root) = match prefix_root {
        None => (canon_root.clone(), raw_steps, true),
        Some(base) => {
            if let Some(rel) = strip_canonical_prefix(&canon_root, candidate) {
                let (_, rel_steps) = split_steps(&rel, None, None)?;
                (canon_root.clone(), rel_steps, true)
            } else if let Some(rel) = strip_canonical_prefix(root, candidate) {
                let (_, rel_steps) = split_steps(&rel, None, None)?;
                (canon_root.clone(), rel_steps, true)
            } else {
                (base, raw_steps, false)
            }
        }
    };

    let mut missing_depth: usize = 0;

    for step in steps {
        match step {
            PathStep::CurDir => continue,
            PathStep::ParentDir => {
                if missing_depth > 0 {
                    missing_depth -= 1;
                    cur.pop();
                    continue;
                }
                if in_root && same_canonical_path(&cur, &canon_root) {
                    return Err(PathGuardError::OutsideRoot {
                        root: canon_root,
                        target: candidate.to_path_buf(),
                    });
                }
                if !cur.pop() {
                    return Err(PathGuardError::OutsideRoot {
                        root: canon_root,
                        target: candidate.to_path_buf(),
                    });
                }
                if in_root && !starts_with_canonical(&cur, &canon_root) {
                    return Err(PathGuardError::OutsideRoot {
                        root: canon_root,
                        target: candidate.to_path_buf(),
                    });
                }
            }
            PathStep::Normal(seg) => {
                cur.push(seg);
                if missing_depth > 0 {
                    missing_depth += 1;
                    continue;
                }
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        let is_link = is_symlink_or_reparse(&meta);
                        #[cfg(windows)]
                        if is_link {
                            preflight_windows_reparse_chain(&canon_root, root, &cur, in_root)?;
                        }
                        match std::fs::canonicalize(&cur) {
                            Ok(resolved) => {
                                match strip_canonical_prefix(&canon_root, &resolved) {
                                    Some(rel) => {
                                        for comp in rel.components() {
                                            if let Component::Normal(seg) = comp {
                                                validate_ntfs_component(&seg.to_string_lossy())
                                                    .map_err(|err| {
                                                        if is_link {
                                                            PathGuardError::SymlinkEscape {
                                                                path: cur.clone(),
                                                                detail: format!(
                                                                    "resolved path contains unsafe NTFS component {resolved:?}: {err}"
                                                                ),
                                                            }
                                                        } else {
                                                            match err {
                                                                PathGuardError::NtfsHazard {
                                                                    reason,
                                                                    ..
                                                                } => PathGuardError::NtfsHazard {
                                                                    path: resolved
                                                                        .to_string_lossy()
                                                                        .into_owned(),
                                                                    reason,
                                                                },
                                                                other => other,
                                                            }
                                                        }
                                                    })?;
                                            }
                                        }
                                        in_root = true;
                                    }
                                    None if in_root => {
                                        return Err(PathGuardError::SymlinkEscape {
                                            path: cur,
                                            detail: format!(
                                                "resolves outside repository root to {resolved:?}"
                                            ),
                                        });
                                    }
                                    None => {}
                                }
                                cur = resolved;
                            }
                            Err(e) => {
                                if is_link {
                                    return Err(PathGuardError::SymlinkEscape {
                                        path: cur,
                                        detail: format!(
                                            "unresolvable symlink or reparse point: {e}"
                                        ),
                                    });
                                }
                                if !in_root {
                                    return Err(PathGuardError::OutsideRoot {
                                        root: canon_root,
                                        target: candidate.to_path_buf(),
                                    });
                                }
                                return Err(PathGuardError::Io {
                                    path: cur,
                                    detail: format!("failed to canonicalize path segment: {e}"),
                                });
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        missing_depth = 1;
                    }
                    Err(e) => {
                        if !in_root && e.kind() == ErrorKind::PermissionDenied {
                            return Err(PathGuardError::OutsideRoot {
                                root: canon_root,
                                target: candidate.to_path_buf(),
                            });
                        }
                        return Err(PathGuardError::Io {
                            path: cur,
                            detail: format!("failed to inspect path metadata: {e}"),
                        });
                    }
                }
            }
        }
    }

    if !starts_with_canonical(&cur, &canon_root) {
        return Err(PathGuardError::OutsideRoot {
            root: canon_root,
            target: cur,
        });
    }

    Ok(cur)
}

/// Default glob preset protecting test suites and verify-command config files.
pub fn protect_tests_globs() -> &'static [&'static str] {
    &[
        // Rust tests and build/toolchain configs
        "**/tests/**",
        "**/*_test.rs",
        "**/*_tests.rs",
        "**/Cargo.toml",
        "**/Cargo.lock",
        "**/build.rs",
        "**/rust-toolchain.toml",
        ".cargo/config.toml",
        // Python tests and runner configs
        "**/test_*.py",
        "**/*_test.py",
        "**/conftest.py",
        "**/pytest.ini",
        "**/pyproject.toml",
        "**/setup.cfg",
        "**/tox.ini",
        // JavaScript / TypeScript tests and runner configs
        "**/*.test.js",
        "**/*.test.ts",
        "**/*.test.jsx",
        "**/*.test.tsx",
        "**/*.spec.js",
        "**/*.spec.ts",
        "**/*.spec.jsx",
        "**/*.spec.tsx",
        "**/__tests__/**",
        "**/package.json",
        "**/jest.config.*",
        "**/vitest.config.*",
        "**/tsconfig.json",
        // C / C++ tests and build configs
        "**/*_test.c",
        "**/*_test.cc",
        "**/*_test.cpp",
        "**/*_test.cxx",
        "**/test_*.c",
        "**/test_*.cc",
        "**/test_*.cpp",
        "**/CMakeLists.txt",
        "**/Makefile",
        "**/meson.build",
        "**/CTestTestfile.cmake",
        // CI and task runner configs
        ".github/workflows/**",
        "justfile",
        "Justfile",
        "Taskfile.yml",
    ]
}

const HARNESS_PROTECTED_GLOBS: &[&str] = &[
    ".polymorph",
    ".polymorph/**",
    "**/.polymorph",
    "**/.polymorph/**",
    ".git",
    ".git/**",
    "**/.git",
    "**/.git/**",
    ".gitattributes",
    "**/.gitattributes",
    ".gitmodules",
    "**/.gitmodules",
];

const GITIGNORE_PROTECTED_GLOBS: &[&str] = &[".gitignore", "**/.gitignore"];

/// Configuration options for compiling [`ProtectedPaths`].
#[derive(Debug, Clone, Default)]
pub struct ProtectedPathsOptions {
    pub allow_harness_edits: bool,
    pub allow_gitignore_edit: bool,
    pub protect_tests: bool,
    pub extra_globs: Vec<String>,
    pub active_output_paths: Vec<PathBuf>,
    pub case_insensitive: Option<bool>,
}

/// Compiled protected-path policy combining non-overridable defaults, active
/// output files, optional test protection preset, and user-configured globs.
#[derive(Debug, Clone)]
pub struct ProtectedPaths {
    default_set: GlobSet,
    default_rules: Vec<String>,
    user_set: GlobSet,
    user_rules: Vec<String>,
    active_rel_paths: Vec<(String, String)>,
    active_abs_paths: Vec<(PathBuf, String)>,
}

impl ProtectedPaths {
    /// Compile protected path rules relative to `root`.
    pub fn compile(root: &Path, opts: &ProtectedPathsOptions) -> Result<Self, PathGuardError> {
        let canon_root = std::fs::canonicalize(root).map_err(|e| PathGuardError::Io {
            path: root.to_path_buf(),
            detail: format!("failed to canonicalize repository root: {e}"),
        })?;

        let mut default_builder = GlobSetBuilder::new();
        let mut default_rules = Vec::new();
        if !opts.allow_harness_edits {
            for pat in HARNESS_PROTECTED_GLOBS {
                let glob = GlobBuilder::new(pat)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| PathGuardError::InvalidGlob {
                        pattern: (*pat).to_string(),
                        detail: e.to_string(),
                    })?;
                default_builder.add(glob);
                default_rules.push((*pat).to_string());
            }
        }
        if !opts.allow_gitignore_edit {
            for pat in GITIGNORE_PROTECTED_GLOBS {
                let glob = GlobBuilder::new(pat)
                    .case_insensitive(true)
                    .build()
                    .map_err(|e| PathGuardError::InvalidGlob {
                        pattern: (*pat).to_string(),
                        detail: e.to_string(),
                    })?;
                default_builder.add(glob);
                default_rules.push((*pat).to_string());
            }
        }
        let default_set = default_builder
            .build()
            .map_err(|e| PathGuardError::InvalidGlob {
                pattern: "<defaults>".to_string(),
                detail: e.to_string(),
            })?;

        let ci = opts
            .case_insensitive
            .unwrap_or(cfg!(any(target_os = "windows", target_os = "macos")));
        let mut user_builder = GlobSetBuilder::new();
        let mut user_rules = Vec::new();
        if opts.protect_tests {
            for pat in protect_tests_globs() {
                add_user_glob(&mut user_builder, &mut user_rules, pat, ci)?;
            }
        }
        for pat in &opts.extra_globs {
            add_user_glob(&mut user_builder, &mut user_rules, pat, ci)?;
        }
        let user_set = user_builder
            .build()
            .map_err(|e| PathGuardError::InvalidGlob {
                pattern: "<user-globs>".to_string(),
                detail: e.to_string(),
            })?;

        let mut active_rel_paths = Vec::new();
        let mut active_abs_paths = Vec::new();
        for raw_out in &opts.active_output_paths {
            let candidate = if raw_out.is_absolute() {
                raw_out.clone()
            } else {
                canon_root.join(raw_out)
            };
            let resolved = resolve_best_effort(&canon_root, &candidate);
            let label = if let Some(rel) = strip_canonical_prefix(&canon_root, &resolved) {
                let rel_norm = normalize_rel_path(&rel.to_string_lossy());
                let rule = format!("active-output:{rel_norm}");
                if !rel_norm.is_empty() {
                    active_rel_paths.push((rel_norm.to_lowercase(), rule.clone()));
                }
                rule
            } else {
                format!("active-output:{}", resolved.to_string_lossy())
            };
            active_abs_paths.push((resolved, label));
        }

        Ok(Self {
            default_set,
            default_rules,
            user_set,
            user_rules,
            active_rel_paths,
            active_abs_paths,
        })
    }

    /// Return the first rule matching `rel_path`, if any.
    pub fn matched_rule(&self, rel_path: &str) -> Option<String> {
        let Some(norm) = collapse_rel_path(rel_path) else {
            return Some("parent-traversal".to_string());
        };
        if norm.is_empty() {
            return None;
        }
        if let Some(idx) = self.default_set.matches(&norm).into_iter().next() {
            return self.default_rules.get(idx).cloned();
        }
        let lower = norm.to_lowercase();
        for (active_lower, rule) in &self.active_rel_paths {
            if lower == *active_lower {
                return Some(rule.clone());
            }
        }
        if let Some(idx) = self.user_set.matches(&norm).into_iter().next() {
            return self.user_rules.get(idx).cloned();
        }
        None
    }

    /// Return `true` if `rel_path` matches any protected rule.
    pub fn is_protected(&self, rel_path: &str) -> bool {
        self.matched_rule(rel_path).is_some()
    }

    /// Enforce canonical containment within `root` and reject writes to any
    /// protected path or active output file.
    pub fn check_writable(&self, root: &Path, candidate: &Path) -> Result<PathBuf, PathGuardError> {
        let canon_target = contain_within(root, candidate)?;
        let canon_root = std::fs::canonicalize(root).map_err(|e| PathGuardError::Io {
            path: root.to_path_buf(),
            detail: format!("failed to canonicalize repository root: {e}"),
        })?;
        let rel_str = strip_canonical_prefix(&canon_root, &canon_target)
            .map(|p| normalize_rel_path(&p.to_string_lossy()))
            .unwrap_or_else(|| canon_target.to_string_lossy().into_owned());

        for (active_abs, rule) in &self.active_abs_paths {
            if same_canonical_path(&canon_target, active_abs) {
                return Err(PathGuardError::ProtectedPath {
                    path: rel_str,
                    rule: rule.clone(),
                });
            }
        }

        if let Some(rule) = self.matched_rule(&rel_str) {
            return Err(PathGuardError::ProtectedPath {
                path: rel_str,
                rule,
            });
        }

        Ok(canon_target)
    }
}

fn add_user_glob(
    builder: &mut GlobSetBuilder,
    rules: &mut Vec<String>,
    raw_pattern: &str,
    case_insensitive: bool,
) -> Result<(), PathGuardError> {
    let normalized = normalize_rel_path(raw_pattern);
    if normalized.is_empty() {
        return Err(PathGuardError::InvalidGlob {
            pattern: raw_pattern.to_string(),
            detail: "glob pattern is empty".to_string(),
        });
    }
    let glob = GlobBuilder::new(&normalized)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|e| PathGuardError::InvalidGlob {
            pattern: raw_pattern.to_string(),
            detail: e.to_string(),
        })?;
    builder.add(glob);
    rules.push(normalized);
    Ok(())
}

fn resolve_best_effort(canon_root: &Path, path: &Path) -> PathBuf {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    if let Ok(contained) = contain_within(canon_root, path) {
        return contained;
    }
    // Canonicalize the deepest existing ancestor for paths outside `canon_root`.
    let mut tail = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(resolved) = std::fs::canonicalize(&cur) {
            let mut out = resolved;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
            if !cur.pop() {
                break;
            }
        } else {
            break;
        }
    }
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn make_repo() -> TempDir {
        let dir = TempDir::new().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        dir
    }

    #[cfg(windows)]
    fn create_junction(link: &Path, target: &Path) {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .status()
            .expect("run mklink /J");
        assert!(
            status.success(),
            "mklink /J {} {} failed: {status}",
            link.display(),
            target.display()
        );
    }

    #[test]
    fn normalize_rel_path_handles_slashes_and_prefixes() {
        assert_eq!(normalize_rel_path(""), "");
        assert_eq!(normalize_rel_path("/"), "");
        assert_eq!(normalize_rel_path("./"), "");
        assert_eq!(normalize_rel_path("././src\\lib.rs"), "src/lib.rs");
        assert_eq!(normalize_rel_path("/src//sub\\mod.rs/"), "src/sub/mod.rs");
        assert_eq!(normalize_rel_path("a/./b"), "a/b");
        assert_eq!(normalize_rel_path("a/../b"), "a/../b");
        assert_eq!(normalize_rel_path("foo./bar"), "foo./bar");
    }

    #[test]
    fn ntfs_hazards_rejected_on_all_platforms() {
        let bad_components = [
            "foo.txt:stream",
            "Zone.Identifier:data",
            "foo:bar",
            "foo.",
            "dir.",
            "foo ",
            "dir ",
            "foo. ",
            "CON",
            "con.txt",
            "NUL",
            "nul.rs",
            "PRN",
            "AUX",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt9.txt",
            "CON .txt",
        ];
        for comp in bad_components {
            assert!(
                matches!(
                    validate_ntfs_component(comp),
                    Err(PathGuardError::NtfsHazard { .. })
                ),
                "expected NtfsHazard for {comp:?}"
            );
        }

        assert!(matches!(
            validate_ntfs_component("bad\0name"),
            Err(PathGuardError::NullByte { .. })
        ));

        for ok_comp in [
            "lib.rs",
            ".gitignore",
            ".polymorph",
            "config.toml",
            "console.rs",
            "null.rs",
            "aux_helper.rs",
            "com10.txt",
            "lpt0.txt",
        ] {
            assert!(
                validate_ntfs_component(ok_comp).is_ok(),
                "unexpected error for {ok_comp:?}"
            );
        }
    }

    #[test]
    fn validate_rel_path_hygiene_rejects_bad_paths() {
        assert!(matches!(
            validate_rel_path_hygiene(""),
            Err(PathGuardError::EmptyPath)
        ));
        assert!(matches!(
            validate_rel_path_hygiene("./"),
            Err(PathGuardError::EmptyPath)
        ));
        assert!(matches!(
            validate_rel_path_hygiene("src/a\0b.rs"),
            Err(PathGuardError::NullByte { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("../outside.rs"),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("..\\evil.rs"),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("sub/file.rs:Zone.Identifier"),
            Err(PathGuardError::NtfsHazard { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("dir./a.rs"),
            Err(PathGuardError::NtfsHazard { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("dir /a.rs"),
            Err(PathGuardError::NtfsHazard { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("src/COM1.rs"),
            Err(PathGuardError::NtfsHazard { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("C:\\Windows\\System32\\cmd.exe"),
            Err(PathGuardError::NtfsHazard { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("/etc/passwd"),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("\\Windows\\System32"),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("/"),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            validate_rel_path_hygiene("\\"),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert_eq!(
            validate_rel_path_hygiene("./src\\lib.rs").unwrap(),
            "src/lib.rs"
        );
    }

    #[test]
    fn contain_within_handles_existing_new_and_traversal() {
        let repo = make_repo();
        let root = repo.path();
        let canon_root = fs::canonicalize(root).unwrap();

        let existing = contain_within(root, Path::new("src/lib.rs")).unwrap();
        assert_eq!(existing, canon_root.join("src/lib.rs"));

        let nested_new = contain_within(root, Path::new("new_dir/sub/file.rs")).unwrap();
        assert_eq!(nested_new, canon_root.join("new_dir/sub/file.rs"));

        let abs_ok = contain_within(root, &root.join("src/lib.rs")).unwrap();
        assert_eq!(abs_ok, canon_root.join("src/lib.rs"));

        let normalized_traversal = contain_within(root, Path::new("src/../src/lib.rs")).unwrap();
        assert_eq!(normalized_traversal, canon_root.join("src/lib.rs"));

        assert!(matches!(
            contain_within(root, Path::new("")),
            Err(PathGuardError::EmptyPath)
        ));
        assert!(matches!(
            contain_within(root, Path::new("a/../../escape")),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("..\\escape")),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("src/foo.txt:stream")),
            Err(PathGuardError::NtfsHazard { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("src/CON.rs")),
            Err(PathGuardError::NtfsHazard { .. })
        ));

        let outside = TempDir::new().unwrap();
        assert!(matches!(
            contain_within(root, &outside.path().join("secret.txt")),
            Err(PathGuardError::OutsideRoot { .. })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn contain_within_rejects_unc_and_other_drive_without_network_probe() {
        let repo = make_repo();
        let root = repo.path();

        // Use documentation-range IP so any accidental SMB probe would stall.
        let cases = [
            r"\\198.51.100.1\share\x",
            r"\\?\UNC\198.51.100.1\share\x",
            r"//198.51.100.1/share/x",
            r"\/198.51.100.1/share/x",
            r"/\198.51.100.1\share\x",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\x",
            r"\\",
            r"\/",
            r"/\",
        ];
        for raw in cases {
            let start = std::time::Instant::now();
            let res = contain_within(root, Path::new(raw));
            let elapsed = start.elapsed();
            assert!(
                matches!(res, Err(PathGuardError::OutsideRoot { .. })),
                "expected OutsideRoot for {raw:?}, got {res:?}"
            );
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "prefix rejection for {raw:?} took {elapsed:?} (possible network probe)"
            );
        }

        let canon_root = fs::canonicalize(root).unwrap();
        let root_drive = canon_root.components().find_map(|c| match c {
            Component::Prefix(p) => match p.kind() {
                std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => Some(d),
                _ => None,
            },
            _ => None,
        });
        if let Some(drive) = root_drive {
            let other = if drive.eq_ignore_ascii_case(&b'Z') {
                'Y'
            } else {
                'Z'
            };
            let other_drive_path = format!(r"{other}:\some\file.txt");
            let other_verbatim_path = format!(r"\\?\{other}:\some\file.txt");
            for raw in [other_drive_path, other_verbatim_path] {
                let start = std::time::Instant::now();
                let res = contain_within(root, Path::new(&raw));
                let elapsed = start.elapsed();
                assert!(
                    matches!(res, Err(PathGuardError::OutsideRoot { .. })),
                    "expected OutsideRoot for {raw:?}, got {res:?}"
                );
                assert!(
                    elapsed < std::time::Duration::from_millis(500),
                    "drive rejection for {raw:?} took {elapsed:?}"
                );
            }
        }
    }

    #[test]
    fn contain_within_rejects_missing_parent_with_existing_link_after_pop() {
        let repo = make_repo();
        let root = repo.path();
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("secret.txt"), "secret").unwrap();

        #[cfg(windows)]
        {
            let link = root.join("esc");
            create_junction(&link, outside.path());
            let res = contain_within(root, Path::new("missing/../esc/secret.txt"));
            let _ = fs::remove_dir(&link);
            assert!(
                matches!(res, Err(PathGuardError::SymlinkEscape { .. })),
                "expected SymlinkEscape, got {res:?}"
            );
        }

        #[cfg(unix)]
        {
            let link = root.join("esc");
            std::os::unix::fs::symlink(outside.path(), &link).unwrap();
            let res = contain_within(root, Path::new("missing/../esc/secret.txt"));
            assert!(
                matches!(res, Err(PathGuardError::SymlinkEscape { .. })),
                "expected SymlinkEscape, got {res:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_candidate_prefix_allows_cross_drive_junction_root_disk() {
        let canon_root = Path::new(r"\\?\I:\real\repo");
        let junction_root = Path::new(r"C:\work\repo");

        assert!(check_windows_candidate_prefix(
            canon_root,
            Some(junction_root),
            Path::new(r"C:\work\repo\src\lib.rs"),
        )
        .is_ok());
        assert!(check_windows_candidate_prefix(
            canon_root,
            Some(junction_root),
            Path::new(r"\\?\I:\real\repo\src\lib.rs"),
        )
        .is_ok());
        assert!(matches!(
            check_windows_candidate_prefix(
                canon_root,
                Some(junction_root),
                Path::new(r"D:\other\file.txt"),
            ),
            Err(PathGuardError::OutsideRoot { .. })
        ));
        assert!(matches!(
            check_windows_candidate_prefix(
                canon_root,
                Some(junction_root),
                Path::new(r"\\198.51.100.1\share\x"),
            ),
            Err(PathGuardError::OutsideRoot { .. })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn contain_within_rejects_symlink_and_chain_to_unc_without_network_probe() {
        let repo = make_repo();
        let root = repo.path();

        let evil_unc = root.join("evil_unc");
        let chain_unc = root.join("chain_unc");
        let evil_dir_unc = root.join("evil_dir_unc");
        let via_dir_unc = root.join("via_dir_unc");
        let unc_target = Path::new(r"\\198.51.100.1\share\x");

        match std::os::windows::fs::symlink_file(unc_target, &evil_unc) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(1314) => return,
            Err(e) => panic!("unexpected symlink_file error: {e}"),
        }
        std::os::windows::fs::symlink_file(&evil_unc, &chain_unc).unwrap();
        std::os::windows::fs::symlink_dir(unc_target, &evil_dir_unc).unwrap();
        std::os::windows::fs::symlink_file(evil_dir_unc.join("nested.rs"), &via_dir_unc).unwrap();

        let deep_nested = root.join("deep").join("nested");
        fs::create_dir_all(&deep_nested).unwrap();
        let benign_dir_link = root.join("benign_dir_link");
        std::os::windows::fs::symlink_dir(&deep_nested, &benign_dir_link).unwrap();

        let bypass_missing_dotdot = root.join("bypass_missing_dotdot");
        std::os::windows::fs::symlink_file(
            Path::new(r"nonexistent\..\evil_unc"),
            &bypass_missing_dotdot,
        )
        .unwrap();
        let bypass_dirsym_dotdot = root.join("bypass_dirsym_dotdot");
        std::os::windows::fs::symlink_file(
            Path::new(r"benign_dir_link\..\evil_unc"),
            &bypass_dirsym_dotdot,
        )
        .unwrap();

        let sub_dir = root.join("sub");
        fs::create_dir(&sub_dir).unwrap();
        let bypass_leading_then_mid_dotdot = sub_dir.join("bypass_leading_then_mid_dotdot");
        std::os::windows::fs::symlink_file(
            Path::new(r"..\nonexistent\..\evil_unc"),
            &bypass_leading_then_mid_dotdot,
        )
        .unwrap();

        let bypass_ads = root.join("bypass_ads");
        std::os::windows::fs::symlink_file(Path::new("evil_unc:foo"), &bypass_ads).unwrap();
        let bypass_ads_data = root.join("bypass_ads_data");
        std::os::windows::fs::symlink_file(Path::new("evil_unc::$DATA"), &bypass_ads_data).unwrap();

        for rel in [
            "evil_unc",
            "chain_unc",
            "evil_dir_unc",
            "via_dir_unc",
            "bypass_missing_dotdot",
            "bypass_dirsym_dotdot",
            "sub/bypass_leading_then_mid_dotdot",
            "bypass_ads",
            "bypass_ads_data",
        ] {
            let start = std::time::Instant::now();
            let res = contain_within(root, Path::new(rel));
            let elapsed = start.elapsed();
            assert!(
                matches!(res, Err(PathGuardError::SymlinkEscape { .. })),
                "expected SymlinkEscape for {rel:?}, got {res:?}"
            );
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "symlink UNC rejection for {rel:?} took {elapsed:?} (possible network probe)"
            );
        }

        let target_file = root.join("target.txt");
        fs::write(&target_file, "ok").unwrap();
        let good_rel = sub_dir.join("good_rel");
        std::os::windows::fs::symlink_file(Path::new(r"..\target.txt"), &good_rel).unwrap();
        let resolved = contain_within(root, Path::new("sub/good_rel"))
            .expect("benign leading-relative symlink inside root should succeed");
        let canon_target = fs::canonicalize(&target_file).unwrap();
        assert_eq!(resolved, canon_target);
    }

    #[cfg(windows)]
    #[test]
    fn contain_within_and_protected_paths_reject_symlink_to_ntfs_ads() {
        let repo = make_repo();
        let root = repo.path();

        let gitattr = root.join(".gitattributes");
        fs::write(&gitattr, "* text=auto\n").unwrap();
        let gitattr_ads = root.join(".gitattributes:evil");
        fs::write(&gitattr_ads, "payload").unwrap();

        let link_gitattr_ads = root.join("link_gitattr_ads");
        match std::os::windows::fs::symlink_file(
            Path::new(".gitattributes:evil"),
            &link_gitattr_ads,
        ) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(1314) => return,
            Err(e) => panic!("unexpected symlink_file error: {e}"),
        }

        let contain_res = contain_within(root, Path::new("link_gitattr_ads"));
        assert!(
            matches!(contain_res, Err(PathGuardError::SymlinkEscape { .. })),
            "expected SymlinkEscape for symlink to ADS, got {contain_res:?}"
        );

        let guard = ProtectedPaths::compile(root, &ProtectedPathsOptions::default()).unwrap();
        let write_res = guard.check_writable(root, Path::new("link_gitattr_ads"));
        assert!(
            matches!(write_res, Err(PathGuardError::SymlinkEscape { .. })),
            "expected SymlinkEscape from check_writable for symlink to ADS, got {write_res:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn ntfs_junction_escapes_dangling_and_internal_links() {
        let repo = make_repo();
        let root = repo.path();
        let canon_root = fs::canonicalize(root).unwrap();
        let outside = TempDir::new().unwrap();
        fs::write(outside.path().join("outside.txt"), "no").unwrap();

        let outside_link = root.join("outside_junc");
        create_junction(&outside_link, outside.path());

        let dangling_target = outside.path().join("will_vanish");
        fs::create_dir(&dangling_target).unwrap();
        let dangling_link = root.join("dangling_junc");
        create_junction(&dangling_link, &dangling_target);
        fs::remove_dir(&dangling_target).unwrap();

        let internal_dir = root.join("real_sub");
        fs::create_dir(&internal_dir).unwrap();
        fs::write(internal_dir.join("ok.txt"), "yes").unwrap();
        let internal_link = root.join("internal_junc");
        create_junction(&internal_link, &internal_dir);

        let polymorph_dir = root.join(".polymorph");
        fs::create_dir(&polymorph_dir).unwrap();
        let polymorph_link = root.join("poly_junc");
        create_junction(&polymorph_link, &polymorph_dir);

        assert!(matches!(
            contain_within(root, Path::new("outside_junc")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("outside_junc/new.txt")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("outside_junc/../still_bad.txt")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("dangling_junc")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("dangling_junc/new.txt")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));

        let ok = contain_within(root, Path::new("internal_junc/ok.txt")).unwrap();
        assert_eq!(ok, canon_root.join("real_sub/ok.txt"));

        let guard = ProtectedPaths::compile(root, &ProtectedPathsOptions::default()).unwrap();
        let poly_res = guard.check_writable(root, Path::new("poly_junc/config.toml"));
        assert!(
            matches!(poly_res, Err(PathGuardError::ProtectedPath { .. })),
            "expected ProtectedPath through junction, got {poly_res:?}"
        );

        let _ = fs::remove_dir(&outside_link);
        let _ = fs::remove_dir(&dangling_link);
        let _ = fs::remove_dir(&internal_link);
        let _ = fs::remove_dir(&polymorph_link);
    }

    #[test]
    fn real_symlinks_enforced_when_supported() {
        let repo = make_repo();
        let root = repo.path();
        let canon_root = fs::canonicalize(root).unwrap();
        let outside = TempDir::new().unwrap();
        let outside_file = outside.path().join("outside.txt");
        fs::write(&outside_file, "secret").unwrap();
        let dangling_target = outside.path().join("nonexistent_file.txt");

        let file_link = root.join("file_link.txt");
        let dir_link = root.join("dir_link");
        let dangling_link = root.join("dangling_link.txt");
        let internal_link = root.join("internal_link.rs");

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_file, &file_link).unwrap();
            std::os::unix::fs::symlink(outside.path(), &dir_link).unwrap();
            std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();
            std::os::unix::fs::symlink(root.join("src/lib.rs"), &internal_link).unwrap();
        }

        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_file(&outside_file, &file_link) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(1314) => return,
                Err(e) => panic!("unexpected symlink_file error: {e}"),
            }
            std::os::windows::fs::symlink_dir(outside.path(), &dir_link).unwrap();
            std::os::windows::fs::symlink_file(&dangling_target, &dangling_link).unwrap();
            std::os::windows::fs::symlink_file(root.join("src/lib.rs"), &internal_link).unwrap();
        }

        assert!(matches!(
            contain_within(root, Path::new("file_link.txt")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("dir_link/new.txt")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        assert!(matches!(
            contain_within(root, Path::new("dangling_link.txt")),
            Err(PathGuardError::SymlinkEscape { .. })
        ));
        let ok = contain_within(root, Path::new("internal_link.rs")).unwrap();
        assert_eq!(ok, canon_root.join("src/lib.rs"));
    }

    #[test]
    fn default_protected_paths_and_active_outputs() {
        let repo = make_repo();
        let root = repo.path();
        let active_rel = PathBuf::from("events.jsonl");
        let active_nested = root.join("artifacts/receipt.json");
        let outside = TempDir::new().unwrap();
        let active_outside = outside.path().join("external.sarif");

        let guard = ProtectedPaths::compile(
            root,
            &ProtectedPathsOptions {
                active_output_paths: vec![active_rel, active_nested, active_outside.clone()],
                ..Default::default()
            },
        )
        .unwrap();

        for protected in [
            ".polymorph/config.toml",
            ".Polymorph/drive.lock",
            "sub/.polymorph",
            "sub/.polymorph/config.toml",
            "src/../.polymorph/config.toml",
            ".git",
            ".git/hooks/pre-commit",
            ".GIT/config",
            "sub/.git/config",
            ".gitattributes",
            ".gitmodules",
            ".gitignore",
            "sub/.gitignore",
            "events.jsonl",
            "EVENTS.JSONL",
            "artifacts/receipt.json",
        ] {
            assert!(
                guard.is_protected(protected),
                "expected {protected:?} to be protected"
            );
            assert!(
                matches!(
                    guard.check_writable(root, Path::new(protected)),
                    Err(PathGuardError::ProtectedPath { .. })
                ),
                "expected check_writable to reject {protected:?}"
            );
        }

        assert!(guard.is_protected("../outside"));
        assert!(guard.is_protected("../.git/config"));
        assert_eq!(
            guard.matched_rule("../outside").as_deref(),
            Some("parent-traversal")
        );
        assert!(!guard.is_protected("src/../src/lib.rs"));

        assert!(guard.check_writable(root, Path::new("src/lib.rs")).is_ok());

        // Allowing harness and gitignore edits still keeps active outputs protected.
        let relaxed = ProtectedPaths::compile(
            root,
            &ProtectedPathsOptions {
                allow_harness_edits: true,
                allow_gitignore_edit: true,
                active_output_paths: vec![PathBuf::from("events.jsonl"), active_outside],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!relaxed.is_protected(".polymorph/config.toml"));
        assert!(!relaxed.is_protected(".git/config"));
        assert!(!relaxed.is_protected(".gitignore"));
        assert!(relaxed.is_protected("../outside"));
        assert!(relaxed.is_protected("events.jsonl"));
        assert!(matches!(
            relaxed.check_writable(root, Path::new("events.jsonl")),
            Err(PathGuardError::ProtectedPath { .. })
        ));
    }

    #[test]
    fn case_insensitive_glob_matching_respects_option() {
        let repo = make_repo();
        let root = repo.path();

        let ci_guard = ProtectedPaths::compile(
            root,
            &ProtectedPathsOptions {
                extra_globs: vec!["secrets/*.pem".to_string()],
                case_insensitive: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(ci_guard.is_protected("SECRETS/KEY.PEM"));
        assert!(ci_guard.is_protected("secrets\\key.pem"));

        let cs_guard = ProtectedPaths::compile(
            root,
            &ProtectedPathsOptions {
                extra_globs: vec!["secrets/*.pem".to_string()],
                case_insensitive: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(cs_guard.is_protected("secrets/key.pem"));
        assert!(!cs_guard.is_protected("SECRETS/KEY.PEM"));
        // Default harness rules stay case-insensitive regardless of user glob mode.
        assert!(cs_guard.is_protected(".GIT/config"));
        assert!(cs_guard.is_protected(".Polymorph/state.json"));

        let default_guard = ProtectedPaths::compile(
            root,
            &ProtectedPathsOptions {
                extra_globs: vec!["secrets/*.pem".to_string()],
                case_insensitive: None,
                ..Default::default()
            },
        )
        .unwrap();
        let expected_ci = cfg!(any(target_os = "windows", target_os = "macos"));
        assert_eq!(default_guard.is_protected("SECRETS/KEY.PEM"), expected_ci);
    }

    #[test]
    fn protect_tests_preset_covers_languages_and_allows_source() {
        let repo = make_repo();
        let root = repo.path();
        let guard = ProtectedPaths::compile(
            root,
            &ProtectedPathsOptions {
                protect_tests: true,
                case_insensitive: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

        let protected_samples = [
            // Rust
            "tests/integration.rs",
            "crates/core/tests/unit.rs",
            "src/foo_test.rs",
            "src/foo_tests.rs",
            "Cargo.toml",
            "crates/core/Cargo.toml",
            "Cargo.lock",
            "build.rs",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            // Python
            "test_calc.py",
            "tests/test_calc.py",
            "pkg/calc_test.py",
            "conftest.py",
            "pytest.ini",
            "pyproject.toml",
            "setup.cfg",
            "tox.ini",
            // JS/TS
            "src/app.test.js",
            "src/app.test.ts",
            "src/app.test.jsx",
            "src/app.test.tsx",
            "src/app.spec.js",
            "src/app.spec.ts",
            "src/app.spec.jsx",
            "src/app.spec.tsx",
            "__tests__/helper.js",
            "src/__tests__/helper.ts",
            "package.json",
            "jest.config.js",
            "vitest.config.ts",
            "tsconfig.json",
            // C/C++
            "src/math_test.c",
            "src/math_test.cc",
            "src/math_test.cpp",
            "src/math_test.cxx",
            "src/test_math.c",
            "src/test_math.cc",
            "src/test_math.cpp",
            "CMakeLists.txt",
            "Makefile",
            "meson.build",
            "CTestTestfile.cmake",
            // CI & task runners
            ".github/workflows/ci.yml",
            "justfile",
            "Justfile",
            "Taskfile.yml",
        ];
        for path in protected_samples {
            assert!(
                guard.is_protected(path),
                "expected protect_tests preset to protect {path:?}"
            );
        }

        let writable_samples = [
            "src/lib.rs",
            "src/contest.rs",
            "app/calc.py",
            "src/index.ts",
            "src/math.c",
            "src/helper.cpp",
        ];
        for path in writable_samples {
            assert!(
                !guard.is_protected(path),
                "expected {path:?} to remain writable under protect_tests"
            );
            assert!(guard.check_writable(root, Path::new(path)).is_ok());
        }
    }
}

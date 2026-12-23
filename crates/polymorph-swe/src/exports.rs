//! Trust exports: SARIF 2.1.0, DSSE v1 / in-toto Statement v1 Ed25519
//! attestations, offline single-file HTML trace, and deterministic Markdown PR report.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use clap::{Args, Subcommand};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use polymorph_core::config::sha256_prefixed;
use polymorph_drive::DriveEvent;

use crate::ledger::{
    canonical_json_bytes, load_events_or_ledger, write_bytes_atomic, LoadedEventStream, ReceiptV1,
};
use crate::CliExit;

/// DSSE payload type for in-toto statements.
pub const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// in-toto Statement v1 `_type`.
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// Polymorph drive attestation predicate URI.
pub const POLYMORPH_PREDICATE_TYPE: &str = "https://shienar.com/polymorph/drive/v1";

const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SIGNING_KEY_ENV: &str = "POLYMORPH_LEDGER_SIGNING_KEY";

/// Additional structured finding (e.g. LSP or proof-gate veto) exported to SARIF.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SarifFinding {
    pub rule_id: String,
    pub severity: String,
    pub message: String,
    pub file: Option<String>,
    pub start_line: Option<u32>,
}

/// Result of verifying a DSSE v1 Ed25519 attestation envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseVerifyReport {
    pub valid: bool,
    pub payload_type: String,
    pub predicate_type: String,
    pub keyid: String,
    pub ledger_head_hash: Option<String>,
}

/// `polymorph trace <verb>`.
#[derive(Debug, Subcommand)]
pub enum TraceCmd {
    /// Export an offline single-file HTML trace from `--events-json` or `ledger.jsonl`.
    Export {
        /// Input `--events-json` or `ledger.jsonl` file.
        #[arg(long)]
        events: PathBuf,
        /// Output HTML file path.
        #[arg(long)]
        out: PathBuf,
    },
}

/// Arguments for `polymorph report`.
#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Input `--events-json` or `ledger.jsonl` file.
    #[arg(long)]
    pub events: PathBuf,
    /// Output format (`md` only).
    #[arg(long, default_value = "md")]
    pub format: String,
    /// Optional output file path (defaults to stdout).
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    payload_type: String,
    payload: String,
    signatures: Vec<DsseSignatureEntry>,
}

#[derive(Debug, Deserialize)]
struct DsseSignatureEntry {
    #[serde(default)]
    keyid: String,
    sig: String,
}

fn map_sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_uppercase().as_str() {
        "P0" | "P1" | "ERROR" | "CRITICAL" | "HIGH" | "VETO" => "error",
        "P2" | "WARN" | "WARNING" | "MEDIUM" => "warning",
        "P3" | "NOTE" | "INFO" | "LOW" => "note",
        _ => "warning",
    }
}

fn infer_finding_rule_and_level(location: &str, message: &str) -> (&'static str, &'static str) {
    let loc_lower = location.to_ascii_lowercase();
    let msg_lower = message.to_ascii_lowercase();
    let msg_trim = message.trim_start();
    let msg_upper = msg_trim.to_ascii_uppercase();

    if loc_lower.contains("proof-gate")
        || loc_lower.starts_with("proof:")
        || msg_lower.contains("proof-gate")
    {
        return ("polymorph/proof-veto", "error");
    }
    if loc_lower.starts_with("lsp:")
        || loc_lower.contains("lsp-error")
        || msg_lower.starts_with("lsp ")
        || msg_lower.starts_with("[lsp]")
    {
        return ("polymorph/lsp-error", "error");
    }

    for (prefix, level) in [
        ("P0", "error"),
        ("P1", "error"),
        ("P2", "warning"),
        ("P3", "note"),
    ] {
        let bracket = format!("[{prefix}]");
        let colon = format!("{prefix}:");
        let space = format!("{prefix} ");
        if msg_upper.starts_with(&bracket)
            || msg_upper.starts_with(&colon)
            || msg_upper.starts_with(&space)
        {
            return match prefix {
                "P0" | "P1" => ("polymorph/review-error", level),
                "P2" => ("polymorph/review-warning", level),
                _ => ("polymorph/review-note", level),
            };
        }
    }

    ("polymorph/review-finding", "warning")
}

fn normalize_uri(raw: &str) -> String {
    raw.replace('\\', "/")
}

/// Extract a `file:line` or file-path location token from a reviewer finding
/// summary formatted as `"{severity} {location} {message}"`.
pub(crate) fn extract_finding_location(raw: &str) -> Option<String> {
    let mut parts = raw.split_whitespace();
    let first = parts.next()?;
    let sev_candidate = first.trim_matches(|c: char| matches!(c, '[' | ']' | ':' | ','));
    let is_sev = matches!(
        sev_candidate.to_ascii_uppercase().as_str(),
        "P0" | "P1"
            | "P2"
            | "P3"
            | "CRITICAL"
            | "HIGH"
            | "MEDIUM"
            | "LOW"
            | "ERROR"
            | "WARN"
            | "WARNING"
            | "INFO"
            | "NOTE"
    );
    let loc_candidate = if is_sev { parts.next()? } else { first };
    let cleaned =
        loc_candidate.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '`' | '\'' | '"'));
    if cleaned.is_empty() || cleaned.starts_with("http://") || cleaned.starts_with("https://") {
        return None;
    }
    let has_line_suffix = cleaned
        .rsplit_once(':')
        .is_some_and(|(path, line)| !path.is_empty() && line.parse::<u32>().is_ok());
    let has_path_shape = cleaned.contains('/') || cleaned.contains('\\') || cleaned.contains('.');
    if has_line_suffix || has_path_shape {
        Some(cleaned.trim_end_matches(':').to_string())
    } else {
        None
    }
}

fn effective_finding_location(location: &str, message: &str) -> String {
    if !location.trim().is_empty() {
        location.trim().to_string()
    } else {
        extract_finding_location(message).unwrap_or_default()
    }
}

fn markdown_code_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut cur = 0usize;
    for b in content.bytes() {
        if b == b'`' {
            cur += 1;
            max_run = max_run.max(cur);
        } else {
            cur = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

fn parse_location(raw: &str) -> (String, u32) {
    let normalized = normalize_uri(raw.trim());
    if normalized.is_empty() {
        return ("unknown".to_string(), 1);
    }
    // Strip optional trailing `:col` when the location is `file:line:col`.
    let parts: Vec<&str> = normalized.rsplitn(3, ':').collect();
    if parts.len() == 3 {
        if let (Ok(_col), Ok(line)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
            let path = parts[2];
            if !path.is_empty() {
                return (path.to_string(), line.max(1));
            }
        }
    }
    if let Some((path, suffix)) = normalized.rsplit_once(':') {
        if !path.is_empty() {
            if let Ok(line) = suffix.parse::<u32>() {
                return (path.to_string(), line.max(1));
            }
        }
    }
    (normalized, 1)
}

fn rule_description(rule_id: &str) -> &'static str {
    match rule_id {
        "polymorph/proof-veto" => "Proof gate refused or failed verification.",
        "polymorph/lsp-error" => "Language server diagnostic error.",
        "polymorph/review-error" => "High-severity reviewer finding (P0/P1).",
        "polymorph/review-warning" => "Medium-severity reviewer finding (P2).",
        "polymorph/review-note" => "Informational reviewer finding (P3).",
        _ => "Polymorph verification finding.",
    }
}

/// Build a SARIF 2.1.0 JSON report from drive events and optional extra findings.
pub fn build_sarif_v210(events: &[DriveEvent], extra_findings: &[SarifFinding]) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results: Vec<Value> = Vec::new();

    let mut register_rule = |rule_id: &str, level: &str| {
        rules.entry(rule_id.to_string()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "shortDescription": { "text": rule_description(rule_id) },
                "defaultConfiguration": { "level": level },
            })
        });
    };

    for event in events {
        match event {
            DriveEvent::Finding { location, message } => {
                let resolved_loc = effective_finding_location(location, message);
                let (rule_id, level) = infer_finding_rule_and_level(&resolved_loc, message);
                register_rule(rule_id, level);
                let (uri, start_line) = parse_location(&resolved_loc);
                results.push(json!({
                    "ruleId": rule_id,
                    "level": level,
                    "message": { "text": message },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri },
                            "region": { "startLine": start_line },
                        }
                    }],
                }));
            }
            DriveEvent::Proof {
                verdict,
                class,
                summary,
                trust_tier,
                backend,
                ..
            } if !verdict.eq_ignore_ascii_case("proved") => {
                let rule_id = "polymorph/proof-veto";
                let level = "error";
                register_rule(rule_id, level);
                let uri = backend
                    .as_deref()
                    .map(|b| format!("proof-gate:{b}"))
                    .unwrap_or_else(|| "proof-gate".to_string());
                let detail = match (class.as_deref(), trust_tier.as_deref()) {
                    (Some(c), Some(t)) => {
                        format!("proof verdict={verdict} class={c} trust_tier={t}: {summary}")
                    }
                    (Some(c), None) => format!("proof verdict={verdict} class={c}: {summary}"),
                    (None, Some(t)) => format!("proof verdict={verdict} trust_tier={t}: {summary}"),
                    (None, None) => format!("proof verdict={verdict}: {summary}"),
                };
                results.push(json!({
                    "ruleId": rule_id,
                    "level": level,
                    "message": { "text": detail },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri },
                            "region": { "startLine": 1 },
                        }
                    }],
                }));
            }
            _ => {}
        }
    }

    for finding in extra_findings {
        let level = map_sarif_level(&finding.severity);
        register_rule(&finding.rule_id, level);
        let (uri, parsed_line) = finding
            .file
            .as_deref()
            .map(parse_location)
            .unwrap_or_else(|| ("unknown".to_string(), 1));
        let start_line = finding.start_line.unwrap_or(parsed_line).max(1);
        results.push(json!({
            "ruleId": finding.rule_id,
            "level": level,
            "message": { "text": finding.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": start_line },
                }
            }],
        }));
    }

    json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "polymorph",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "results": results,
        }],
    })
}

/// Atomically write a SARIF 2.1.0 JSON document to `path`.
pub fn write_sarif_atomic(path: &Path, sarif: &Value) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(sarif)?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, false)
}

/// Compute DSSE Pre-Authentication Encoding (PAE).
///
/// Format: `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn strip_sha256_prefix(digest: &str) -> String {
    digest
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(digest.trim())
        .to_ascii_lowercase()
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(trimmed.len() / 2);
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        bytes.push((hi << 4) | lo);
    }
    Some(bytes)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_32_byte_key(raw: &[u8], label: &str) -> anyhow::Result<[u8; 32]> {
    if raw.len() == 32 {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(raw);
        return Ok(arr);
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        anyhow::anyhow!("unsupported {label} encoding (expected PEM or 32-byte raw/hex/base64)")
    })?;
    let trimmed = text.trim();
    if trimmed.len() == 64 {
        if let Some(decoded) = decode_hex(trimmed) {
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid hex {label} length"))?;
            return Ok(arr);
        }
    }
    if let Ok(decoded) = BASE64_STD.decode(trimmed) {
        if decoded.len() == 32 {
            let arr: [u8; 32] = decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid base64 {label} length"))?;
            return Ok(arr);
        }
    }
    anyhow::bail!("invalid {label}: expected PEM or 32-byte raw/hex/base64 key");
}

fn parse_signing_key(raw: &[u8]) -> anyhow::Result<SigningKey> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.starts_with("-----BEGIN") {
            return SigningKey::from_pkcs8_pem(trimmed)
                .map_err(|e| anyhow::anyhow!("invalid PKCS#8 PEM signing key: {e}"));
        }
    }
    let secret = parse_32_byte_key(raw, "Ed25519 signing key")?;
    Ok(SigningKey::from_bytes(&secret))
}

fn parse_verifying_key(raw: &[u8]) -> anyhow::Result<VerifyingKey> {
    if raw.len() == 32 {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(raw);
        return VerifyingKey::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {e}"));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if trimmed.starts_with("-----BEGIN") {
            return VerifyingKey::from_public_key_pem(trimmed)
                .map_err(|e| anyhow::anyhow!("invalid SPKI PEM public key: {e}"));
        }
    }
    let bytes = parse_32_byte_key(raw, "Ed25519 public key")?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {e}"))
}

/// Build an in-toto Statement v1 wrapped in a DSSE v1 envelope for `receipt`.
///
/// Looks up the signing key from `signing_key_path` or env
/// `POLYMORPH_LEDGER_SIGNING_KEY`. When no key is provided, emits
/// `signatures: []` and returns `signed = false` so callers print an `UNSIGNED`
/// warning.
pub fn build_dsse_attestation(
    receipt: &ReceiptV1,
    signing_key_path: Option<&Path>,
) -> anyhow::Result<(Value, bool)> {
    let subjects: Vec<Value> = receipt
        .artifacts
        .iter()
        .filter_map(|art| {
            art.post_sha256.as_deref().map(|digest| {
                json!({
                    "name": normalize_uri(&art.path),
                    "digest": { "sha256": strip_sha256_prefix(digest) },
                })
            })
        })
        .collect();

    let statement = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": POLYMORPH_PREDICATE_TYPE,
        "predicate": receipt,
    });
    let payload_bytes = canonical_json_bytes(&statement);
    let payload_b64 = BASE64_STD.encode(&payload_bytes);

    let key_path = signing_key_path.map(PathBuf::from).or_else(|| {
        std::env::var_os(SIGNING_KEY_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    if let Some(path) = key_path {
        let raw_key = fs::read(&path)
            .map_err(|e| anyhow::anyhow!("failed to read signing key {}: {e}", path.display()))?;
        let signing_key = parse_signing_key(&raw_key)?;
        let keyid = sha256_prefixed(signing_key.verifying_key().as_bytes());
        let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &payload_bytes);
        let signature = signing_key.sign(&pae);
        let sig_b64 = BASE64_STD.encode(signature.to_bytes());
        let envelope = json!({
            "payloadType": DSSE_PAYLOAD_TYPE,
            "payload": payload_b64,
            "signatures": [{
                "keyid": keyid,
                "sig": sig_b64,
            }],
        });
        Ok((envelope, true))
    } else {
        let envelope = json!({
            "payloadType": DSSE_PAYLOAD_TYPE,
            "payload": payload_b64,
            "signatures": [],
        });
        Ok((envelope, false))
    }
}

/// Atomically write a DSSE v1 envelope JSON document to `path`.
pub fn write_dsse_atomic(path: &Path, envelope: &Value) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(envelope)?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, false)
}

/// Verify a DSSE v1 / in-toto Statement v1 envelope against `pubkey_bytes` (SPKI PEM
/// or 32-byte raw/hex/base64) and optionally check `predicate.ledger_head_hash`.
pub fn verify_dsse_attestation(
    envelope_bytes: &[u8],
    pubkey_bytes: &[u8],
    expected_ledger_head_hash: Option<&str>,
) -> anyhow::Result<DsseVerifyReport> {
    let envelope: DsseEnvelope = serde_json::from_slice(envelope_bytes)
        .map_err(|e| anyhow::anyhow!("invalid DSSE envelope JSON: {e}"))?;
    if envelope.payload_type != DSSE_PAYLOAD_TYPE {
        anyhow::bail!(
            "unexpected DSSE payloadType {:?} (expected {:?})",
            envelope.payload_type,
            DSSE_PAYLOAD_TYPE
        );
    }
    if envelope.signatures.is_empty() {
        anyhow::bail!("DSSE envelope is unsigned (signatures array is empty)");
    }
    let payload_bytes = BASE64_STD
        .decode(envelope.payload.trim())
        .map_err(|e| anyhow::anyhow!("invalid base64 DSSE payload: {e}"))?;

    let verifying_key = parse_verifying_key(pubkey_bytes)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    let mut matched_keyid = None;
    for entry in &envelope.signatures {
        let sig_bytes = match BASE64_STD.decode(entry.sig.trim()) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        if verifying_key.verify_strict(&pae, &sig).is_ok() {
            matched_keyid = Some(entry.keyid.clone());
            break;
        }
    }
    let Some(keyid) = matched_keyid else {
        anyhow::bail!("no valid Ed25519 signature found for provided public key");
    };

    let statement: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| anyhow::anyhow!("DSSE payload is not valid JSON statement: {e}"))?;
    let stmt_type = statement.get("_type").and_then(Value::as_str).unwrap_or("");
    if stmt_type != IN_TOTO_STATEMENT_TYPE {
        anyhow::bail!(
            "unexpected in-toto _type {:?} (expected {:?})",
            stmt_type,
            IN_TOTO_STATEMENT_TYPE
        );
    }
    let pred_type = statement
        .get("predicateType")
        .and_then(Value::as_str)
        .unwrap_or("");
    if pred_type != POLYMORPH_PREDICATE_TYPE {
        anyhow::bail!(
            "unexpected predicateType {:?} (expected {:?})",
            pred_type,
            POLYMORPH_PREDICATE_TYPE
        );
    }

    let ledger_head_hash = statement
        .get("predicate")
        .and_then(|p| p.get("ledger_head_hash"))
        .and_then(Value::as_str)
        .map(String::from);

    if let Some(expected) = expected_ledger_head_hash {
        if ledger_head_hash.as_deref() != Some(expected) {
            anyhow::bail!(
                "attestation ledger_head_hash mismatch (got {:?}, expected {:?})",
                ledger_head_hash,
                Some(expected)
            );
        }
    }

    Ok(DsseVerifyReport {
        valid: true,
        payload_type: envelope.payload_type,
        predicate_type: pred_type.to_string(),
        keyid,
        ledger_head_hash,
    })
}

/// Strictly escape text for HTML element bodies and quoted attributes.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_md_cell(input: &str) -> String {
    input
        .replace('|', "\\|")
        .replace('\r', "")
        .replace('\n', " ")
}

fn stream_verdict(stream: &LoadedEventStream) -> String {
    if stream.interrupted.is_some() {
        return "INTERRUPTED".to_string();
    }
    if let Some(v) = stream
        .terminal
        .as_ref()
        .and_then(|t| t.get("verdict"))
        .and_then(Value::as_str)
    {
        return v.to_string();
    }
    for ev in stream.events.iter().rev() {
        if let DriveEvent::Finished { verdict } = ev {
            return verdict.clone();
        }
    }
    if stream
        .events
        .iter()
        .any(|e| matches!(e, DriveEvent::Halted { .. }))
    {
        return "HALTED".to_string();
    }
    "UNKNOWN".to_string()
}

fn stream_rollback(stream: &LoadedEventStream) -> (bool, Option<String>) {
    if let Some(t) = &stream.terminal {
        let executed = t
            .get("rollback_executed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let outcome = t
            .get("rollback_outcome")
            .and_then(Value::as_str)
            .map(String::from);
        if executed || outcome.is_some() {
            return (executed, outcome);
        }
    }
    if let Some(i) = &stream.interrupted {
        let executed = i
            .get("rollback_executed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if executed {
            return (true, Some("interrupted rollback".to_string()));
        }
    }
    if let Some(rb) = &stream.rollback {
        let mut counts = Vec::new();
        for key in [
            "restored",
            "removed",
            "removed_dirs",
            "conflicts",
            "unrestorable",
            "failed",
            "left_behind",
        ] {
            if let Some(n) = rb.get(key).and_then(Value::as_array).map(Vec::len) {
                if n > 0 {
                    counts.push(format!("{n} {key}"));
                }
            }
        }
        let summary = if counts.is_empty() {
            "rollback executed".to_string()
        } else {
            counts.join(", ")
        };
        return (true, Some(summary));
    }
    for extra in &stream.extra_events {
        if extra.get("type").and_then(Value::as_str) == Some("rollback") {
            let executed = extra
                .get("executed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let outcome = extra
                .get("outcome")
                .and_then(Value::as_str)
                .or_else(|| extra.get("summary").and_then(Value::as_str))
                .map(String::from);
            return (executed, outcome);
        }
    }
    (false, None)
}

fn latest_budget(stream: &LoadedEventStream) -> Option<&DriveEvent> {
    stream
        .events
        .iter()
        .rev()
        .find(|e| matches!(e, DriveEvent::Budget { .. }))
}

/// Render an offline single-file HTML trace with zero external network URLs and
/// strict HTML/attribute escaping on all dynamic fields.
pub fn render_html_trace(stream: &LoadedEventStream) -> String {
    let verdict = stream_verdict(stream);
    let verdict_class = match verdict.to_ascii_uppercase().as_str() {
        "PASSED" | "PROVED" => "ok",
        "INTERRUPTED" => "warn",
        _ => "fail",
    };
    let head_hash = stream.ledger_head_hash.as_deref().unwrap_or("none");
    let run_id = stream
        .raw_records
        .first()
        .map(|r| r.run_id.as_str())
        .unwrap_or("unknown");
    let (rollback_executed, rollback_outcome) = stream_rollback(stream);

    let mut html = String::with_capacity(4096);
    html.push_str(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Polymorph Trace</title>\
<style>\
:root{color-scheme:light dark;--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#475569;--border:#cbd5e1;--ok:#15803d;--warn:#b45309;--fail:#b91c1c;--badge:#e2e8f0}\
@media(prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1e293b;--fg:#f1f5f9;--muted:#94a3b8;--border:#334155;--ok:#4ade80;--warn:#fbbf24;--fail:#f87171;--badge:#334155}}\
*{box-sizing:border-box}body{margin:0;padding:24px;font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);line-height:1.45}\
.wrap{max-width:1040px;margin:0 auto;display:grid;gap:16px}\
.card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:16px}\
h1{margin:0 0 8px;font-size:1.35rem}h2{margin:0 0 10px;font-size:1.05rem}\
.row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}\
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.78rem;font-weight:600;background:var(--badge)}\
.badge.ok{color:var(--ok);border:1px solid var(--ok)}.badge.warn{color:var(--warn);border:1px solid var(--warn)}.badge.fail{color:var(--fail);border:1px solid var(--fail)}\
.banner{border-left:4px solid var(--warn);background:var(--card);padding:12px 16px;border-radius:6px}\
.callout{border-left:4px solid var(--fail);padding:8px 12px;margin:6px 0;background:var(--bg);border-radius:4px}\
.callout.ok{border-left-color:var(--ok)}\
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86rem;word-break:break-all}\
table{width:100%;border-collapse:collapse;font-size:.9rem}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top}\
pre{margin:6px 0 0;padding:10px;background:var(--bg);border:1px solid var(--border);border-radius:6px;overflow-x:auto;font-size:.84rem}\
.muted{color:var(--muted);font-size:.86rem}\
</style></head><body><div class=\"wrap\">",
    );

    // Header.
    html.push_str(&format!(
        "<header class=\"card\"><div class=\"row\"><h1>Polymorph Drive Trace</h1>\
<span class=\"badge {verdict_class}\">{}</span></div>\
<div class=\"muted\">Run ID: <span class=\"mono\">{}</span></div>\
<div class=\"muted\">ledger_head_hash: <span class=\"mono\">{}</span></div>",
        escape_html(&verdict),
        escape_html(run_id),
        escape_html(head_hash),
    ));

    // Edit format / run header badges.
    if let Some(hdr) = &stream.run_header {
        html.push_str("<div class=\"row\" style=\"margin-top:10px\">");
        if let Some(ef) = hdr.get("edit_format").and_then(Value::as_str) {
            html.push_str(&format!(
                "<span class=\"badge\">edit_format: {}</span>",
                escape_html(ef)
            ));
        }
        if let Some(ver) = hdr.get("polymorph_version").and_then(Value::as_str) {
            html.push_str(&format!(
                "<span class=\"badge\">v{}</span>",
                escape_html(ver)
            ));
        }
        if let Some(offline) = hdr.get("offline").and_then(Value::as_bool) {
            html.push_str(&format!(
                "<span class=\"badge\">offline: {}</span>",
                if offline { "true" } else { "false" }
            ));
        }
        if let Some(trusted) = hdr.get("config_trusted").and_then(Value::as_bool) {
            html.push_str(&format!(
                "<span class=\"badge\">config_trusted: {}</span>",
                if trusted { "true" } else { "false" }
            ));
        }
        if let Some(models) = hdr.get("models").and_then(Value::as_object) {
            let mut pairs: Vec<(&String, &Value)> = models.iter().collect();
            pairs.sort_by(|a, b| a.0.cmp(b.0));
            for (role, model) in pairs {
                if let Some(m) = model.as_str() {
                    html.push_str(&format!(
                        "<span class=\"badge\">{}: {}</span>",
                        escape_html(role),
                        escape_html(m)
                    ));
                }
            }
        }
        html.push_str("</div>");
    }
    html.push_str("</header>");

    // Rollback banner.
    if rollback_executed {
        let outcome = rollback_outcome
            .as_deref()
            .unwrap_or("working tree restored");
        html.push_str(&format!(
            "<section class=\"banner\"><strong>Rollback executed:</strong> {}</section>",
            escape_html(outcome)
        ));
    }

    // Interrupted notice.
    if let Some(intr) = &stream.interrupted {
        let reason = intr
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("interrupted");
        html.push_str(&format!(
            "<section class=\"banner\"><strong>Interrupted:</strong> {}</section>",
            escape_html(reason)
        ));
    }

    // Token / cost summary.
    html.push_str("<section class=\"card\"><h2>Token &amp; Cost Summary</h2>");
    if let Some(DriveEvent::Budget {
        rounds_used,
        rounds_max,
        tools_used,
        tools_max,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        estimated_cost_micros,
        estimated_cost_usd_display,
        cost_source,
        by_role,
        ..
    }) = latest_budget(stream)
    {
        let cost_text = match (estimated_cost_usd_display, estimated_cost_micros) {
            (Some(disp), Some(micros)) => format!("{disp} ({micros} micros)"),
            (Some(disp), None) => disp.clone(),
            (None, Some(micros)) => format!("{micros} micros"),
            (None, None) => "unpriced (null)".to_string(),
        };
        let src_text = cost_source
            .map(|s| {
                serde_json::to_string(&s)
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_string()
            })
            .unwrap_or_else(|| "unknown".to_string());
        html.push_str(&format!(
            "<table><tr><th>Rounds</th><td>{rounds_used} / {rounds_max}</td></tr>\
<tr><th>Tools</th><td>{tools_used} / {tools_max}</td></tr>\
<tr><th>Prompt tokens</th><td>{}</td></tr>\
<tr><th>Completion tokens</th><td>{}</td></tr>\
<tr><th>Total tokens</th><td>{}</td></tr>\
<tr><th>Estimated cost</th><td class=\"mono\">{}</td></tr>\
<tr><th>Cost source</th><td>{}</td></tr></table>",
            prompt_tokens
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
            completion_tokens
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
            total_tokens
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".to_string()),
            escape_html(&cost_text),
            escape_html(&src_text),
        ));
        if !by_role.is_empty() {
            html.push_str(
                "<table><tr><th>Role</th><th>Prompt</th><th>Completion</th><th>Total</th></tr>",
            );
            for (role, usage) in by_role {
                html.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(role),
                    usage.prompt,
                    usage.completion,
                    usage.total()
                ));
            }
            html.push_str("</table>");
        }
    } else {
        html.push_str("<p class=\"muted\">No budget/token telemetry recorded.</p>");
    }
    html.push_str("</section>");

    // Round timeline.
    html.push_str("<section class=\"card\"><h2>Round Timeline</h2><table><tr><th>Event</th><th>Details</th></tr>");
    for ev in &stream.events {
        match ev {
            DriveEvent::RoundStarted { round, max_rounds } => {
                html.push_str(&format!(
                    "<tr><td>round_started</td><td>Round {round} / {max_rounds}</td></tr>"
                ));
            }
            DriveEvent::Verdict {
                round,
                passed,
                summary,
                invalid,
                synthesized,
            } => {
                let cls = if *passed { "ok" } else { "fail" };
                let label = if *passed { "PASS" } else { "FAIL" };
                let mut extra = String::new();
                if let Some(reason) = invalid {
                    extra.push_str(&format!(
                        " <span class=\"badge warn\">invalid: {}</span>",
                        escape_html(reason)
                    ));
                }
                if let Some(kind) = synthesized {
                    extra.push_str(&format!(
                        " <span class=\"badge\">synthesized: {}</span>",
                        escape_html(kind)
                    ));
                }
                html.push_str(&format!(
                    "<tr><td>verdict</td><td>Round {round} <span class=\"badge {cls}\">{label}</span> {}{extra}</td></tr>",
                    escape_html(summary)
                ));
            }
            DriveEvent::PlanProgress { title, tasks } => {
                let mut rows = String::new();
                for t in tasks {
                    rows.push_str(&format!(
                        "<div><span class=\"mono\">{}</span> [{}] {}</div>",
                        escape_html(&t.id),
                        escape_html(&t.status),
                        escape_html(&t.title)
                    ));
                }
                html.push_str(&format!(
                    "<tr><td>plan</td><td><strong>{}</strong>{rows}</td></tr>",
                    escape_html(title)
                ));
            }
            DriveEvent::ProofRound {
                round,
                verdict,
                class,
                solver_ms,
                certificate_digest,
            } => {
                html.push_str(&format!(
                    "<tr><td>proof_round</td><td>Round {round}: verdict={} class={} ({solver_ms} ms) digest=<span class=\"mono\">{}</span></td></tr>",
                    escape_html(verdict),
                    escape_html(class.as_deref().unwrap_or("none")),
                    escape_html(certificate_digest.as_deref().unwrap_or("none"))
                ));
            }
            DriveEvent::Halted { reason } => {
                html.push_str(&format!(
                    "<tr><td>halted</td><td><span class=\"badge fail\">HALTED</span> {}</td></tr>",
                    escape_html(reason)
                ));
            }
            DriveEvent::Finished { verdict } => {
                html.push_str(&format!(
                    "<tr><td>finished</td><td><span class=\"badge {verdict_class}\">{}</span></td></tr>",
                    escape_html(verdict)
                ));
            }
            _ => {}
        }
    }
    html.push_str("</table></section>");

    // Diff summary.
    html.push_str("<section class=\"card\"><h2>Diff Summary</h2>");
    let diffs: Vec<(&str, &str)> = stream
        .events
        .iter()
        .filter_map(|e| match e {
            DriveEvent::DiffAvailable { status, stat } => Some((status.as_str(), stat.as_str())),
            _ => None,
        })
        .collect();
    if diffs.is_empty() {
        html.push_str("<p class=\"muted\">No diff recorded.</p>");
    } else {
        for (status, stat) in diffs {
            html.push_str(&format!(
                "<pre>{}\n{}</pre>",
                escape_html(status),
                escape_html(stat)
            ));
        }
    }
    html.push_str("</section>");

    // Verify / LSP / proof veto callouts.
    html.push_str("<section class=\"card\"><h2>Verify, LSP &amp; Proof Callouts</h2>");
    let mut saw_callout = false;
    for ev in &stream.events {
        match ev {
            DriveEvent::Finding { location, message } => {
                saw_callout = true;
                let resolved_loc = effective_finding_location(location, message);
                html.push_str(&format!(
                    "<div class=\"callout\"><strong>Finding</strong> <span class=\"mono\">{}</span>: {}</div>",
                    escape_html(&resolved_loc),
                    escape_html(message)
                ));
            }
            DriveEvent::Proof {
                verdict,
                class,
                certificate_digest,
                summary,
                certificate_source_present,
                trust_tier,
                backend,
            } => {
                saw_callout = true;
                let cls = if verdict.eq_ignore_ascii_case("proved") {
                    "callout ok"
                } else {
                    "callout"
                };
                html.push_str(&format!(
                    "<div class=\"{cls}\"><strong>Proof</strong> verdict=<span class=\"badge\">{}</span> \
trust_tier=<span class=\"badge\">{}</span> backend=<span class=\"badge\">{}</span> \
class={} source_present={} digest=<span class=\"mono\">{}</span><div>{}</div></div>",
                    escape_html(verdict),
                    escape_html(trust_tier.as_deref().unwrap_or("unspecified")),
                    escape_html(backend.as_deref().unwrap_or("unspecified")),
                    escape_html(class.as_deref().unwrap_or("none")),
                    certificate_source_present
                        .map(|b| if b { "true" } else { "false" })
                        .unwrap_or("n/a"),
                    escape_html(certificate_digest.as_deref().unwrap_or("none")),
                    escape_html(summary),
                ));
            }
            _ => {}
        }
    }
    if !saw_callout {
        html.push_str("<p class=\"muted\">No findings or proof vetoes.</p>");
    }
    html.push_str("</section>");

    html.push_str(&format!(
        "<footer class=\"card muted\">Offline Polymorph Trace · ledger_head_hash: <span class=\"mono\">{}</span></footer>",
        escape_html(head_hash)
    ));
    html.push_str("</div></body></html>\n");
    html
}

/// Render a deterministic GitHub-Flavored Markdown PR summary report.
pub fn render_markdown_report(stream: &LoadedEventStream) -> String {
    let verdict = stream_verdict(stream);
    let head_hash = stream.ledger_head_hash.as_deref().unwrap_or("none");
    let (rollback_executed, rollback_outcome) = stream_rollback(stream);

    let mut md = String::with_capacity(2048);
    md.push_str(&format!("## Polymorph Drive Report — `{verdict}`\n\n"));

    if let Some(hdr) = &stream.run_header {
        let edit_format = hdr
            .get("edit_format")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let version = hdr
            .get("polymorph_version")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let offline = hdr
            .get("offline")
            .and_then(Value::as_bool)
            .map(|b| if b { "true" } else { "false" })
            .unwrap_or("unknown");
        md.push_str(&format!(
            "- **Polymorph:** `{version}` | **Edit format:** `{edit_format}` | **Offline:** `{offline}`\n"
        ));
    }
    md.push_str(&format!("- **Ledger head hash:** `{head_hash}`\n"));

    if rollback_executed {
        let outcome = rollback_outcome
            .as_deref()
            .unwrap_or("working tree restored");
        md.push_str(&format!("\n> **Rollback executed:** {outcome}\n"));
    }
    if let Some(intr) = &stream.interrupted {
        let reason = intr
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("interrupted");
        md.push_str(&format!("\n> **Interrupted:** {reason}\n"));
    }

    // Rounds & Verdicts.
    let verdicts: Vec<(usize, bool, &str)> = stream
        .events
        .iter()
        .filter_map(|e| match e {
            DriveEvent::Verdict {
                round,
                passed,
                summary,
                ..
            } => Some((*round, *passed, summary.as_str())),
            _ => None,
        })
        .collect();
    if !verdicts.is_empty() {
        md.push_str("\n### Rounds\n\n| Round | Result | Summary |\n| ---: | :--- | :--- |\n");
        for (round, passed, summary) in verdicts {
            let res = if passed { "PASS" } else { "FAIL" };
            md.push_str(&format!(
                "| {round} | {res} | {} |\n",
                escape_md_cell(summary)
            ));
        }
    }

    // Findings.
    let findings: Vec<(String, &str)> = stream
        .events
        .iter()
        .filter_map(|e| match e {
            DriveEvent::Finding { location, message } => Some((
                effective_finding_location(location, message),
                message.as_str(),
            )),
            _ => None,
        })
        .collect();
    if !findings.is_empty() {
        md.push_str("\n### Findings\n\n| Location | Message |\n| :--- | :--- |\n");
        for (loc, msg) in findings {
            md.push_str(&format!(
                "| `{}` | {} |\n",
                escape_md_cell(&loc),
                escape_md_cell(msg)
            ));
        }
    }

    // Proof verdict.
    for ev in &stream.events {
        if let DriveEvent::Proof {
            verdict,
            class,
            certificate_digest,
            summary,
            trust_tier,
            backend,
            ..
        } = ev
        {
            md.push_str("\n### Proof Gate\n\n");
            md.push_str(&format!(
                "- **Verdict:** `{verdict}` | **Trust tier:** `{}` | **Backend:** `{}` | **Class:** `{}`\n",
                trust_tier.as_deref().unwrap_or("unspecified"),
                backend.as_deref().unwrap_or("unspecified"),
                class.as_deref().unwrap_or("none"),
            ));
            if let Some(d) = certificate_digest {
                md.push_str(&format!("- **Certificate digest:** `{d}`\n"));
            }
            md.push_str(&format!("- **Summary:** {summary}\n"));
        }
    }

    // Diff summary.
    for ev in &stream.events {
        if let DriveEvent::DiffAvailable { status, stat } = ev {
            let body = format!("{status}\n{stat}");
            let fence = markdown_code_fence(&body);
            md.push_str(&format!(
                "\n### Diff Summary\n\n{fence}text\n{body}\n{fence}\n"
            ));
        }
    }

    // Budget / usage summary.
    if let Some(DriveEvent::Budget {
        rounds_used,
        rounds_max,
        tools_used,
        tools_max,
        prompt_tokens,
        completion_tokens,
        total_tokens,
        estimated_cost_usd_display,
        cost_source,
        ..
    }) = latest_budget(stream)
    {
        let cost = estimated_cost_usd_display.as_deref().unwrap_or("unpriced");
        let src = cost_source
            .map(|s| {
                serde_json::to_string(&s)
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_string()
            })
            .unwrap_or_else(|| "unknown".to_string());
        md.push_str("\n### Budget & Usage\n\n");
        md.push_str(&format!(
            "- **Rounds:** `{rounds_used}/{rounds_max}` | **Tools:** `{tools_used}/{tools_max}`\n"
        ));
        if let (Some(p), Some(c), Some(t)) = (prompt_tokens, completion_tokens, total_tokens) {
            md.push_str(&format!(
                "- **Tokens:** prompt `{p}`, completion `{c}`, total `{t}`\n"
            ));
        }
        md.push_str(&format!(
            "- **Estimated cost:** `{cost}` (source: `{src}`)\n"
        ));
    }

    md
}

/// Dispatch `polymorph trace <verb>`.
pub fn run_trace(cmd: TraceCmd) -> anyhow::Result<()> {
    match cmd {
        TraceCmd::Export { events, out } => {
            let stream = load_events_or_ledger(&events)
                .map_err(|e| CliExit::new(CliExit::USAGE_OR_STRICT_CONFIG, e.to_string()))?;
            let html = render_html_trace(&stream);
            write_bytes_atomic(&out, html.as_bytes(), false)?;
            Ok(())
        }
    }
}

/// Dispatch `polymorph report`.
pub fn run_report(args: ReportArgs) -> anyhow::Result<()> {
    if !args.format.eq_ignore_ascii_case("md") {
        return Err(CliExit::new(
            CliExit::USAGE_OR_STRICT_CONFIG,
            format!(
                "unsupported report format {:?} (expected \"md\")",
                args.format
            ),
        )
        .into());
    }
    let stream = load_events_or_ledger(&args.events)
        .map_err(|e| CliExit::new(CliExit::USAGE_OR_STRICT_CONFIG, e.to_string()))?;
    let report = render_markdown_report(&stream);
    if let Some(out) = args.out {
        write_bytes_atomic(&out, report.as_bytes(), false)?;
    } else {
        print!("{report}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{
        ArtifactDigest, LedgerWriter, PackProvenance, ProofReceipt, RunHeaderInfo,
        TerminalLedgerInfo, RECEIPT_SCHEMA_VERSION,
    };
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use polymorph_core::{CostSource, TokenUsage};

    fn test_signing_keypair() -> (SigningKey, String, String) {
        let secret = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&secret);
        let pk = sk.verifying_key();
        let sk_pem = sk.to_pkcs8_pem(Default::default()).unwrap().to_string();
        let pk_pem = pk.to_public_key_pem(Default::default()).unwrap();
        (sk, sk_pem, pk_pem)
    }

    fn test_receipt(ledger_head_hash: Option<String>) -> ReceiptV1 {
        ReceiptV1 {
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            run_id: "run-export".to_string(),
            timestamp_utc: "2026-12-23T09:15:00Z".to_string(),
            polymorph_version: "1.2.0".to_string(),
            repo_head_sha: "7c3e7d5".to_string(),
            goal_sha256: "sha256:bbbb".to_string(),
            artifacts: vec![ArtifactDigest {
                path: "src\\lib.rs".to_string(),
                pre_sha256: Some(
                    "sha256:0000000000000000000000000000000000000000000000000000000000000001"
                        .to_string(),
                ),
                post_sha256: Some(
                    "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                        .to_string(),
                ),
            }],
            verdict: "PASSED".to_string(),
            rounds_used: 1,
            verify_cmds: vec!["cargo test".to_string()],
            lsp_errors: 0,
            proof: Some(ProofReceipt {
                verdict: "proved".to_string(),
                trust_tier: "modelled".to_string(),
                backend: "smtlib2".to_string(),
                certificate_digest: Some("sha256:cert123".to_string()),
            }),
            rollback_executed: false,
            usage: Some(TokenUsage::new(500, 120)),
            estimated_cost_micros: Some(0),
            estimated_cost_usd_display: Some("$0.000000".to_string()),
            cost_source: Some(CostSource::LocalZero),
            models_used: vec!["qwen3:8b".to_string()],
            ledger_head_hash,
        }
    }

    #[test]
    fn sarif_and_dsse_ed25519_verify_roundtrip_and_reject_tampered_payload() {
        let events = vec![
            DriveEvent::Finding {
                location: "src\\auth.rs:42".to_string(),
                message: "[P0] missing auth check".to_string(),
            },
            DriveEvent::Finding {
                location: "src/fmt.rs:10:5".to_string(),
                message: "P2: minor formatting".to_string(),
            },
            DriveEvent::Finding {
                location: "src/doc.rs:1".to_string(),
                message: "P3 note comment".to_string(),
            },
            DriveEvent::Finding {
                location: "lsp:src/lib.rs:7".to_string(),
                message: "type mismatch".to_string(),
            },
            DriveEvent::Proof {
                verdict: "disproved".to_string(),
                class: Some("spec_bug".to_string()),
                certificate_digest: None,
                summary: "postcondition failed".to_string(),
                certificate_source_present: Some(true),
                trust_tier: Some("formal_deductive".to_string()),
                backend: Some("verus".to_string()),
            },
        ];
        let extra = vec![SarifFinding {
            rule_id: "polymorph/lsp-error".to_string(),
            severity: "P1".to_string(),
            message: "undefined symbol".to_string(),
            file: Some("src\\main.rs".to_string()),
            start_line: Some(15),
        }];
        let sarif = build_sarif_v210(&events, &extra);
        assert_eq!(sarif["version"], "2.1.0");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 6);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/auth.rs"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["region"]["startLine"],
            10
        );
        assert_eq!(results[2]["level"], "note");
        assert_eq!(results[3]["level"], "error");
        assert_eq!(results[4]["ruleId"], "polymorph/proof-veto");
        assert_eq!(results[4]["level"], "error");
        assert_eq!(results[5]["level"], "error");
        assert_eq!(
            results[5]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/main.rs"
        );

        let dir = tempfile::tempdir().unwrap();
        let sarif_path = dir.path().join("report.sarif");
        write_sarif_atomic(&sarif_path, &sarif).unwrap();
        assert!(sarif_path.exists());

        // Unsigned DSSE envelope emits signatures: [] and signed=false.
        let unsigned_receipt = test_receipt(Some("sha256:9999".to_string()));
        let (unsigned_env, is_signed) = build_dsse_attestation(&unsigned_receipt, None).unwrap();
        assert!(!is_signed);
        assert_eq!(unsigned_env["signatures"].as_array().unwrap().len(), 0);
        let (_, _, pk_pem) = test_signing_keypair();
        let unsigned_bytes = serde_json::to_vec(&unsigned_env).unwrap();
        assert!(
            verify_dsse_attestation(&unsigned_bytes, pk_pem.as_bytes(), Some("sha256:9999"))
                .is_err()
        );

        // Signed DSSE roundtrip via PKCS#8 PEM + ledger tail verification.
        let ledger_path = dir.path().join("ledger.jsonl");
        let mut writer = LedgerWriter::open(&ledger_path, "run-export").unwrap();
        writer
            .append_drive_event(&DriveEvent::Finished {
                verdict: "PASSED".to_string(),
            })
            .unwrap();
        let tail_hash = writer.head_hash().to_string();

        let (_, sk_pem, pk_pem) = test_signing_keypair();
        let sk_path = dir.path().join("ed25519.pem");
        let pk_path = dir.path().join("ed25519.pub.pem");
        fs::write(&sk_path, &sk_pem).unwrap();
        fs::write(&pk_path, &pk_pem).unwrap();

        let receipt = test_receipt(Some(tail_hash.clone()));
        let (env, is_signed) = build_dsse_attestation(&receipt, Some(&sk_path)).unwrap();
        assert!(is_signed);
        let env_path = dir.path().join("attest.dsse.json");
        write_dsse_atomic(&env_path, &env).unwrap();

        let env_bytes = fs::read(&env_path).unwrap();
        let verified =
            verify_dsse_attestation(&env_bytes, pk_pem.as_bytes(), Some(&tail_hash)).unwrap();
        assert!(verified.valid);
        assert_eq!(
            verified.ledger_head_hash.as_deref(),
            Some(tail_hash.as_str())
        );

        // Wrong expected ledger_head_hash must be rejected.
        assert!(
            verify_dsse_attestation(&env_bytes, pk_pem.as_bytes(), Some("sha256:0000")).is_err()
        );

        // Tampered payload bytes must be rejected.
        let mut tampered_env = env.clone();
        let orig_payload = BASE64_STD.decode(env["payload"].as_str().unwrap()).unwrap();
        let mutated_payload = String::from_utf8(orig_payload)
            .unwrap()
            .replacen("PASSED", "HALTED", 1);
        tampered_env["payload"] = json!(BASE64_STD.encode(mutated_payload.as_bytes()));
        let tampered_bytes = serde_json::to_vec(&tampered_env).unwrap();
        assert!(
            verify_dsse_attestation(&tampered_bytes, pk_pem.as_bytes(), Some(&tail_hash)).is_err()
        );

        // Tampered signature with valid key must be rejected.
        let mut bad_sig_env = env;
        let mut sig_bytes = BASE64_STD
            .decode(bad_sig_env["signatures"][0]["sig"].as_str().unwrap())
            .unwrap();
        sig_bytes[0] ^= 0x01;
        bad_sig_env["signatures"][0]["sig"] = json!(BASE64_STD.encode(sig_bytes));
        let bad_sig_bytes = serde_json::to_vec(&bad_sig_env).unwrap();
        assert!(
            verify_dsse_attestation(&bad_sig_bytes, pk_pem.as_bytes(), Some(&tail_hash)).is_err()
        );

        // End-to-end `polymorph ledger verify --pubkey --attest`.
        crate::ledger::run_ledger(crate::ledger::LedgerCmd::Verify {
            file: ledger_path.clone(),
            pubkey: Some(pk_path.clone()),
            attest: Some(env_path),
            json: false,
        })
        .unwrap();

        // Tampered attestation fails `ledger verify` with exit code 1.
        let bad_env_path = dir.path().join("bad.dsse.json");
        fs::write(&bad_env_path, &tampered_bytes).unwrap();
        let err = crate::ledger::run_ledger(crate::ledger::LedgerCmd::Verify {
            file: ledger_path,
            pubkey: Some(pk_path),
            attest: Some(bad_env_path),
            json: false,
        })
        .unwrap_err();
        let cli_exit = err.downcast_ref::<CliExit>().unwrap();
        assert_eq!(cli_exit.code, 1);
    }

    #[test]
    fn html_trace_escapes_script_tags_and_contains_zero_external_urls() {
        let mut models = BTreeMap::new();
        models.insert(
            "review".to_string(),
            "<script>alert(1)</script>".to_string(),
        );
        let xss = "<script>alert('xss')</script><img src=x onerror=\"boom()\">";

        let mut by_role = BTreeMap::new();
        by_role.insert("review".to_string(), TokenUsage::new(100, 25));

        let stream = LoadedEventStream {
            rollback: None,
            events: vec![
                DriveEvent::RoundStarted {
                    round: 1,
                    max_rounds: 3,
                },
                DriveEvent::Verdict {
                    round: 1,
                    passed: false,
                    summary: xss.to_string(),
                    invalid: Some(xss.to_string()),
                    synthesized: None,
                },
                DriveEvent::Finding {
                    location: format!("src/a.rs:1:{xss}"),
                    message: xss.to_string(),
                },
                DriveEvent::DiffAvailable {
                    status: format!("M {xss}"),
                    stat: "1 file changed".to_string(),
                },
                DriveEvent::Proof {
                    verdict: "disproved".to_string(),
                    class: Some("spec_bug".to_string()),
                    certificate_digest: Some("sha256:abc".to_string()),
                    summary: xss.to_string(),
                    certificate_source_present: Some(true),
                    trust_tier: Some("modelled".to_string()),
                    backend: Some("smtlib2".to_string()),
                },
                DriveEvent::Budget {
                    rounds_used: 1,
                    rounds_max: 3,
                    tools_used: 2,
                    tools_max: 16,
                    prompt_tokens: Some(100),
                    completion_tokens: Some(25),
                    total_tokens: Some(125),
                    tokens_estimated: Some(false),
                    estimated_cost_micros: Some(0),
                    estimated_cost_usd_display: Some("$0.000000".to_string()),
                    cost_source: Some(CostSource::LocalZero),
                    by_role,
                },
                DriveEvent::Halted {
                    reason: xss.to_string(),
                },
            ],
            run_header: Some(json!({
                "type": "run_header",
                "edit_format": "str_replace",
                "polymorph_version": "1.2.0",
                "offline": true,
                "config_trusted": true,
                "models": models,
            })),
            terminal: Some(json!({
                "type": "terminal",
                "verdict": "HALTED",
                "rollback_executed": true,
                "rollback_outcome": xss,
            })),
            interrupted: None,
            ledger_head_hash: Some("sha256:feedface".to_string()),
            raw_records: Vec::new(),
            extra_events: Vec::new(),
        };

        let html = render_html_trace(&stream);
        let lower = html.to_ascii_lowercase();
        assert!(!lower.contains("<script"), "raw <script> must never appear");
        assert!(!lower.contains("<img"), "raw <img> must never appear");
        assert!(
            !lower.contains("http://"),
            "HTML trace must contain zero http:// URLs"
        );
        assert!(
            !lower.contains("https://"),
            "HTML trace must contain zero https:// URLs"
        );
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(html.contains("str_replace"));
        assert!(html.contains("modelled"));
        assert!(html.contains("Rollback executed:"));
        assert!(html.contains("sha256:feedface"));
        assert!(html.contains("$0.000000"));
        assert!(html.contains("local_zero"));
    }

    #[test]
    fn markdown_report_is_deterministic_across_json_and_ledger_and_rejects_bad_format() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("ledger.jsonl");
        let events_path = dir.path().join("events.json");

        let mut models = BTreeMap::new();
        models.insert("review".to_string(), "qwen3:8b".to_string());
        let events = vec![
            DriveEvent::RoundStarted {
                round: 1,
                max_rounds: 2,
            },
            DriveEvent::Verdict {
                round: 1,
                passed: true,
                summary: "all clear | ok".to_string(),
                invalid: None,
                synthesized: None,
            },
            DriveEvent::Budget {
                rounds_used: 1,
                rounds_max: 2,
                tools_used: 1,
                tools_max: 16,
                prompt_tokens: Some(400),
                completion_tokens: Some(100),
                total_tokens: Some(500),
                tokens_estimated: Some(false),
                estimated_cost_micros: None,
                estimated_cost_usd_display: None,
                cost_source: Some(CostSource::Unpriced),
                by_role: BTreeMap::new(),
            },
            DriveEvent::Finished {
                verdict: "PASSED".to_string(),
            },
        ];

        let mut writer = LedgerWriter::open(&ledger_path, "run-md").unwrap();
        writer
            .append_run_header(&RunHeaderInfo {
                polymorph_version: "1.2.0".to_string(),
                binary_sha256: "sha256:bin".to_string(),
                git_head_sha: "7c3e7d5".to_string(),
                git_dirty_digest: "sha256:clean".to_string(),
                config_sha256: "sha256:cfg".to_string(),
                config_trusted: true,
                policy_digest: "sha256:pol".to_string(),
                cli_flags_sha256: "sha256:flags".to_string(),
                pack_provenance: vec![PackProvenance {
                    role: "review".to_string(),
                    pack: "ollama/local/review.md".to_string(),
                    source: "embedded".to_string(),
                    sha256: "sha256:p".to_string(),
                }],
                offline: true,
                edit_format: "str_replace".to_string(),
                models,
            })
            .unwrap();
        for ev in &events {
            writer.append_drive_event(ev).unwrap();
        }
        writer
            .append_terminal(&TerminalLedgerInfo {
                verdict: "PASSED".to_string(),
                reason: None,
                artifacts: Vec::new(),
                usage: Some(TokenUsage::new(400, 100)),
                estimated_cost_micros: None,
                estimated_cost_usd_display: None,
                cost_source: Some(CostSource::Unpriced),
                rollback_executed: false,
                rollback_outcome: None,
            })
            .unwrap();
        crate::ledger::write_events_json_atomic(&events_path, &events).unwrap();

        let from_ledger = load_events_or_ledger(&ledger_path).unwrap();
        let md1 = render_markdown_report(&from_ledger);
        let md2 = render_markdown_report(&from_ledger);
        assert_eq!(md1, md2, "markdown report must be deterministic");
        assert!(md1.contains("all clear \\| ok"));
        assert!(md1.contains(writer.head_hash()));
        assert!(md1.contains("unpriced"));

        let from_json = load_events_or_ledger(&events_path).unwrap();
        let md_json = render_markdown_report(&from_json);
        assert!(md_json.contains("PASSED"));
        assert!(md_json.contains("Ledger head hash:** `none`"));

        let err = run_report(ReportArgs {
            events: events_path,
            format: "xml".to_string(),
            out: None,
        })
        .unwrap_err();
        let cli_exit = err.downcast_ref::<CliExit>().unwrap();
        assert_eq!(cli_exit.code, CliExit::USAGE_OR_STRICT_CONFIG);
    }

    #[test]
    fn sarif_and_exports_extract_location_from_legacy_empty_location_findings() {
        let events = vec![DriveEvent::Finding {
            location: String::new(),
            message: "P1 calc.py:2 add subtracts instead of adding".to_string(),
        }];
        let sarif = build_sarif_v210(&events, &[]);
        let loc = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(loc["artifactLocation"]["uri"], "calc.py");
        assert_eq!(loc["region"]["startLine"], 2);

        let dir = tempfile::tempdir().unwrap();
        let events_path = dir.path().join("events.json");
        crate::ledger::write_events_json_atomic(&events_path, &events).unwrap();
        let stream = load_events_or_ledger(&events_path).unwrap();
        let html = render_html_trace(&stream);
        assert!(
            html.contains("calc.py:2"),
            "html missing extracted loc: {html}"
        );
        let md = render_markdown_report(&stream);
        assert!(md.contains("`calc.py:2`"), "md missing extracted loc: {md}");
    }

    #[test]
    fn rollback_attached_to_halted_events_json_renders_in_html_and_markdown() {
        let dir = tempfile::tempdir().unwrap();
        let events_path = dir.path().join("events.json");
        let events_json = json!([
            { "type": "round_started", "round": 1, "max_rounds": 1 },
            {
                "type": "halted",
                "reason": "MaxIterations",
                "rollback": {
                    "restored": ["calc.py"],
                    "removed": [],
                    "removed_dirs": [],
                    "conflicts": [],
                    "unrestorable": [],
                    "failed": [],
                    "archive": ".polymorph/attempts/1",
                    "left_behind": []
                }
            }
        ]);
        fs::write(
            &events_path,
            serde_json::to_vec_pretty(&events_json).unwrap(),
        )
        .unwrap();
        let stream = load_events_or_ledger(&events_path).unwrap();
        assert!(stream.rollback.is_some());
        let html = render_html_trace(&stream);
        assert!(
            html.contains("1 restored"),
            "html trace must include rollback summary: {html}"
        );
        let md = render_markdown_report(&stream);
        assert!(
            md.contains("1 restored"),
            "markdown report must include rollback summary: {md}"
        );
    }

    #[test]
    fn markdown_diff_fence_expands_beyond_embedded_backticks() {
        let dir = tempfile::tempdir().unwrap();
        let events_path = dir.path().join("events.json");
        let events = vec![DriveEvent::DiffAvailable {
            status: "M docs.md".to_string(),
            stat: "contains ```rust\nfn x() {}\n```".to_string(),
        }];
        crate::ledger::write_events_json_atomic(&events_path, &events).unwrap();
        let stream = load_events_or_ledger(&events_path).unwrap();
        let md = render_markdown_report(&stream);
        assert!(
            md.contains("````text\n") && md.contains("\n````\n"),
            "expected expanded 4-backtick fence in markdown report:\n{md}"
        );
    }

    #[test]
    fn dsse_verify_accepts_raw_32_byte_non_utf8_pubkey_with_leading_newline() {
        let mut seed = [0u8; 32];
        let mut found = None;
        for i in 0u32..200_000 {
            seed[0..4].copy_from_slice(&i.to_le_bytes());
            let sk = SigningKey::from_bytes(&seed);
            let pk_bytes = sk.verifying_key().to_bytes();
            if pk_bytes[0] == b'\n' && pk_bytes.iter().any(|&b| b >= 0x80) {
                found = Some((sk, pk_bytes));
                break;
            }
        }
        let (sk, pk_bytes) =
            found.expect("should find Ed25519 key starting with 0x0a and non-UTF-8");
        assert!(std::str::from_utf8(&pk_bytes).is_err());

        let dir = tempfile::tempdir().unwrap();
        let sk_path = dir.path().join("raw.sk");
        let pk_path = dir.path().join("raw.pk");
        fs::write(&sk_path, sk.to_bytes()).unwrap();
        fs::write(&pk_path, pk_bytes).unwrap();

        let ledger_path = dir.path().join("ledger.jsonl");
        let mut writer = LedgerWriter::open(&ledger_path, "run-raw-pk").unwrap();
        writer
            .append_drive_event(&DriveEvent::Finished {
                verdict: "PASSED".to_string(),
            })
            .unwrap();
        let tail_hash = writer.head_hash().to_string();

        let receipt = test_receipt(Some(tail_hash.clone()));
        let (env, is_signed) = build_dsse_attestation(&receipt, Some(&sk_path)).unwrap();
        assert!(is_signed);
        let env_path = dir.path().join("attest.dsse.json");
        write_dsse_atomic(&env_path, &env).unwrap();

        let env_bytes = fs::read(&env_path).unwrap();
        let verified = verify_dsse_attestation(&env_bytes, &pk_bytes, Some(&tail_hash)).unwrap();
        assert!(verified.valid);

        crate::ledger::run_ledger(crate::ledger::LedgerCmd::Verify {
            file: ledger_path,
            pubkey: Some(pk_path),
            attest: Some(env_path),
            json: false,
        })
        .expect("ledger verify must accept raw 32-byte non-UTF-8 pubkey with leading newline");
    }
}

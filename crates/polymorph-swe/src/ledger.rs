//! Append-only canonical hash-chained audit ledger (`ledger-v1`), atomic
//! receipt writer (`receipt-v1`), and offline `polymorph ledger verify`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use polymorph_core::config::sha256_prefixed;
use polymorph_core::repo_lock::{ensure_parent_dir_safely, set_private_file_perms};
use polymorph_core::{CostSource, TokenUsage};
use polymorph_drive::{DriveEvent, TaskRow};

use crate::CliExit;

/// Schema version tag written on every `ledger.jsonl` record.
pub const LEDGER_SCHEMA_VERSION: &str = "ledger-v1";

/// Schema version tag written on every `receipt-v1` JSON document.
pub const RECEIPT_SCHEMA_VERSION: &str = "receipt-v1";

/// Genesis `prev_hash` for sequence number `0`.
pub const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// One immutable record in an append-only `ledger-v1` JSONL file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerRecord {
    pub schema_version: String,
    pub seq: u64,
    pub run_id: String,
    pub timestamp_utc: String,
    pub prev_hash: String,
    pub event: Value,
    pub event_hash: String,
}

/// Prompt pack provenance entry recorded in `run_header`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackProvenance {
    pub role: String,
    pub pack: String,
    pub source: String,
    pub sha256: String,
}

/// Metadata written as the `run_header` event at the start of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunHeaderInfo {
    pub polymorph_version: String,
    pub binary_sha256: String,
    pub git_head_sha: String,
    pub git_dirty_digest: String,
    pub config_sha256: String,
    pub config_trusted: bool,
    pub policy_digest: String,
    pub cli_flags_sha256: String,
    pub pack_provenance: Vec<PackProvenance>,
    pub offline: bool,
    pub edit_format: String,
    pub models: BTreeMap<String, String>,
}

/// Pre- and post-drive SHA-256 digests for a single touched artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactDigest {
    pub path: String,
    pub pre_sha256: Option<String>,
    pub post_sha256: Option<String>,
}

/// Proof-gate summary recorded in `receipt-v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofReceipt {
    pub verdict: String,
    pub trust_tier: String,
    pub backend: String,
    pub certificate_digest: Option<String>,
}

/// Terminal record payload written at run completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalLedgerInfo {
    pub verdict: String,
    pub reason: Option<String>,
    pub artifacts: Vec<ArtifactDigest>,
    pub usage: Option<TokenUsage>,
    pub estimated_cost_micros: Option<u64>,
    pub estimated_cost_usd_display: Option<String>,
    pub cost_source: Option<CostSource>,
    pub rollback_executed: bool,
    pub rollback_outcome: Option<String>,
}

/// Machine-readable completion receipt (`receipt-v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptV1 {
    pub schema_version: String,
    pub run_id: String,
    pub timestamp_utc: String,
    pub polymorph_version: String,
    pub repo_head_sha: String,
    pub goal_sha256: String,
    pub artifacts: Vec<ArtifactDigest>,
    pub verdict: String,
    pub rounds_used: usize,
    pub verify_cmds: Vec<String>,
    pub lsp_errors: usize,
    pub proof: Option<ProofReceipt>,
    pub rollback_executed: bool,
    pub usage: Option<TokenUsage>,
    pub estimated_cost_micros: Option<u64>,
    pub estimated_cost_usd_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_source: Option<CostSource>,
    pub models_used: Vec<String>,
    pub ledger_head_hash: Option<String>,
}

/// Parsed event stream loaded from either `--events-json` or `ledger.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoadedEventStream {
    pub events: Vec<DriveEvent>,
    pub run_header: Option<Value>,
    pub terminal: Option<Value>,
    pub interrupted: Option<Value>,
    pub rollback: Option<Value>,
    pub ledger_head_hash: Option<String>,
    pub raw_records: Vec<LedgerRecord>,
    pub extra_events: Vec<Value>,
}

/// Report emitted by offline ledger verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerVerifyReport {
    pub schema_version: String,
    pub ok: bool,
    pub file: String,
    pub record_count: usize,
    pub head_hash: Option<String>,
    pub runs: Vec<String>,
    pub attestation_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `polymorph ledger <verb>`.
#[derive(Debug, Subcommand)]
pub enum LedgerCmd {
    /// Offline integrity verification of a `ledger-v1` JSONL file and optional DSSE attestation.
    Verify {
        /// Path to the `ledger.jsonl` file.
        file: PathBuf,
        /// Ed25519 public key file (SPKI PEM or 32-byte raw/hex/base64).
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// DSSE v1 / in-toto attestation JSON file to verify against the ledger tail hash.
        #[arg(long)]
        attest: Option<PathBuf>,
        /// Emit machine-readable verification output as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug)]
enum VerifyFailure {
    Tampered(String),
    Io(String),
}

impl VerifyFailure {
    fn exit_code(&self) -> u8 {
        match self {
            Self::Tampered(_) => 1,
            Self::Io(_) => CliExit::USAGE_OR_STRICT_CONFIG,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Tampered(msg) | Self::Io(msg) => msg,
        }
    }
}

/// Return current UTC time formatted as RFC 3339 (`...Z`).
pub fn now_utc_rfc3339() -> String {
    jiff::Timestamp::now().to_string()
}

/// Serialize a JSON value canonically: recursively sorted object keys and
/// compact output with no insignificant whitespace.
///
/// Writes directly instead of rebuilding `serde_json::Map` so key ordering is
/// guaranteed even when the workspace enables `serde_json/preserve_order`.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical_json(value, &mut out);
    out
}

fn write_canonical_json(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            let _ = serde_json::to_writer(&mut *out, value);
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let _ = serde_json::to_writer(&mut *out, key);
                out.push(b':');
                write_canonical_json(val, out);
            }
            out.push(b'}');
        }
    }
}

/// Compute the canonical SHA-256 event hash (`"sha256:<64 lowercase hex>"`)
/// over the sorted-key JSON of the six hashed record fields.
pub fn compute_event_hash(
    schema_version: &str,
    seq: u64,
    run_id: &str,
    timestamp_utc: &str,
    prev_hash: &str,
    event: &Value,
) -> String {
    let hashable = json!({
        "schema_version": schema_version,
        "seq": seq,
        "run_id": run_id,
        "timestamp_utc": timestamp_utc,
        "prev_hash": prev_hash,
        "event": event,
    });
    sha256_prefixed(&canonical_json_bytes(&hashable))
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

fn reject_symlink(path: &Path, label: &str) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => {
            anyhow::bail!("refusing to follow symlink for {label}: {}", path.display());
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Atomically write `bytes` to `path` via a same-directory temp file,
/// `sync_all()`, optional `0o600` Unix permissions, and `persist()`.
pub fn write_bytes_atomic(path: &Path, bytes: &[u8], private_perms: bool) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        if private_perms {
            ensure_parent_dir_safely(parent).map_err(|e| {
                anyhow::anyhow!("failed to prepare directory {}: {e}", parent.display())
            })?;
        } else {
            fs::create_dir_all(parent).map_err(|e| {
                anyhow::anyhow!("failed to create directory {}: {e}", parent.display())
            })?;
        }
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| anyhow::anyhow!("failed to create temp file in {}: {e}", parent.display()))?;
    tmp.write_all(bytes)
        .map_err(|e| anyhow::anyhow!("failed to write temp file for {}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| anyhow::anyhow!("failed to sync temp file for {}: {e}", path.display()))?;
    if private_perms {
        set_private_file_perms(tmp.path()).map_err(|e| {
            anyhow::anyhow!(
                "failed to set private permissions on temp file for {}: {e}",
                path.display()
            )
        })?;
    }
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("failed to persist {}: {}", path.display(), e.error))?;
    Ok(())
}

/// Convert a [`DriveEvent`] into its flat `--events-json` / ledger JSON representation.
pub fn drive_event_to_json(event: &DriveEvent) -> Value {
    match event {
        DriveEvent::RoundStarted { round, max_rounds } => json!({
            "type": "round_started",
            "round": round,
            "max_rounds": max_rounds,
        }),
        DriveEvent::Verdict {
            round,
            passed,
            summary,
            invalid,
            synthesized,
        } => {
            let mut v = json!({
                "type": "verdict",
                "round": round,
                "passed": passed,
                "summary": summary,
            });
            if let Some(reason) = invalid {
                v["invalid"] = json!(true);
                v["parse_error"] = json!(reason);
            }
            if let Some(kind) = synthesized {
                v["synthesized"] = json!(kind);
            }
            v
        }
        DriveEvent::Finding { location, message } => json!({
            "type": "finding",
            "location": location,
            "message": message,
        }),
        DriveEvent::DiffAvailable { status, stat } => json!({
            "type": "diff",
            "status": status,
            "stat": stat,
        }),
        DriveEvent::PlanProgress { title, tasks } => json!({
            "type": "plan",
            "title": title,
            "tasks": tasks
                .iter()
                .map(|t| json!({ "id": t.id, "title": t.title, "status": t.status }))
                .collect::<Vec<_>>(),
        }),
        DriveEvent::Budget {
            rounds_used,
            rounds_max,
            tools_used,
            tools_max,
            prompt_tokens,
            completion_tokens,
            total_tokens,
            tokens_estimated,
            estimated_cost_micros,
            estimated_cost_usd_display,
            cost_source,
            by_role,
        } => {
            let mut obj = json!({
                "type": "budget",
                "rounds_used": rounds_used,
                "rounds_max": rounds_max,
                "tools_used": tools_used,
                "tools_max": tools_max,
            });
            if let Some(map) = obj.as_object_mut() {
                if let Some(v) = prompt_tokens {
                    map.insert("prompt_tokens".into(), json!(v));
                }
                if let Some(v) = completion_tokens {
                    map.insert("completion_tokens".into(), json!(v));
                }
                if let Some(v) = total_tokens {
                    map.insert("total_tokens".into(), json!(v));
                }
                if let Some(v) = tokens_estimated {
                    map.insert("tokens_estimated".into(), json!(v));
                }
                if let Some(v) = estimated_cost_micros {
                    map.insert("estimated_cost_micros".into(), json!(v));
                }
                if let Some(v) = estimated_cost_usd_display {
                    map.insert("estimated_cost_usd_display".into(), json!(v));
                }
                if let Some(v) = cost_source {
                    map.insert("cost_source".into(), json!(v));
                }
                if !by_role.is_empty() {
                    map.insert("by_role".into(), json!(by_role));
                }
            }
            obj
        }
        DriveEvent::ProofRound {
            round,
            verdict,
            class,
            solver_ms,
            certificate_digest,
        } => json!({
            "type": "proof_round",
            "round": round,
            "verdict": verdict,
            "class": class,
            "solver_ms": solver_ms,
            "certificate_digest": certificate_digest,
        }),
        DriveEvent::Proof {
            verdict,
            class,
            certificate_digest,
            summary,
            certificate_source_present,
            trust_tier,
            backend,
        } => {
            let mut obj = json!({
                "type": "proof",
                "verdict": verdict,
                "class": class,
                "certificate_digest": certificate_digest,
                "summary": summary,
                "certificate_source_present": certificate_source_present,
            });
            if let Some(map) = obj.as_object_mut() {
                if let Some(v) = trust_tier {
                    map.insert("trust_tier".into(), json!(v));
                }
                if let Some(v) = backend {
                    map.insert("backend".into(), json!(v));
                }
            }
            obj
        }
        DriveEvent::Halted { reason } => json!({
            "type": "halted",
            "reason": reason,
        }),
        DriveEvent::Finished { verdict } => json!({
            "type": "finished",
            "verdict": verdict,
        }),
    }
}

/// Parse a [`DriveEvent`] from either the flat `{"type": ...}` shape used by
/// `--events-json` / `ledger.jsonl` or serde's externally-tagged representation.
pub fn parse_drive_event_from_json(value: &Value) -> Option<DriveEvent> {
    let obj = value.as_object()?;
    if let Some(tag) = obj.get("type").and_then(Value::as_str) {
        return match tag {
            "round_started" => Some(DriveEvent::RoundStarted {
                round: usize::try_from(obj.get("round")?.as_u64()?).ok()?,
                max_rounds: usize::try_from(obj.get("max_rounds")?.as_u64()?).ok()?,
            }),
            "verdict" => {
                let invalid = if obj.get("invalid").and_then(Value::as_bool) == Some(true) {
                    Some(
                        obj.get("parse_error")
                            .and_then(Value::as_str)
                            .unwrap_or("invalid verdict")
                            .to_string(),
                    )
                } else {
                    obj.get("invalid").and_then(Value::as_str).map(String::from)
                };
                let synthesized = obj
                    .get("synthesized")
                    .and_then(Value::as_str)
                    .map(String::from);
                Some(DriveEvent::Verdict {
                    round: usize::try_from(obj.get("round")?.as_u64()?).ok()?,
                    passed: obj.get("passed")?.as_bool()?,
                    summary: obj.get("summary")?.as_str()?.to_string(),
                    invalid,
                    synthesized,
                })
            }
            "finding" => Some(DriveEvent::Finding {
                location: obj.get("location")?.as_str()?.to_string(),
                message: obj.get("message")?.as_str()?.to_string(),
            }),
            "diff" => Some(DriveEvent::DiffAvailable {
                status: obj.get("status")?.as_str()?.to_string(),
                stat: obj.get("stat")?.as_str()?.to_string(),
            }),
            "plan" => {
                let tasks_val = obj.get("tasks")?.as_array()?;
                let mut tasks = Vec::with_capacity(tasks_val.len());
                for item in tasks_val {
                    tasks.push(serde_json::from_value::<TaskRow>(item.clone()).ok()?);
                }
                Some(DriveEvent::PlanProgress {
                    title: obj.get("title")?.as_str()?.to_string(),
                    tasks,
                })
            }
            "budget" => {
                let by_role: BTreeMap<String, TokenUsage> = match obj.get("by_role") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone()).ok()?,
                    _ => BTreeMap::new(),
                };
                let cost_source: Option<CostSource> = match obj.get("cost_source") {
                    Some(v) if !v.is_null() => serde_json::from_value(v.clone()).ok()?,
                    _ => None,
                };
                Some(DriveEvent::Budget {
                    rounds_used: usize::try_from(obj.get("rounds_used")?.as_u64()?).ok()?,
                    rounds_max: usize::try_from(obj.get("rounds_max")?.as_u64()?).ok()?,
                    tools_used: usize::try_from(obj.get("tools_used")?.as_u64()?).ok()?,
                    tools_max: usize::try_from(obj.get("tools_max")?.as_u64()?).ok()?,
                    prompt_tokens: obj.get("prompt_tokens").and_then(Value::as_u64),
                    completion_tokens: obj.get("completion_tokens").and_then(Value::as_u64),
                    total_tokens: obj.get("total_tokens").and_then(Value::as_u64),
                    tokens_estimated: obj.get("tokens_estimated").and_then(Value::as_bool),
                    estimated_cost_micros: obj.get("estimated_cost_micros").and_then(Value::as_u64),
                    estimated_cost_usd_display: obj
                        .get("estimated_cost_usd_display")
                        .and_then(Value::as_str)
                        .map(String::from),
                    cost_source,
                    by_role,
                })
            }
            "proof_round" => Some(DriveEvent::ProofRound {
                round: usize::try_from(obj.get("round")?.as_u64()?).ok()?,
                verdict: obj.get("verdict")?.as_str()?.to_string(),
                class: obj.get("class").and_then(Value::as_str).map(String::from),
                solver_ms: obj.get("solver_ms")?.as_u64()?,
                certificate_digest: obj
                    .get("certificate_digest")
                    .and_then(Value::as_str)
                    .map(String::from),
            }),
            "proof" => Some(DriveEvent::Proof {
                verdict: obj.get("verdict")?.as_str()?.to_string(),
                class: obj.get("class").and_then(Value::as_str).map(String::from),
                certificate_digest: obj
                    .get("certificate_digest")
                    .and_then(Value::as_str)
                    .map(String::from),
                summary: obj.get("summary")?.as_str()?.to_string(),
                certificate_source_present: obj
                    .get("certificate_source_present")
                    .and_then(Value::as_bool),
                trust_tier: obj
                    .get("trust_tier")
                    .and_then(Value::as_str)
                    .map(String::from),
                backend: obj.get("backend").and_then(Value::as_str).map(String::from),
            }),
            "halted" => Some(DriveEvent::Halted {
                reason: obj.get("reason")?.as_str()?.to_string(),
            }),
            "finished" => Some(DriveEvent::Finished {
                verdict: obj.get("verdict")?.as_str()?.to_string(),
            }),
            _ => None,
        };
    }
    serde_json::from_value::<DriveEvent>(value.clone()).ok()
}

/// Atomically write an `--events-json` array in the flat `{"type": ...}` shape.
pub fn write_events_json_atomic(path: &Path, events: &[DriveEvent]) -> anyhow::Result<()> {
    let array = Value::Array(events.iter().map(drive_event_to_json).collect());
    let mut bytes = serde_json::to_vec_pretty(&array)?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, false)
}

/// Atomically write a `receipt-v1` document (with `0o600` Unix permissions).
pub fn write_receipt_atomic(path: &Path, receipt: &ReceiptV1) -> anyhow::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(receipt)?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, true)
}

/// Append-only writer for `ledger-v1` JSONL files.
///
/// Opening an existing non-empty file verifies the entire hash chain first and
/// fails closed if any line is corrupted or tampered. Every appended record is
/// flushed and synced with `File::sync_all()` immediately.
pub struct LedgerWriter {
    file: File,
    path: PathBuf,
    run_id: String,
    next_seq: u64,
    head_hash: String,
}

impl LedgerWriter {
    /// Open (or create) `path` for appending records tagged with `run_id`.
    pub fn open(path: &Path, run_id: impl Into<String>) -> anyhow::Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if parent != Path::new(".") {
            ensure_parent_dir_safely(parent).map_err(|e| {
                anyhow::anyhow!(
                    "failed to prepare ledger directory {}: {e}",
                    parent.display()
                )
            })?;
        }
        reject_symlink(path, "ledger")?;

        let (next_seq, head_hash) = match fs::metadata(path) {
            Ok(meta) if meta.len() > 0 => {
                let (report, _) = verify_ledger_file(path).map_err(|e| {
                    anyhow::anyhow!("existing ledger failed verification: {}", e.message())
                })?;
                let tail = report
                    .head_hash
                    .ok_or_else(|| anyhow::anyhow!("existing non-empty ledger has no tail hash"))?;
                (u64::try_from(report.record_count)?, tail)
            }
            Ok(_) => (0, GENESIS_HASH.to_string()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => (0, GENESIS_HASH.to_string()),
            Err(err) => {
                return Err(anyhow::anyhow!(
                    "failed to stat ledger {}: {err}",
                    path.display()
                ));
            }
        };

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(path)
            .map_err(|e| anyhow::anyhow!("failed to open ledger {}: {e}", path.display()))?;
        set_private_file_perms(path).map_err(|e| {
            anyhow::anyhow!(
                "failed to set private permissions on ledger {}: {e}",
                path.display()
            )
        })?;

        Ok(Self {
            file,
            path: path.to_path_buf(),
            run_id: run_id.into(),
            next_seq,
            head_hash,
        })
    }

    /// Append an arbitrary event payload, flush, and `sync_all()`.
    pub fn append_event(&mut self, event: Value) -> anyhow::Result<LedgerRecord> {
        let seq = self.next_seq;
        let prev_hash = self.head_hash.clone();
        let timestamp_utc = now_utc_rfc3339();
        let event_hash = compute_event_hash(
            LEDGER_SCHEMA_VERSION,
            seq,
            &self.run_id,
            &timestamp_utc,
            &prev_hash,
            &event,
        );
        let record = LedgerRecord {
            schema_version: LEDGER_SCHEMA_VERSION.to_string(),
            seq,
            run_id: self.run_id.clone(),
            timestamp_utc,
            prev_hash,
            event,
            event_hash,
        };
        let mut line = canonical_json_bytes(&serde_json::to_value(&record)?);
        line.push(b'\n');
        self.file
            .write_all(&line)
            .map_err(|e| anyhow::anyhow!("failed to write ledger {}: {e}", self.path.display()))?;
        self.file
            .flush()
            .map_err(|e| anyhow::anyhow!("failed to flush ledger {}: {e}", self.path.display()))?;
        self.file
            .sync_all()
            .map_err(|e| anyhow::anyhow!("failed to sync ledger {}: {e}", self.path.display()))?;
        self.next_seq = self.next_seq.saturating_add(1);
        self.head_hash = record.event_hash.clone();
        Ok(record)
    }

    /// Append a [`DriveEvent`] using the canonical flat event representation.
    pub fn append_drive_event(&mut self, event: &DriveEvent) -> anyhow::Result<LedgerRecord> {
        self.append_event(drive_event_to_json(event))
    }

    /// Append a `run_header` record capturing run provenance and settings.
    pub fn append_run_header(&mut self, info: &RunHeaderInfo) -> anyhow::Result<LedgerRecord> {
        let event = json!({
            "type": "run_header",
            "polymorph_version": info.polymorph_version,
            "binary_sha256": info.binary_sha256,
            "git_head_sha": info.git_head_sha,
            "git_dirty_digest": info.git_dirty_digest,
            "config_sha256": info.config_sha256,
            "config_trusted": info.config_trusted,
            "policy_digest": info.policy_digest,
            "cli_flags_sha256": info.cli_flags_sha256,
            "pack_provenance": info.pack_provenance,
            "offline": info.offline,
            "edit_format": info.edit_format,
            "models": info.models,
        });
        self.append_event(event)
    }

    /// Append a `terminal` record capturing verdict, digests, usage, cost, and rollback outcome.
    pub fn append_terminal(&mut self, info: &TerminalLedgerInfo) -> anyhow::Result<LedgerRecord> {
        let event = json!({
            "type": "terminal",
            "verdict": info.verdict,
            "reason": info.reason,
            "artifacts": info.artifacts,
            "usage": info.usage,
            "estimated_cost_micros": info.estimated_cost_micros,
            "estimated_cost_usd_display": info.estimated_cost_usd_display,
            "cost_source": info.cost_source,
            "rollback_executed": info.rollback_executed,
            "rollback_outcome": info.rollback_outcome,
        });
        self.append_event(event)
    }

    /// Append an `interrupted` terminal record (e.g. on `Ctrl-C`) and `sync_all()`.
    pub fn append_interrupted(
        &mut self,
        reason: &str,
        rollback_executed: bool,
    ) -> anyhow::Result<LedgerRecord> {
        let event = json!({
            "type": "interrupted",
            "reason": reason,
            "rollback_executed": rollback_executed,
        });
        self.append_event(event)
    }

    /// Return the current tail `event_hash` (or [`GENESIS_HASH`] before the first record).
    #[allow(dead_code)]
    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    /// Return the path of the underlying ledger file.
    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Verify a `ledger-v1` JSONL file offline, returning the report and decoded records.
fn verify_ledger_file(
    path: &Path,
) -> Result<(LedgerVerifyReport, Vec<LedgerRecord>), VerifyFailure> {
    let content = fs::read_to_string(path)
        .map_err(|e| VerifyFailure::Io(format!("cannot read ledger {}: {e}", path.display())))?;
    let mut records = Vec::new();
    let mut runs = Vec::new();
    let mut expected_seq: u64 = 0;
    let mut expected_prev_hash = GENESIS_HASH.to_string();

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        if raw_line.trim().is_empty() {
            return Err(VerifyFailure::Tampered(format!(
                "ledger {} line {line_no}: unexpected blank line",
                path.display()
            )));
        }
        let record: LedgerRecord = serde_json::from_str(raw_line).map_err(|e| {
            VerifyFailure::Tampered(format!(
                "ledger {} line {line_no}: invalid JSON record: {e}",
                path.display()
            ))
        })?;
        if record.schema_version != LEDGER_SCHEMA_VERSION {
            return Err(VerifyFailure::Tampered(format!(
                "ledger {} line {line_no}: unsupported schema_version {:?} (expected {:?})",
                path.display(),
                record.schema_version,
                LEDGER_SCHEMA_VERSION
            )));
        }
        if record.seq != expected_seq {
            return Err(VerifyFailure::Tampered(format!(
                "ledger {} line {line_no}: sequence mismatch (got {}, expected {expected_seq})",
                path.display(),
                record.seq
            )));
        }
        if record.prev_hash != expected_prev_hash {
            return Err(VerifyFailure::Tampered(format!(
                "ledger {} line {line_no}: prev_hash mismatch (got {}, expected {expected_prev_hash})",
                path.display(),
                record.prev_hash
            )));
        }
        let computed = compute_event_hash(
            &record.schema_version,
            record.seq,
            &record.run_id,
            &record.timestamp_utc,
            &record.prev_hash,
            &record.event,
        );
        if record.event_hash != computed {
            return Err(VerifyFailure::Tampered(format!(
                "ledger {} line {line_no}: event_hash mismatch (got {}, computed {computed})",
                path.display(),
                record.event_hash
            )));
        }
        if !runs.contains(&record.run_id) {
            runs.push(record.run_id.clone());
        }
        expected_prev_hash = record.event_hash.clone();
        expected_seq = expected_seq.saturating_add(1);
        records.push(record);
    }

    if records.is_empty() {
        return Err(VerifyFailure::Tampered(format!(
            "ledger {} is empty (no records found)",
            path.display()
        )));
    }

    let head_hash = records.last().map(|r| r.event_hash.clone());
    let report = LedgerVerifyReport {
        schema_version: LEDGER_SCHEMA_VERSION.to_string(),
        ok: true,
        file: path.display().to_string(),
        record_count: records.len(),
        head_hash,
        runs,
        attestation_verified: None,
        error: None,
    };
    Ok((report, records))
}

/// Load either an `--events-json` array file or a `ledger.jsonl` stream.
pub fn load_events_or_ledger(path: &Path) -> anyhow::Result<LoadedEventStream> {
    let content = fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read events/ledger {}: {e}", path.display()))?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        anyhow::bail!("events/ledger file {} is empty", path.display());
    }

    let mut stream = LoadedEventStream::default();
    if trimmed.starts_with('[') {
        let items: Vec<Value> = serde_json::from_str(trimmed)
            .map_err(|e| anyhow::anyhow!("invalid events JSON array in {}: {e}", path.display()))?;
        for item in items {
            classify_event_value(item, &mut stream);
        }
    } else {
        for (idx, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let record: LedgerRecord = serde_json::from_str(line).map_err(|e| {
                anyhow::anyhow!(
                    "invalid ledger-v1 record in {} line {}: {e}",
                    path.display(),
                    idx + 1
                )
            })?;
            if record.schema_version != LEDGER_SCHEMA_VERSION {
                anyhow::bail!(
                    "unsupported ledger schema_version {:?} in {} line {}",
                    record.schema_version,
                    path.display(),
                    idx + 1
                );
            }
            stream.ledger_head_hash = Some(record.event_hash.clone());
            classify_event_value(record.event.clone(), &mut stream);
            stream.raw_records.push(record);
        }
    }
    Ok(stream)
}

fn classify_event_value(value: Value, stream: &mut LoadedEventStream) {
    match value.get("type").and_then(Value::as_str) {
        Some("run_header") => stream.run_header = Some(value),
        Some("terminal") => stream.terminal = Some(value),
        Some("interrupted") => stream.interrupted = Some(value),
        Some("halted") => {
            if let Some(rb) = value.get("rollback") {
                stream.rollback = Some(rb.clone());
            }
            if let Some(ev) = parse_drive_event_from_json(&value) {
                stream.events.push(ev);
            } else {
                stream.extra_events.push(value);
            }
        }
        _ => {
            if let Some(ev) = parse_drive_event_from_json(&value) {
                stream.events.push(ev);
            } else {
                stream.extra_events.push(value);
            }
        }
    }
}

/// Dispatch `polymorph ledger <verb>`.
///
/// Exit codes via [`CliExit`]: `0` intact, `1` tampered/invalid, `2` I/O or CLI error.
pub fn run_ledger(cmd: LedgerCmd) -> anyhow::Result<()> {
    match cmd {
        LedgerCmd::Verify {
            file,
            pubkey,
            attest,
            json: as_json,
        } => {
            let (code, report) = run_ledger_verify(&file, pubkey.as_deref(), attest.as_deref());
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                if code != 0 {
                    return Err(CliExit::new(code, "").into());
                }
                return Ok(());
            }
            if code == 0 {
                let tail = report.head_hash.as_deref().unwrap_or(GENESIS_HASH);
                if report.attestation_verified == Some(true) {
                    println!(
                        "OK: {} records intact, head={tail}, attestation verified",
                        report.record_count
                    );
                } else {
                    println!("OK: {} records intact, head={tail}", report.record_count);
                }
                Ok(())
            } else {
                let msg = report
                    .error
                    .unwrap_or_else(|| "ledger verification failed".to_string());
                Err(CliExit::new(code, msg).into())
            }
        }
    }
}

fn run_ledger_verify(
    file: &Path,
    pubkey: Option<&Path>,
    attest: Option<&Path>,
) -> (u8, LedgerVerifyReport) {
    let fail = |code: u8, msg: String, attest_verified: Option<bool>| {
        (
            code,
            LedgerVerifyReport {
                schema_version: LEDGER_SCHEMA_VERSION.to_string(),
                ok: false,
                file: file.display().to_string(),
                record_count: 0,
                head_hash: None,
                runs: Vec::new(),
                attestation_verified: attest_verified,
                error: Some(msg),
            },
        )
    };

    if pubkey.is_some() && attest.is_none() {
        return fail(
            CliExit::USAGE_OR_STRICT_CONFIG,
            "--pubkey requires --attest".to_string(),
            None,
        );
    }
    if attest.is_some() && pubkey.is_none() {
        return fail(
            CliExit::USAGE_OR_STRICT_CONFIG,
            "--attest requires --pubkey".to_string(),
            Some(false),
        );
    }

    let (mut report, _) = match verify_ledger_file(file) {
        Ok(res) => res,
        Err(err) => return fail(err.exit_code(), err.message().to_string(), None),
    };

    if let (Some(pubkey_path), Some(attest_path)) = (pubkey, attest) {
        let pubkey_bytes = match fs::read(pubkey_path) {
            Ok(b) => b,
            Err(e) => {
                report.ok = false;
                report.attestation_verified = Some(false);
                report.error = Some(format!("cannot read pubkey {}: {e}", pubkey_path.display()));
                return (CliExit::USAGE_OR_STRICT_CONFIG, report);
            }
        };
        let attest_bytes = match fs::read(attest_path) {
            Ok(b) => b,
            Err(e) => {
                report.ok = false;
                report.attestation_verified = Some(false);
                report.error = Some(format!(
                    "cannot read attestation {}: {e}",
                    attest_path.display()
                ));
                return (CliExit::USAGE_OR_STRICT_CONFIG, report);
            }
        };
        match crate::exports::verify_dsse_attestation(
            &attest_bytes,
            &pubkey_bytes,
            report.head_hash.as_deref(),
        ) {
            Ok(_) => {
                report.attestation_verified = Some(true);
            }
            Err(e) => {
                report.ok = false;
                report.attestation_verified = Some(false);
                report.error = Some(format!("DSSE attestation verification failed: {e}"));
                return (1, report);
            }
        }
    }

    (0, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_run_header() -> RunHeaderInfo {
        let mut models = BTreeMap::new();
        models.insert("review".to_string(), "qwen3:8b".to_string());
        models.insert("act".to_string(), "qwen3:8b".to_string());
        RunHeaderInfo {
            polymorph_version: "1.2.0".to_string(),
            binary_sha256:
                "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                    .to_string(),
            git_head_sha: "7c3e7d5".to_string(),
            git_dirty_digest: "sha256:clean".to_string(),
            config_sha256:
                "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                    .to_string(),
            config_trusted: true,
            policy_digest:
                "sha256:3333333333333333333333333333333333333333333333333333333333333333"
                    .to_string(),
            cli_flags_sha256:
                "sha256:4444444444444444444444444444444444444444444444444444444444444444"
                    .to_string(),
            pack_provenance: vec![PackProvenance {
                role: "review".to_string(),
                pack: "ollama/local/review.md".to_string(),
                source: "embedded".to_string(),
                sha256: "sha256:abcd".to_string(),
            }],
            offline: true,
            edit_format: "str_replace".to_string(),
            models,
        }
    }

    fn sample_receipt(head_hash: Option<String>) -> ReceiptV1 {
        ReceiptV1 {
            schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
            run_id: "run-1".to_string(),
            timestamp_utc: "2026-12-23T09:00:00Z".to_string(),
            polymorph_version: "1.2.0".to_string(),
            repo_head_sha: "7c3e7d5".to_string(),
            goal_sha256: "sha256:aaaa".to_string(),
            artifacts: vec![ArtifactDigest {
                path: "src/main.rs".to_string(),
                pre_sha256: Some(
                    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        .to_string(),
                ),
                post_sha256: Some(
                    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                        .to_string(),
                ),
            }],
            verdict: "PASSED".to_string(),
            rounds_used: 2,
            verify_cmds: vec!["cargo test".to_string()],
            lsp_errors: 0,
            proof: Some(ProofReceipt {
                verdict: "proved".to_string(),
                trust_tier: "modelled".to_string(),
                backend: "smtlib2".to_string(),
                certificate_digest: Some("sha256:cert".to_string()),
            }),
            rollback_executed: false,
            usage: Some(TokenUsage::new(1200, 350)),
            estimated_cost_micros: Some(0),
            estimated_cost_usd_display: Some("$0.000000".to_string()),
            cost_source: Some(CostSource::LocalZero),
            models_used: vec!["qwen3:8b".to_string()],
            ledger_head_hash: head_hash,
        }
    }

    #[test]
    fn canonical_json_sorts_keys_recursively_under_preserve_order() {
        let a = json!({ "z": 1, "a": { "d": true, "b": [ { "y": 2, "x": 1 } ] } });
        let b = json!({ "a": { "b": [ { "x": 1, "y": 2 } ], "d": true }, "z": 1 });
        let ca = canonical_json_bytes(&a);
        let cb = canonical_json_bytes(&b);
        assert_eq!(ca, cb);
        assert_eq!(
            String::from_utf8(ca).unwrap(),
            r#"{"a":{"b":[{"x":1,"y":2}],"d":true},"z":1}"#
        );
    }

    #[test]
    fn ledger_verify_detects_1_byte_mutation_line_deletion_and_seq_reorder() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("nested").join("ledger.jsonl");

        let mut writer = LedgerWriter::open(&ledger_path, "run-alpha").unwrap();
        writer.append_run_header(&sample_run_header()).unwrap();
        writer
            .append_drive_event(&DriveEvent::RoundStarted {
                round: 1,
                max_rounds: 3,
            })
            .unwrap();
        writer
            .append_drive_event(&DriveEvent::Finished {
                verdict: "PASSED".to_string(),
            })
            .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&ledger_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let (code, ok_report) = run_ledger_verify(&ledger_path, None, None);
        assert_eq!(code, 0, "fresh ledger must verify: {ok_report:?}");
        assert_eq!(ok_report.record_count, 3);
        assert_eq!(ok_report.head_hash.as_deref(), Some(writer.head_hash()));

        let original = fs::read_to_string(&ledger_path).unwrap();
        let lines: Vec<&str> = original.lines().collect();
        assert_eq!(lines.len(), 3);

        // 1. Single-byte mutation inside the second record.
        let mutated_path = dir.path().join("mutated.jsonl");
        let mutated_line1 = lines[1].replacen("\"max_rounds\":3", "\"max_rounds\":4", 1);
        assert_ne!(mutated_line1, lines[1]);
        fs::write(
            &mutated_path,
            format!("{}\n{}\n{}\n", lines[0], mutated_line1, lines[2]),
        )
        .unwrap();
        let (code, _) = run_ledger_verify(&mutated_path, None, None);
        assert_eq!(code, 1, "1-byte mutation must fail with exit 1");

        // 2. Line deletion (middle record removed).
        let deleted_path = dir.path().join("deleted.jsonl");
        fs::write(&deleted_path, format!("{}\n{}\n", lines[0], lines[2])).unwrap();
        let (code, _) = run_ledger_verify(&deleted_path, None, None);
        assert_eq!(code, 1, "line deletion must fail with exit 1");

        // 3. First line deletion (missing seq 0 / genesis).
        let head_deleted_path = dir.path().join("head_deleted.jsonl");
        fs::write(&head_deleted_path, format!("{}\n{}\n", lines[1], lines[2])).unwrap();
        let (code, _) = run_ledger_verify(&head_deleted_path, None, None);
        assert_eq!(code, 1, "genesis deletion must fail with exit 1");

        // 4. Sequence reorder (records 1 and 2 swapped).
        let reordered_path = dir.path().join("reordered.jsonl");
        fs::write(
            &reordered_path,
            format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]),
        )
        .unwrap();
        let (code, _) = run_ledger_verify(&reordered_path, None, None);
        assert_eq!(code, 1, "seq reorder must fail with exit 1");

        // 5. Missing file and bad flag combinations -> exit 2.
        let (code, _) = run_ledger_verify(&dir.path().join("missing.jsonl"), None, None);
        assert_eq!(code, 2, "missing ledger must exit 2");
        let (code, _) = run_ledger_verify(&ledger_path, Some(Path::new("pub.pem")), None);
        assert_eq!(code, 2, "--pubkey without --attest must exit 2");
        let (code, _) = run_ledger_verify(&ledger_path, None, Some(Path::new("a.dsse")));
        assert_eq!(code, 2, "--attest without --pubkey must exit 2");
    }

    #[test]
    fn ledger_chains_across_multiple_runs_and_refuses_tampered_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.jsonl");

        let mut w1 = LedgerWriter::open(&path, "run-1").unwrap();
        w1.append_run_header(&sample_run_header()).unwrap();
        let r1_tail = w1.head_hash().to_string();
        drop(w1);

        let mut w2 = LedgerWriter::open(&path, "run-2").unwrap();
        let rec2 = w2.append_interrupted("sigint", true).unwrap();
        assert_eq!(rec2.seq, 1);
        assert_eq!(rec2.prev_hash, r1_tail);
        assert_eq!(rec2.event["type"], "interrupted");
        assert_eq!(rec2.event["rollback_executed"], true);

        let (code, rep) = run_ledger_verify(&path, None, None);
        assert_eq!(code, 0);
        assert_eq!(rep.record_count, 2);
        assert_eq!(rep.runs, vec!["run-1".to_string(), "run-2".to_string()]);

        // Tamper the existing ledger and confirm LedgerWriter::open fails closed.
        let content = fs::read_to_string(&path).unwrap();
        fs::write(&path, content.replacen("sigint", "tamper", 1)).unwrap();
        let err = LedgerWriter::open(&path, "run-3")
            .err()
            .expect("open must reject tampered tail");
        assert!(
            err.to_string().contains("failed verification"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn receipt_v1_atomic_roundtrip_and_golden_events_loader() {
        let dir = tempfile::tempdir().unwrap();
        let receipt_path = dir.path().join("sub").join("receipt.json");
        let receipt = sample_receipt(Some("sha256:deadbeef".to_string()));
        write_receipt_atomic(&receipt_path, &receipt).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&receipt_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let raw_receipt = fs::read_to_string(&receipt_path).unwrap();
        let raw_val: Value = serde_json::from_str(&raw_receipt).unwrap();
        assert_eq!(raw_val["cost_source"], json!("local_zero"));
        let loaded: ReceiptV1 = serde_json::from_str(&raw_receipt).unwrap();
        assert_eq!(loaded, receipt);

        let golden = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("drive-events.golden.json");
        let stream = load_events_or_ledger(&golden).unwrap();
        assert_eq!(stream.events.len(), 12);
        assert!(stream.ledger_head_hash.is_none());

        let roundtrip_path = dir.path().join("out").join("events.json");
        write_events_json_atomic(&roundtrip_path, &stream.events).unwrap();
        let reloaded = load_events_or_ledger(&roundtrip_path).unwrap();
        assert_eq!(reloaded.events, stream.events);
    }

    #[test]
    fn ledger_verify_rejects_blank_lines_and_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let mut writer = LedgerWriter::open(&path, "run-strict").unwrap();
        writer
            .append_drive_event(&DriveEvent::Finished {
                verdict: "PASSED".to_string(),
            })
            .unwrap();
        let intact = fs::read_to_string(&path).unwrap();

        // Inject a blank line.
        let with_blank = format!("{intact}\n");
        fs::write(&path, &with_blank).unwrap();
        let (code, _) = run_ledger_verify(&path, None, None);
        assert_eq!(code, 1, "blank line must fail ledger verify");

        // Inject an unhashed unknown top-level field.
        let mut obj: Value = serde_json::from_str(intact.trim()).unwrap();
        obj.as_object_mut()
            .unwrap()
            .insert("extra_unhashed".to_string(), Value::String("evil".into()));
        fs::write(&path, format!("{}\n", serde_json::to_string(&obj).unwrap())).unwrap();
        let (code, _) = run_ledger_verify(&path, None, None);
        assert_eq!(code, 1, "unknown top-level field must fail ledger verify");
    }
}

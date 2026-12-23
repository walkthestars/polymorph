//! Native Ollama `/api/chat` NDJSON streaming transport.
//!
//! Encapsulates request serialization, incremental line-buffered NDJSON
//! decoding, inline `<think>...</think>` separation, turn-wide deterministic
//! tool-call IDs, and timeout/cancellation handling without leaking Ollama wire
//! types outside `polymorph-llm`.

use crate::rules;
use crate::{extract_fallback_tool_calls_with_allowed, ChatError, CollectedTurn, StreamSink};
use crate::{TokenUsage, TurnRequestOptions};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::io;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Default native Ollama base URL when a resolved target specifies none.
pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434";

/// Default context window sent to native Ollama when unset in config.
pub const DEFAULT_OLLAMA_NUM_CTX: u32 = 16_384;

/// Default maximum generated tokens (`num_predict`) sent to native Ollama when unset.
pub const DEFAULT_OLLAMA_NUM_PREDICT: u32 = 8_192;

/// Default connect timeout for native Ollama requests.
pub const OLLAMA_CONNECT_TIMEOUT: Duration = Duration::from_secs(180);

/// Default per-chunk idle timeout for native Ollama NDJSON streams.
pub const OLLAMA_CHUNK_TIMEOUT: Duration = Duration::from_secs(300);

/// Upper wall-clock ceiling for a single native Ollama streaming turn.
pub const MAX_OLLAMA_TURN_DURATION: Duration = Duration::from_secs(600);

/// Maximum size in bytes of a single NDJSON line frame (16 MiB).
pub const MAX_NDJSON_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes retained from a non-success HTTP response body.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

const OPEN_THINK_TAG: &str = "<think>";
const CLOSE_THINK_TAG: &str = "</think>";

/// Build the full `POST {base_url}/api/chat` endpoint URL.
pub(crate) fn chat_url(base_url: &str) -> String {
    let base = base_url.trim();
    let effective = if base.is_empty() {
        DEFAULT_OLLAMA_BASE_URL
    } else {
        base.trim_end_matches('/')
    };
    format!("{effective}/api/chat")
}

/// Normalize outgoing assistant tool-call arguments to a JSON object.
///
/// Parses JSON strings when they decode to objects; rejects non-object values
/// because Ollama returns HTTP 400 on string or scalar tool arguments.
fn normalize_outgoing_args(raw: &Value, fn_name: &str) -> Result<Value, ChatError> {
    match raw {
        Value::Object(_) => Ok(raw.clone()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(Value::Object(Map::new()));
            }
            let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
                ChatError::StreamFold(format!(
                    "ollama outgoing tool_call '{fn_name}' has invalid JSON string arguments: {e}"
                ))
            })?;
            if parsed.is_object() {
                Ok(parsed)
            } else {
                Err(ChatError::StreamFold(format!(
                    "ollama outgoing tool_call '{fn_name}' arguments must be a JSON object"
                )))
            }
        }
        other => Err(ChatError::StreamFold(format!(
            "ollama outgoing tool_call '{fn_name}' arguments must be a JSON object, got {other}"
        ))),
    }
}

/// Normalize incoming tool-call arguments from Ollama into a JSON object.
fn normalize_incoming_args(raw: Option<Value>, fn_name: &str) -> Result<Value, ChatError> {
    match raw {
        None | Some(Value::Null) => Ok(Value::Object(Map::new())),
        Some(Value::Object(map)) => Ok(Value::Object(map)),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Ok(Value::Object(Map::new()));
            }
            let parsed: Value = serde_json::from_str(trimmed).map_err(|e| {
                ChatError::StreamFold(format!(
                    "ollama incoming tool_call '{fn_name}' has invalid JSON string arguments: {e}"
                ))
            })?;
            if parsed.is_object() {
                Ok(parsed)
            } else {
                Err(ChatError::StreamFold(format!(
                    "ollama incoming tool_call '{fn_name}' arguments must decode to a JSON object"
                )))
            }
        }
        Some(other) => Err(ChatError::StreamFold(format!(
            "ollama incoming tool_call '{fn_name}' arguments must be an object or JSON string, got {other}"
        ))),
    }
}

/// Serialize `system`, `messages`, `tools`, `format`, and `options` into the
/// native Ollama `/api/chat` JSON payload.
pub(crate) fn build_request_body(
    bare_model: &str,
    system: &str,
    messages: &[genai::chat::ChatMessage],
    tools: &[genai::chat::Tool],
    opts: &TurnRequestOptions,
) -> Result<Value, ChatError> {
    use genai::chat::{BinarySource, ChatResponseFormat, ChatRole, ContentPart, ToolName};

    let mut wire_messages: Vec<Value> = Vec::new();
    let mut call_id_to_name: HashMap<String, String> = HashMap::new();

    if !system.is_empty() {
        wire_messages.push(json!({
            "role": "system",
            "content": system,
        }));
    }

    for msg in messages {
        match msg.role {
            ChatRole::System => {
                let mut text = String::new();
                for part in msg.content.parts() {
                    if let ContentPart::Text(t) = part {
                        text.push_str(t);
                    }
                }
                if !text.is_empty() {
                    wire_messages.push(json!({
                        "role": "system",
                        "content": text,
                    }));
                }
            }
            ChatRole::User => {
                let mut text = String::new();
                let mut images: Vec<Value> = Vec::new();
                for part in msg.content.parts() {
                    match part {
                        ContentPart::Text(t) => text.push_str(t),
                        ContentPart::Binary(bin) => {
                            if let BinarySource::Base64(b64) = &bin.source {
                                images.push(Value::String(b64.as_ref().to_string()));
                            }
                        }
                        _ => {}
                    }
                }
                let mut obj = Map::new();
                obj.insert("role".to_string(), Value::String("user".to_string()));
                obj.insert("content".to_string(), Value::String(text));
                if !images.is_empty() {
                    obj.insert("images".to_string(), Value::Array(images));
                }
                wire_messages.push(Value::Object(obj));
            }
            ChatRole::Assistant => {
                let mut text = String::new();
                let mut thinking = String::new();
                let mut tool_calls: Vec<Value> = Vec::new();
                for part in msg.content.parts() {
                    match part {
                        ContentPart::Text(t) => text.push_str(t),
                        ContentPart::ReasoningContent(r) => thinking.push_str(r),
                        ContentPart::ToolCall(tc) => {
                            if !tc.call_id.is_empty() {
                                call_id_to_name.insert(tc.call_id.clone(), tc.fn_name.clone());
                            }
                            let normalized =
                                normalize_outgoing_args(&tc.fn_arguments, &tc.fn_name)?;
                            let mut call_obj = Map::new();
                            if !tc.call_id.is_empty() {
                                call_obj
                                    .insert("id".to_string(), Value::String(tc.call_id.clone()));
                            }
                            call_obj.insert(
                                "function".to_string(),
                                json!({
                                    "name": tc.fn_name,
                                    "arguments": normalized,
                                }),
                            );
                            tool_calls.push(Value::Object(call_obj));
                        }
                        _ => {}
                    }
                }
                let mut obj = Map::new();
                obj.insert("role".to_string(), Value::String("assistant".to_string()));
                obj.insert("content".to_string(), Value::String(text));
                if !thinking.is_empty() {
                    obj.insert("thinking".to_string(), Value::String(thinking));
                }
                if !tool_calls.is_empty() {
                    obj.insert("tool_calls".to_string(), Value::Array(tool_calls));
                }
                wire_messages.push(Value::Object(obj));
            }
            ChatRole::Tool => {
                for part in msg.content.parts() {
                    if let ContentPart::ToolResponse(tr) = part {
                        let resolved_name = tr
                            .fn_name
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .or_else(|| call_id_to_name.get(&tr.call_id).map(String::as_str));
                        let mut obj = Map::new();
                        obj.insert("role".to_string(), Value::String("tool".to_string()));
                        obj.insert("content".to_string(), Value::String(tr.content.clone()));
                        if let Some(name) = resolved_name {
                            obj.insert("tool_name".to_string(), Value::String(name.to_string()));
                        }
                        wire_messages.push(Value::Object(obj));
                    }
                }
            }
        }
    }

    let mut payload = Map::new();
    payload.insert("model".to_string(), Value::String(bare_model.to_string()));
    payload.insert("stream".to_string(), Value::Bool(true));
    payload.insert("messages".to_string(), Value::Array(wire_messages));

    if !tools.is_empty() {
        let wire_tools: Vec<Value> = tools
            .iter()
            .map(|t| {
                let name = match &t.name {
                    ToolName::Custom(n) => n.as_str(),
                    ToolName::WebSearch => "web_search",
                };
                let mut fn_obj = Map::new();
                fn_obj.insert("name".to_string(), Value::String(name.to_string()));
                if let Some(desc) = t.description.as_deref().filter(|s| !s.is_empty()) {
                    fn_obj.insert("description".to_string(), Value::String(desc.to_string()));
                }
                let parameters = t
                    .schema
                    .clone()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                fn_obj.insert("parameters".to_string(), parameters);
                json!({
                    "type": "function",
                    "function": Value::Object(fn_obj),
                })
            })
            .collect();
        payload.insert("tools".to_string(), Value::Array(wire_tools));
    }

    if let Some(rf) = &opts.response_format {
        match rf {
            ChatResponseFormat::JsonSpec(spec) => {
                payload.insert("format".to_string(), spec.schema.clone());
            }
            ChatResponseFormat::JsonMode => {
                payload.insert("format".to_string(), Value::String("json".to_string()));
            }
        }
    }

    let mut options = Map::new();
    options.insert(
        "num_ctx".to_string(),
        Value::from(opts.num_ctx.unwrap_or(DEFAULT_OLLAMA_NUM_CTX)),
    );
    options.insert(
        "num_predict".to_string(),
        Value::from(opts.max_output_tokens.unwrap_or(DEFAULT_OLLAMA_NUM_PREDICT)),
    );
    if let Some(temperature) = opts.temperature {
        options.insert("temperature".to_string(), Value::from(temperature));
    }
    if let Some(seed) = opts.seed {
        options.insert("seed".to_string(), Value::from(seed));
    }
    payload.insert("options".to_string(), Value::Object(options));

    Ok(Value::Object(payload))
}

/// Length of the longest non-empty suffix of `s` that is a strict prefix of `tag`.
fn longest_suffix_prefix_match(s: &str, tag: &str) -> usize {
    let max_len = s.len().min(tag.len().saturating_sub(1));
    let s_bytes = s.as_bytes();
    let tag_bytes = tag.as_bytes();
    for len in (1..=max_len).rev() {
        if s_bytes[s.len() - len..] == tag_bytes[..len] {
            return len;
        }
    }
    0
}

/// Chunk-boundary-safe filter separating inline `<think>...</think>` blocks
/// from visible assistant content deltas.
#[derive(Debug, Default)]
pub(crate) struct ThinkFilter {
    in_think: bool,
    pending: String,
}

impl ThinkFilter {
    /// Feed a content delta, returning `(visible, reasoning)` segments that are
    /// safe to emit immediately.
    pub(crate) fn push(&mut self, delta: &str) -> (String, String) {
        self.pending.push_str(delta);
        let mut visible = String::new();
        let mut reasoning = String::new();

        loop {
            if self.in_think {
                if let Some(pos) = self.pending.find(CLOSE_THINK_TAG) {
                    reasoning.push_str(&self.pending[..pos]);
                    let drain_end = pos + CLOSE_THINK_TAG.len();
                    self.pending.drain(..drain_end);
                    self.in_think = false;
                } else {
                    let hold = longest_suffix_prefix_match(&self.pending, CLOSE_THINK_TAG);
                    let emit_end = self.pending.len() - hold;
                    if emit_end > 0 {
                        reasoning.push_str(&self.pending[..emit_end]);
                        self.pending.drain(..emit_end);
                    }
                    break;
                }
            } else if let Some(pos) = self.pending.find(OPEN_THINK_TAG) {
                visible.push_str(&self.pending[..pos]);
                let drain_end = pos + OPEN_THINK_TAG.len();
                self.pending.drain(..drain_end);
                self.in_think = true;
            } else {
                let hold = longest_suffix_prefix_match(&self.pending, OPEN_THINK_TAG);
                let emit_end = self.pending.len() - hold;
                if emit_end > 0 {
                    visible.push_str(&self.pending[..emit_end]);
                    self.pending.drain(..emit_end);
                }
                break;
            }
        }

        (visible, reasoning)
    }

    /// Flush any trailing buffered bytes at end-of-stream.
    pub(crate) fn finish(&mut self) -> (String, String) {
        let rest = std::mem::take(&mut self.pending);
        if self.in_think {
            (String::new(), rest)
        } else {
            (rest, String::new())
        }
    }
}

#[derive(Debug, Deserialize)]
struct OllamaFrame {
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    message: Option<OllamaMessage>,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    prompt_eval_count: Option<u64>,
    #[serde(default)]
    eval_count: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct OllamaMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    thinking: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<OllamaToolCall>>,
}

#[derive(Debug, Deserialize)]
struct OllamaToolCall {
    #[serde(default)]
    id: Option<String>,
    function: OllamaToolFunction,
}

#[derive(Debug, Deserialize)]
struct OllamaToolFunction {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

struct Accumulator {
    model_iden: genai::ModelIden,
    text: String,
    reasoning: String,
    tool_calls: Vec<genai::chat::ToolCall>,
    next_call_idx: usize,
    think_filter: ThinkFilter,
    usage: Option<TokenUsage>,
    rule_hit: Option<rules::RuleHit>,
}

impl Accumulator {
    fn new(model_iden: genai::ModelIden) -> Self {
        Self {
            model_iden,
            text: String::new(),
            reasoning: String::new(),
            tool_calls: Vec::new(),
            next_call_idx: 0,
            think_filter: ThinkFilter::default(),
            usage: None,
            rule_hit: None,
        }
    }

    fn emit_visible(
        &mut self,
        vis: &str,
        sink: &mut dyn StreamSink,
        compiled_rules: &[rules::CompiledRule],
    ) {
        if vis.is_empty() {
            return;
        }
        sink.push_text(vis);
        self.text.push_str(vis);
        if self.rule_hit.is_none() {
            if let Some(hit) = rules::first_hit(compiled_rules, &self.text) {
                self.rule_hit = Some(hit);
            }
        }
    }

    /// Process one complete NDJSON line. Returns `Ok(true)` when the turn is
    /// complete (`done: true` or a stream rule fired).
    fn handle_line(
        &mut self,
        raw_line: &[u8],
        sink: &mut dyn StreamSink,
        compiled_rules: &[rules::CompiledRule],
    ) -> Result<bool, ChatError> {
        let mut slice = raw_line;
        if slice.ends_with(b"\r") {
            slice = &slice[..slice.len() - 1];
        }
        if slice.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(false);
        }
        let line_str = std::str::from_utf8(slice).map_err(|e| {
            ChatError::Provider(genai::Error::WebStream {
                model_iden: self.model_iden.clone(),
                cause: format!("ollama NDJSON frame is not valid UTF-8: {e}"),
                error: Box::new(io::Error::new(io::ErrorKind::InvalidData, e)),
            })
        })?;
        let frame: OllamaFrame = serde_json::from_str(line_str).map_err(|e| {
            ChatError::Provider(genai::Error::WebStream {
                model_iden: self.model_iden.clone(),
                cause: format!("invalid ollama NDJSON frame: {e}"),
                error: Box::new(io::Error::new(io::ErrorKind::InvalidData, e)),
            })
        })?;

        if let Some(err_val) = frame.error {
            let msg = err_val
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| err_val.to_string());
            return Err(ChatError::Provider(genai::Error::WebStream {
                model_iden: self.model_iden.clone(),
                cause: msg.clone(),
                error: Box::new(io::Error::other(msg)),
            }));
        }

        if let Some(msg) = frame.message {
            if let Some(thinking) = msg.thinking {
                if !thinking.is_empty() {
                    self.reasoning.push_str(&thinking);
                }
            }
            if let Some(content) = msg.content {
                if !content.is_empty() {
                    let (vis, reas) = self.think_filter.push(&content);
                    if !reas.is_empty() {
                        self.reasoning.push_str(&reas);
                    }
                    self.emit_visible(&vis, sink, compiled_rules);
                    if self.rule_hit.is_some() {
                        return Ok(true);
                    }
                }
            }
            if let Some(calls) = msg.tool_calls {
                for call in calls {
                    let idx = self.next_call_idx;
                    self.next_call_idx = self.next_call_idx.saturating_add(1);
                    let call_id = call
                        .id
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| format!("ollama_call_{idx}"));
                    let fn_arguments =
                        normalize_incoming_args(call.function.arguments, &call.function.name)?;
                    self.tool_calls.push(genai::chat::ToolCall {
                        call_id,
                        fn_name: call.function.name,
                        fn_arguments,
                        thought_signatures: None,
                    });
                }
            }
        }

        if frame.done {
            if frame.prompt_eval_count.is_some() || frame.eval_count.is_some() {
                self.usage = Some(TokenUsage::new(
                    frame.prompt_eval_count.unwrap_or(0),
                    frame.eval_count.unwrap_or(0),
                ));
            }
            return Ok(true);
        }

        Ok(false)
    }

    fn finish(
        mut self,
        sink: &mut dyn StreamSink,
        compiled_rules: &[rules::CompiledRule],
        allowed_tools: &[&str],
        aborted: bool,
    ) -> CollectedTurn {
        let (vis, reas) = self.think_filter.finish();
        if !reas.is_empty() {
            self.reasoning.push_str(&reas);
        }
        if !aborted && self.rule_hit.is_none() {
            self.emit_visible(&vis, sink, compiled_rules);
        } else if !vis.is_empty() {
            self.text.push_str(&vis);
        }

        let tool_calls = if aborted || self.rule_hit.is_some() {
            Vec::new()
        } else if self.tool_calls.is_empty() {
            extract_fallback_tool_calls_with_allowed(&mut self.text, allowed_tools)
        } else {
            self.tool_calls
        };

        let usage = if aborted || self.rule_hit.is_some() {
            None
        } else {
            self.usage
        };

        CollectedTurn {
            text: self.text,
            tool_calls,
            reasoning_content: Some(self.reasoning).filter(|v| !v.is_empty()),
            aborted,
            rule_hit: self.rule_hit,
            usage,
        }
    }
}

fn timeout_error(model_iden: genai::ModelIden, phase: &str, dur: Duration) -> ChatError {
    let cause = format!("stream {phase} timed out after {dur:?}");
    ChatError::Provider(genai::Error::WebStream {
        model_iden,
        cause: cause.clone(),
        error: Box::new(io::Error::new(io::ErrorKind::TimedOut, cause)),
    })
}

fn transport_error(model_iden: genai::ModelIden, err: reqwest::Error) -> ChatError {
    let cause = err.to_string();
    ChatError::Provider(genai::Error::WebStream {
        model_iden,
        cause,
        error: Box::new(err),
    })
}

async fn read_bounded_error_body(
    resp: reqwest::Response,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Option<String> {
    let mut out = Vec::new();
    let mut stream = resp.bytes_stream();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let next = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            item = tokio::time::timeout_at(deadline, stream.next()) => match item {
                Ok(v) => v,
                // Bounded deadline expired while reading the error body: stop
                // reading and return any prefix received so the caller still
                // surfaces the HTTP status code structurally without hanging.
                Err(_) => break,
            },
        };
        let Some(Ok(chunk)) = next else {
            break;
        };
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= MAX_ERROR_BODY_BYTES {
            break;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Execute one streaming turn against a native Ollama `/api/chat` endpoint.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_ollama_native(
    http_client: &reqwest::Client,
    base_url: &str,
    bare_model: &str,
    explicit_bearer_key: Option<&str>,
    system: &str,
    messages: &[genai::chat::ChatMessage],
    tools: &[genai::chat::Tool],
    cancel: &CancellationToken,
    sink: &mut dyn StreamSink,
    compiled_rules: &[rules::CompiledRule],
    allowed_tools: &[&str],
    opts: &TurnRequestOptions,
) -> Result<CollectedTurn, ChatError> {
    let url = chat_url(base_url);
    if opts.offline_egress {
        crate::validate_offline_url(&url).map_err(ChatError::OfflinePolicy)?;
    }

    let model_iden = genai::ModelIden::new(genai::adapter::AdapterKind::Ollama, bare_model);
    let body = build_request_body(bare_model, system, messages, tools, opts)?;

    let mut req = http_client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .json(&body);
    if let Some(key) = explicit_bearer_key.filter(|k| !k.is_empty()) {
        req = req.bearer_auth(key);
    }

    let connect_timeout = opts.connect_timeout.unwrap_or(OLLAMA_CONNECT_TIMEOUT);
    let chunk_timeout = opts.chunk_timeout.unwrap_or(OLLAMA_CHUNK_TIMEOUT);
    let turn_timeout = chunk_timeout
        .saturating_mul(3)
        .min(MAX_OLLAMA_TURN_DURATION);

    let resp = tokio::select! {
        _ = cancel.cancelled() => {
            return Ok(Accumulator::new(model_iden).finish(sink, compiled_rules, allowed_tools, true));
        }
        send_res = tokio::time::timeout(connect_timeout, req.send()) => {
            match send_res {
                Err(_) => return Err(timeout_error(model_iden, "connect", connect_timeout)),
                Ok(Err(e)) => return Err(transport_error(model_iden, e)),
                Ok(Ok(r)) => r,
            }
        }
    };

    let status = resp.status();
    if !status.is_success() {
        let Some(body_text) = read_bounded_error_body(resp, chunk_timeout, cancel).await else {
            return Ok(Accumulator::new(model_iden).finish(
                sink,
                compiled_rules,
                allowed_tools,
                true,
            ));
        };
        return Err(ChatError::Provider(genai::Error::WebModelCall {
            model_iden,
            webc_error: genai::webc::Error::ResponseFailedStatus {
                status,
                body: body_text,
                headers: Box::default(),
            },
        }));
    }

    let mut acc = Accumulator::new(model_iden.clone());
    let mut byte_stream = resp.bytes_stream();
    let mut line_buf: Vec<u8> = Vec::new();
    let turn_deadline = tokio::time::Instant::now() + turn_timeout;

    loop {
        let now = tokio::time::Instant::now();
        if now >= turn_deadline {
            return Err(timeout_error(model_iden, "turn", turn_timeout));
        }
        let remaining = turn_deadline.saturating_duration_since(now);
        let wait_timeout = chunk_timeout.min(remaining);
        let next_chunk = tokio::select! {
            _ = cancel.cancelled() => {
                return Ok(acc.finish(sink, compiled_rules, allowed_tools, true));
            }
            item = tokio::time::timeout(wait_timeout, byte_stream.next()) => {
                match item {
                    Err(_) => {
                        if tokio::time::Instant::now() >= turn_deadline {
                            return Err(timeout_error(model_iden, "turn", turn_timeout));
                        }
                        return Err(timeout_error(model_iden, "chunk", chunk_timeout));
                    }
                    Ok(v) => v,
                }
            }
        };

        let Some(chunk_res) = next_chunk else {
            // EOF: flush any trailing non-empty buffered line without a terminating newline.
            if !line_buf.is_empty() {
                let _ = acc.handle_line(&line_buf, sink, compiled_rules)?;
                line_buf.clear();
            }
            return Ok(acc.finish(sink, compiled_rules, allowed_tools, false));
        };

        let chunk = chunk_res.map_err(|e| transport_error(model_iden.clone(), e))?;
        let mut slice: &[u8] = &chunk;
        while let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
            let segment = &slice[..nl_pos];
            if line_buf.len().saturating_add(segment.len()) > MAX_NDJSON_LINE_BYTES {
                return Err(ChatError::StreamFold(format!(
                    "ollama NDJSON line exceeded maximum size of {MAX_NDJSON_LINE_BYTES} bytes"
                )));
            }
            line_buf.extend_from_slice(segment);
            let done = acc.handle_line(&line_buf, sink, compiled_rules)?;
            line_buf.clear();
            if done {
                return Ok(acc.finish(sink, compiled_rules, allowed_tools, false));
            }
            slice = &slice[nl_pos + 1..];
        }

        if !slice.is_empty() {
            if line_buf.len().saturating_add(slice.len()) > MAX_NDJSON_LINE_BYTES {
                return Err(ChatError::StreamFold(format!(
                    "ollama NDJSON line exceeded maximum size of {MAX_NDJSON_LINE_BYTES} bytes"
                )));
            }
            line_buf.extend_from_slice(slice);
        }
    }
}

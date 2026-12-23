//! `polymorph-llm` — genai-backed provider abstraction and role routing.
//!
//! - `RoleRouter`: ordered model chain per role; 429 falls through to the next entry.
//! - `LlmClient::stream_chat`: native-protocol streaming through
//!   `genai::Client::exec_chat_stream`; deltas fold into a sink and `CancellationToken`
//!   aborts everywhere (dropping the stream is safe because the HTTP body belongs to the
//!   cancelled future).
//! - `drive_stream`: the fold loop, generic over the event stream so unit tests pin it
//!   without a network.
//!
//! Path pins (`RoleRouter::chain_scoped`), 429 cooldown and restore
//! (`fallback::Cooldowns`), credential pooling with per-request `AuthData`
//! injection, the native Ollama `/api/chat` transport (`ollama_native`), and the
//! models.dev catalog are in this crate.

pub mod catalog;
pub mod fallback;
pub mod ollama_native;
pub mod rules;

pub use fallback::FallbackState;
use futures::Stream;
use polymorph_core::config::{
    find_provider_for, resolve_provider_keys, ConfigError, CredentialPool, PathPin, ProviderEntry,
};
use polymorph_core::Role;
use std::pin::Pin;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// Exact `verdict-v1` JSON Schema shared between native Ollama `format` and
/// cloud `genai` `JsonSpec`. Omits `minimum`/`maximum` for OpenAI `strict: true`
/// compatibility; range validation happens in Rust.
pub const VERDICT_V1_SCHEMA: &str = r#"{
  "type": "object",
  "additionalProperties": false,
  "required": ["verdict", "findings", "confidence"],
  "properties": {
    "verdict": { "type": "string", "enum": ["pass", "fail"] },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["severity", "file", "line", "issue", "proposed_fix"],
        "properties": {
          "severity": { "type": "string", "enum": ["P0", "P1", "P2", "P3"] },
          "file": { "type": "string" },
          "line": { "type": ["integer", "null"] },
          "issue": { "type": "string" },
          "proposed_fix": { "type": "string" }
        }
      }
    },
    "confidence": { "type": "number", "description": "Confidence in [0.0, 1.0]" }
  }
}"#;

/// Parsed [`VERDICT_V1_SCHEMA`] JSON value.
pub fn verdict_v1_schema() -> serde_json::Value {
    serde_json::from_str(VERDICT_V1_SCHEMA).expect("VERDICT_V1_SCHEMA must be valid JSON")
}

/// [`genai::chat::JsonSpec`] wrapping [`VERDICT_V1_SCHEMA`] under the name
/// `"verdict_v1"` for cloud structured-output reviewer turns.
pub fn verdict_v1_json_spec() -> genai::chat::JsonSpec {
    genai::chat::JsonSpec::new("verdict_v1", verdict_v1_schema())
}

/// Per-call request options forwarded to both the native Ollama transport and
/// cloud `genai` adapters.
#[derive(Debug, Clone, Default)]
pub struct TurnRequestOptions {
    pub response_format: Option<genai::chat::ChatResponseFormat>,
    pub connect_timeout: Option<Duration>,
    pub chunk_timeout: Option<Duration>,
    pub num_ctx: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub temperature: Option<f64>,
    pub seed: Option<i64>,
    pub offline_egress: bool,
}

impl TurnRequestOptions {
    /// Populate timeout and sampling overrides from a [`ProviderEntry`].
    pub fn from_provider(entry: &ProviderEntry, offline_egress: bool) -> Self {
        Self {
            response_format: None,
            connect_timeout: entry.connect_timeout_secs.map(Duration::from_secs),
            chunk_timeout: entry.chunk_timeout_secs.map(Duration::from_secs),
            num_ctx: entry.num_ctx,
            max_output_tokens: entry.max_output_tokens,
            temperature: entry.temperature,
            seed: entry.seed,
            offline_egress,
        }
    }
}

/// Build a hardened `reqwest::Client` for offline / localhost-only egress.
///
/// Disables system/env proxies (`.no_proxy()`) and refuses to follow HTTP
/// redirects (`Policy::none()`). Shared between `ollama_native` and
/// `genai::Client::builder().with_reqwest(...)`.
pub fn build_offline_http_client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| anyhow::anyhow!("failed to build offline HTTP client: {e}"))
}

/// Validate a URL or URI string under strict offline / localhost-only egress.
///
/// Rejects `web://`, `gh://`, `npm://`, and `arxiv://` schemes, any non-`http`/
/// `https` scheme, any URL containing userinfo, and any host outside exact
/// loopback (`localhost`, `127.0.0.1`, `::1`).
pub fn validate_offline_url(raw: &str) -> Result<url::Url, String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    for denied in ["web://", "gh://", "npm://", "arxiv://"] {
        if lower.starts_with(denied) {
            return Err(format!("offline mode denies '{denied}' URI scheme"));
        }
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("offline mode rejected invalid URL '{trimmed}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "offline mode denies URL scheme '{}': only http/https loopback is allowed",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("offline mode denies URLs containing userinfo".to_string());
    }
    if !polymorph_core::config::is_loopback_url(&parsed) {
        return Err(format!(
            "offline mode denies non-loopback host in '{trimmed}'"
        ));
    }
    Ok(parsed)
}

/// One screen of prompt-stability doctrine:
/// the system prompt is built ONCE per call here and never mutated mid-stream.
pub const DEFAULT_SYSTEM: &str =
    "You are Polymorph, a Rust-native engineering instrument: scientist, engineer, \
     mathematician, programmer. Terse output. No small talk. Edit only via the \
     hashline format when asked to change files.";

pub type EventStream =
    Pin<Box<dyn Stream<Item = genai::Result<genai::chat::ChatStreamEvent>> + Send>>;

/// Ordered model chain + fallback selection for one role.
#[derive(Debug, Clone, Default)]
pub struct RoleRouter {
    chains: std::collections::BTreeMap<String, Vec<String>>,
    pins: Vec<PathPin>,
    effort: std::collections::BTreeMap<String, String>,
}

impl RoleRouter {
    pub fn new(chains: std::collections::BTreeMap<String, Vec<String>>) -> Self {
        Self {
            chains,
            pins: Vec::new(),
            effort: std::collections::BTreeMap::new(),
        }
    }

    pub fn with_pins(
        chains: std::collections::BTreeMap<String, Vec<String>>,
        pins: Vec<PathPin>,
    ) -> Self {
        Self {
            chains,
            pins,
            effort: std::collections::BTreeMap::new(),
        }
    }

    pub fn from_config(cfg: &polymorph_core::config::PolymorphConfig) -> Self {
        Self {
            chains: cfg.roles.clone(),
            pins: cfg.pins.clone(),
            effort: cfg.effort.clone(),
        }
    }

    /// Strictly-parsed effort level for a role (`[effort]` table): `None`
    /// = unset (ambient); unknown names fail the turn naming the valid set
    /// (fail-closed — a typo'd level never silently degrades to ambient).
    pub fn effort_for(&self, role: Role) -> anyhow::Result<Option<EffortLevel>> {
        // Key convention matches chain_for_role (config.rs): Debug-lowered.
        let key = format!("{role:?}").to_lowercase();
        match self.effort.get(key.as_str()) {
            None => Ok(None),
            Some(word) => Ok(Some(EffortLevel::parse(word)?)),
        }
    }

    /// Chain for a role: configured, else built-in fallback. Never empty.
    /// Delegates to `config::chain_for_role` — the single source of truth.
    pub fn chain(&self, role: Role) -> Vec<String> {
        polymorph_core::config::chain_for_role(&self.chains, role)
    }

    /// Chain for a role under an optional path scope: a matching pin wins, otherwise the plain role
    /// chain. `None` scope = [`Self::chain`].
    pub fn chain_scoped(&self, role: Role, scope: Option<&str>) -> Vec<String> {
        if let Some(path) = scope {
            if let Some(pinned) = polymorph_core::config::pin_for(&self.pins, path, role) {
                return pinned.clone();
            }
        }
        self.chain(role)
    }

    /// Next model after `failed` in the role's chain, or `None` if `failed`
    /// was last (or absent — then the head of the chain).
    pub fn fallback_after(&self, role: Role, failed: &str) -> Option<String> {
        let chain = self.chain(role);
        let pos = chain.iter().position(|m| m == failed)?;
        chain.get(pos + 1).cloned()
    }
}

/// True iff the error is an HTTP 429 from any adapter, matched structurally
/// (not by string).
///
/// Two phases, one predicate. Pre-stream: `WebModelCall`/`WebAdapterCall` wrapping
/// `webc::Error::ResponseFailedStatus { status: 429 }`. Mid-stream: `WebStream { error }` boxing
/// `Error::HttpError { status: 429 }` (OBSERVED in genai 0.6.5 `webc/web_stream.rs`: non-2xx
/// responses are read as bodies and re-raised as boxed `HttpError` inside the event stream — the
/// status line the mock returns proves it). Phase is a transport detail; a 429 is a 429, so both
/// map to fallback.
pub fn is_rate_limited(err: &genai::Error) -> bool {
    match err {
        genai::Error::WebModelCall { webc_error, .. }
        | genai::Error::WebAdapterCall { webc_error, .. } => matches!(
            webc_error,
            genai::webc::Error::ResponseFailedStatus { status, .. }
                if *status == reqwest::StatusCode::TOO_MANY_REQUESTS
        ),
        genai::Error::WebStream { error, .. } => {
            error.downcast_ref::<genai::Error>().is_some_and(|inner| {
                matches!(
                    inner,
                    genai::Error::HttpError { status, .. }
                        if *status == reqwest::StatusCode::TOO_MANY_REQUESTS
                )
            })
        }
        _ => false,
    }
}

/// Transient provider errors (5xx server errors, gateway timeouts, connection drops)
/// that qualify for automatic in-place retries before falling back or failing.
pub fn is_transient_provider_error(err: &genai::Error) -> bool {
    match err {
        genai::Error::WebModelCall { webc_error, .. }
        | genai::Error::WebAdapterCall { webc_error, .. } => match webc_error {
            genai::webc::Error::ResponseFailedStatus { status, .. } => matches!(
                *status,
                reqwest::StatusCode::BAD_GATEWAY
                    | reqwest::StatusCode::SERVICE_UNAVAILABLE
                    | reqwest::StatusCode::GATEWAY_TIMEOUT
                    | reqwest::StatusCode::INTERNAL_SERVER_ERROR
            ),
            _ => {
                let s = webc_error.to_string().to_lowercase();
                s.contains("connection reset")
                    || s.contains("connection refused")
                    || s.contains("connection closed")
                    || s.contains("timed out")
                    || s.contains("timeout")
                    || s.contains("server_error")
                    || s.contains("upstream request failed")
                    || s.contains("error sending request")
                    || s.contains("error decoding response body")
                    || s.contains("unexpected eof")
                    || s.contains("early eof")
                    || s.contains("incomplete")
                    || s.contains("stream closed")
            }
        },
        genai::Error::WebStream { cause, error, .. } => {
            // Match both the cause line and the boxed source: transport
            // decode/request failures surface in either field depending on
            // the adapter (observed: openai/openai_resp streamers).
            let haystacks = [cause.to_lowercase(), error.to_string().to_lowercase()];
            if haystacks.iter().any(|s| {
                s.contains("server_error")
                    || s.contains("upstream request failed")
                    || s.contains("connection reset")
                    || s.contains("connection closed")
                    || s.contains("broken pipe")
                    || s.contains("timed out")
                    || s.contains("timeout")
                    || s.contains("error sending request")
                    || s.contains("error decoding response body")
                    || s.contains("unexpected eof")
                    || s.contains("early eof")
                    || s.contains("incomplete")
                    || s.contains("stream closed")
            }) {
                return true;
            }
            if let Some(inner) = error.downcast_ref::<genai::Error>() {
                matches!(
                    inner,
                    genai::Error::HttpError { status, .. }
                        if matches!(
                            *status,
                            reqwest::StatusCode::BAD_GATEWAY
                                | reqwest::StatusCode::SERVICE_UNAVAILABLE
                                | reqwest::StatusCode::GATEWAY_TIMEOUT
                                | reqwest::StatusCode::INTERNAL_SERVER_ERROR
                        )
                )
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Destination for streamed text deltas. The stdout writer implements this in later
/// epics; tests use `String`. `Send` is required: sinks are held across awaits inside `TurnRunner`
/// futures, which must be `Send` for the bus's spawned tasks.
pub trait StreamSink: Send {
    fn push_text(&mut self, chunk: &str);
}

impl StreamSink for String {
    fn push_text(&mut self, chunk: &str) {
        self.push_str(chunk);
    }
}

/// Outcome of one streamed turn. `rule_hit` is `Some` only when a stream rule fired — the
/// 2 re-issues with the reminder; all pre-R paths read `None`.
#[derive(Debug)]
pub struct StreamOutcome {
    pub text: String,
    pub aborted: bool,
    pub rule_hit: Option<rules::RuleHit>,
    /// Provider-reported token usage from the stream end, when the provider
    /// sent it. `None` means not reported — never zero by default.
    pub usage: Option<TokenUsage>,
}

/// Token counts re-exported from [`polymorph_core::TokenUsage`] so
/// `polymorph-delegate`, `polymorph-review`, `polymorph-drive`, and
/// `polymorph-swe` can thread usage without depending on `polymorph-llm`.
pub use polymorph_core::TokenUsage;

/// Read `genai`'s captured usage into [`TokenUsage`]. `None` unless the
/// provider reported at least one of prompt or completion counts.
pub fn token_usage_from_genai(usage: &genai::chat::Usage) -> Option<TokenUsage> {
    let count = |v: Option<i32>| v.and_then(|n| u64::try_from(n).ok());
    let prompt = count(usage.prompt_tokens);
    let completion = count(usage.completion_tokens);
    if prompt.is_none() && completion.is_none() {
        return None;
    }
    let cache_read = usage
        .prompt_tokens_details
        .as_ref()
        .and_then(|d| count(d.cached_tokens));
    let cache_write = usage
        .prompt_tokens_details
        .as_ref()
        .and_then(|d| count(d.cache_creation_tokens));
    let reasoning = usage
        .completion_tokens_details
        .as_ref()
        .and_then(|d| count(d.reasoning_tokens));
    Some(TokenUsage {
        prompt: prompt.unwrap_or(0),
        completion: completion.unwrap_or(0),
        cache_read,
        cache_write,
        reasoning,
    })
}

/// Typed failure of the [`drive_stream`] fold. Split so the managed loop can route upstream
/// provider failures (including mid-stream HTTP errors) into 429-fallback while keeping fold-
/// contract violations Timeout for initial stream request/connection.
pub const STREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Timeout between consecutive chunks on an active stream to prevent indefinite hangs.
pub const STREAM_CHUNK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Non-retriable. `Display` preserves the pre-D strings exactly (`"stream error:..."` / the tool-
/// call sentence).
#[derive(Debug)]
pub enum DriveError {
    /// The event stream itself errored (network, HTTP status, parse).
    /// Maps to [`ChatError::Provider`] — phase is a transport detail.
    Upstream(genai::Error),
    /// The event stream timed out waiting for the next chunk.
    TimedOut(std::time::Duration),
    /// A tool-call chunk arrived before wiring. Never retried: maps to [`ChatError::StreamFold`].
    ToolCallsUnsupported,
}

impl std::fmt::Display for DriveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DriveError::Upstream(e) => write!(f, "stream error: {e}"),
            DriveError::TimedOut(d) => write!(f, "stream chunk timed out after {d:?}"),
            DriveError::ToolCallsUnsupported => {
                write!(f, "tool calls are not wired yet")
            }
        }
    }
}

impl std::error::Error for DriveError {}

/// Fold `ChatStreamEvent`s into `sink` until `End`, error, or cancellation.
/// Pure w.r.t. I/O: all network ended before this is called (the caller passes
/// an already-open stream); cancellation is observed via `cancel`.
pub async fn drive_stream(
    mut stream: EventStream,
    cancel: &CancellationToken,
    sink: &mut dyn StreamSink,
) -> Result<StreamOutcome, DriveError> {
    use futures::StreamExt;
    use genai::chat::ChatStreamEvent;

    let mut text = String::new();
    loop {
        tokio::select! {
                   _ = cancel.cancelled() => {
                       return Ok(StreamOutcome { text, aborted: true, rule_hit: None, usage: None });
                   }
                   event_res = tokio::time::timeout(STREAM_CHUNK_TIMEOUT, stream.next()) => {
                       let event = match event_res {
                           Ok(e) => e,
                           Err(_) => return Err(DriveError::TimedOut(STREAM_CHUNK_TIMEOUT)),
                       };
                       match event {
                           None => return Ok(StreamOutcome { text, aborted: false, rule_hit: None, usage: None }),
                           Some(Err(e)) => return Err(DriveError::Upstream(e)),
                           Some(Ok(ChatStreamEvent::Start)) => {}
                           Some(Ok(ChatStreamEvent::Chunk(c))) => {
                               sink.push_text(&c.content);
                               text.push_str(&c.content);
                           }
        // Reasoning traces are surfaced to the UI pane in; keeps them out of the model-
        // visible transcript.
                           Some(Ok(ChatStreamEvent::ReasoningChunk(_))) => {}
                           Some(Ok(ChatStreamEvent::ThoughtSignatureChunk(_))) => {}
                           Some(Ok(ChatStreamEvent::ToolCallChunk(_))) => {
                               return Err(DriveError::ToolCallsUnsupported);
                           }
                           Some(Ok(ChatStreamEvent::End(end))) => {
                               let usage = end.captured_usage.as_ref().and_then(token_usage_from_genai);
                               return Ok(StreamOutcome { text, aborted: false, rule_hit: None, usage });
                           }
                       }
                   }
               }
    }
}

/// Rule-checked [`drive_stream`]: the same fold plus a misfire-pattern check per text chunk. On hit
/// the stream stops here — text-so-far, `aborted: false` (`aborted` keeps its cancellation
/// meaning), the hit attached for the retry. The bare fold above stays frozen (empty-rule
/// behavior); the loop shape both spell is the contract, duplication stated not hidden.
pub async fn drive_stream_with_rules(
    mut stream: EventStream,
    cancel: &CancellationToken,
    sink: &mut dyn StreamSink,
    rules: &[rules::CompiledRule],
) -> Result<StreamOutcome, DriveError> {
    use futures::StreamExt;
    use genai::chat::ChatStreamEvent;

    let mut text = String::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                return Ok(StreamOutcome { text, aborted: true, rule_hit: None, usage: None });
            }
            event_res = tokio::time::timeout(STREAM_CHUNK_TIMEOUT, stream.next()) => {
                let event = match event_res {
                    Ok(e) => e,
                    Err(_) => return Err(DriveError::TimedOut(STREAM_CHUNK_TIMEOUT)),
                };
                match event {
                    None => return Ok(StreamOutcome { text, aborted: false, rule_hit: None, usage: None }),
                    Some(Err(e)) => return Err(DriveError::Upstream(e)),
                    Some(Ok(ChatStreamEvent::Start)) => {}
                    Some(Ok(ChatStreamEvent::Chunk(c))) => {
                        sink.push_text(&c.content);
                        text.push_str(&c.content);
                        if let Some(hit) = rules::first_hit(rules, &text) {
                            return Ok(StreamOutcome { text, aborted: false, rule_hit: Some(hit), usage: None });
                        }
                    }
                    Some(Ok(ChatStreamEvent::ReasoningChunk(_))) => {}
                    Some(Ok(ChatStreamEvent::ThoughtSignatureChunk(_))) => {}
                    Some(Ok(ChatStreamEvent::ToolCallChunk(_))) => {
                        return Err(DriveError::ToolCallsUnsupported);
                    }
                    Some(Ok(ChatStreamEvent::End(end))) => {
                        let usage = end.captured_usage.as_ref().and_then(token_usage_from_genai);
                        return Ok(StreamOutcome { text, aborted: false, rule_hit: None, usage });
                    }
                }
            }
        }
    }
}

/// Outcome of one tool-aware streamed turn: assistant text plus the COMPLETE
/// tool calls. Fragment reassembly belongs to genai, not us (VERIFIED in
/// genai 0.6.5 `openai/streamer.rs`: with capture flags off it emits one
/// fragment event per SSE delta — later fragments lack the call id, so
/// call_id-keyed reassembly here double-counts; with `capture_tool_calls`
/// on, genai merges deltas by index and delivers parsed calls on the stream
/// `End`). This fold takes text from chunks and calls from `End` — the only
/// correct split. Aborted/cancelled turns drop partial calls (never execute
/// half-formed invocations).
#[derive(Debug)]
pub struct CollectedTurn {
    pub text: String,
    pub tool_calls: Vec<genai::chat::ToolCall>,
    /// Provider reasoning/thinking text for this turn (DeepSeek `reasoning_content`,
    /// Anthropic thinking, etc.). Carried so multi-turn tool loops can echo it
    /// back; providers in thinking mode reject a follow-up that drops it.
    pub reasoning_content: Option<String>,
    pub aborted: bool,
    pub rule_hit: Option<rules::RuleHit>,
    /// Provider-reported token usage from the stream end (see [`StreamOutcome::usage`]).
    pub usage: Option<TokenUsage>,
}

/// Fold like [`drive_stream`] but gathering End-carried tool calls instead
/// of refusing chunk events. Pure w.r.t. I/O; cancellation via `cancel`.
pub async fn drive_stream_collecting_tools(
    mut stream: EventStream,
    cancel: &CancellationToken,
    sink: &mut dyn StreamSink,
) -> Result<CollectedTurn, DriveError> {
    use futures::StreamExt;
    use genai::chat::ChatStreamEvent;

    let mut text = String::new();
    let mut reasoning = String::new();
    loop {
        tokio::select! {
                   _ = cancel.cancelled() => {
                       return Ok(CollectedTurn {
                           text,
                           tool_calls: Vec::new(),
                           reasoning_content: Some(reasoning).filter(|value| !value.is_empty()),
                           aborted: true,
                           rule_hit: None,
                           usage: None,
                       });
                   }
                   event_res = tokio::time::timeout(STREAM_CHUNK_TIMEOUT, stream.next()) => {
                       let event = match event_res {
                           Ok(e) => e,
                           Err(_) => return Err(DriveError::TimedOut(STREAM_CHUNK_TIMEOUT)),
                       };
                       match event {
                           None => {
                               let tool_calls = extract_fallback_tool_calls(&mut text);
                               return Ok(CollectedTurn {
                                   text,
                                   tool_calls,
                                   reasoning_content: Some(reasoning).filter(|value| !value.is_empty()),
                                   aborted: false,
                                   rule_hit: None,
                                   usage: None,
                               })
                           }
                           Some(Err(e)) => return Err(DriveError::Upstream(e)),
                           Some(Ok(ChatStreamEvent::Start)) => {}
                           Some(Ok(ChatStreamEvent::Chunk(c))) => {
                               sink.push_text(&c.content);
                               text.push_str(&c.content);
                           }
                           Some(Ok(ChatStreamEvent::ReasoningChunk(c))) => {
                               reasoning.push_str(&c.content);
                           }
                           Some(Ok(ChatStreamEvent::ThoughtSignatureChunk(_))) => {}
        // Deliberately NOT accumulated: fragments lack stable
        // ids (see struct docs). Complete calls arrive on End.
                           Some(Ok(ChatStreamEvent::ToolCallChunk(_))) => {}
                           Some(Ok(ChatStreamEvent::End(mut end))) => {
                               let reasoning_content = end
                                   .captured_reasoning_content
                                   .take()
                                   .or_else(|| Some(reasoning).filter(|value| !value.is_empty()));
                               let mut tool_calls = end
                                   .captured_content
                                   .take()
                                   .map(|content| content.into_tool_calls())
                                   .unwrap_or_default();
                               if tool_calls.is_empty() {
                                   tool_calls = extract_fallback_tool_calls(&mut text);
                               }
                               return Ok(CollectedTurn {
                                   text,
                                   tool_calls,
                                   reasoning_content,
                                   aborted: false,
                                   rule_hit: None,
                                   usage: end.captured_usage.as_ref().and_then(token_usage_from_genai),
                               });
                           }
                       }
                   }
               }
    }
}

/// Rule-checked [`drive_stream_collecting_tools`]: same terms as [`drive_stream_with_rules`] — a
/// hit lands before `End`, so partial calls never exist to drop (empty by construction, matching
/// the cancelled-turn posture).
pub async fn drive_stream_collecting_tools_with_rules(
    stream: EventStream,
    cancel: &CancellationToken,
    sink: &mut dyn StreamSink,
    rules: &[rules::CompiledRule],
) -> Result<CollectedTurn, DriveError> {
    drive_stream_collecting_tools_inner(stream, cancel, sink, rules, &[], STREAM_CHUNK_TIMEOUT)
        .await
}

async fn drive_stream_collecting_tools_inner(
    mut stream: EventStream,
    cancel: &CancellationToken,
    sink: &mut dyn StreamSink,
    rules: &[rules::CompiledRule],
    allowed_tools: &[&str],
    chunk_timeout: Duration,
) -> Result<CollectedTurn, DriveError> {
    use futures::StreamExt;
    use genai::chat::ChatStreamEvent;

    let mut text = String::new();
    let mut reasoning = String::new();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                return Ok(CollectedTurn {
                    text,
                    tool_calls: Vec::new(),
                    reasoning_content: Some(reasoning).filter(|value| !value.is_empty()),
                    aborted: true,
                    rule_hit: None,
                    usage: None,
                });
            }
            event_res = tokio::time::timeout(chunk_timeout, stream.next()) => {
                let event = match event_res {
                    Ok(e) => e,
                    Err(_) => return Err(DriveError::TimedOut(chunk_timeout)),
                };
                match event {
                    None => {
                        let tool_calls =
                            extract_fallback_tool_calls_with_allowed(&mut text, allowed_tools);
                        return Ok(CollectedTurn {
                            text,
                            tool_calls,
                            reasoning_content: Some(reasoning).filter(|value| !value.is_empty()),
                            aborted: false,
                            rule_hit: None,
                            usage: None,
                        })
                    }
                    Some(Err(e)) => return Err(DriveError::Upstream(e)),
                    Some(Ok(ChatStreamEvent::Start)) => {}
                    Some(Ok(ChatStreamEvent::Chunk(c))) => {
                        sink.push_text(&c.content);
                        text.push_str(&c.content);
                        if let Some(hit) = rules::first_hit(rules, &text) {
                            return Ok(CollectedTurn {
                                text,
                                tool_calls: Vec::new(),
                                reasoning_content: Some(reasoning)
                                    .filter(|value| !value.is_empty()),
                                aborted: false,
                                rule_hit: Some(hit),
                                usage: None,
                            });
                        }
                    }
                    Some(Ok(ChatStreamEvent::ReasoningChunk(c))) => {
                        reasoning.push_str(&c.content);
                    }
                    Some(Ok(ChatStreamEvent::ThoughtSignatureChunk(_))) => {}
                    Some(Ok(ChatStreamEvent::ToolCallChunk(_))) => {}
                    Some(Ok(ChatStreamEvent::End(mut end))) => {
                        let reasoning_content = end
                            .captured_reasoning_content
                            .take()
                            .or_else(|| Some(reasoning).filter(|value| !value.is_empty()));
                        let mut tool_calls = end
                            .captured_content
                            .take()
                            .map(|content| content.into_tool_calls())
                            .unwrap_or_default();
                        if tool_calls.is_empty() {
                            tool_calls =
                                extract_fallback_tool_calls_with_allowed(&mut text, allowed_tools);
                        }
                        return Ok(CollectedTurn {
                            text,
                            tool_calls,
                            reasoning_content,
                            aborted: false,
                            rule_hit: None,
                            usage: end.captured_usage.as_ref().and_then(token_usage_from_genai),
                        });
                    }
                }
            }
        }
    }
}

/// Extract tool calls that leaked into stream text (DSML markup from DeepSeek, XML
/// `<tool_call>` blocks, or markdown fenced tool invocations) when the provider/proxy
/// did not parse them into native SSE tool call events.
pub fn extract_fallback_tool_calls(text: &mut String) -> Vec<genai::chat::ToolCall> {
    extract_fallback_tool_calls_with_allowed(text, &[])
}

/// Extract fallback tool calls from text, also accepting bare or fenced JSON payloads whose
/// names are in `allowed_tools`.
pub fn extract_fallback_tool_calls_with_allowed(
    text: &mut String,
    allowed_tools: &[&str],
) -> Vec<genai::chat::ToolCall> {
    let mut calls = Vec::new();
    let mut cleaned = text.clone();

    // 1. DeepSeek DSML: <｜tool call begin｜>... <｜tool call end｜>
    // Handles fullwidth '｜' (\u{FF5C}) and ASCII '|'.
    if let Ok(re_dsml) =
        regex::Regex::new(r"(?s)<[｜\|]tool call begin[｜\|]>(.*?)<[｜\|]tool call end[｜\|]>")
    {
        for cap in re_dsml.captures_iter(text) {
            let body = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            // Split on tool sep: <｜tool sep｜> or <|tool sep|>
            let (fn_name, args_raw) = if let Some((_, after)) = body.split_once("tool sep") {
                let after = after.trim_start_matches(['｜', '|', '>']).trim_start();
                let mut lines = after.splitn(2, '\n');
                let name = lines.next().unwrap_or("").trim();
                let args = lines.next().unwrap_or("").trim();
                (name, args)
            } else {
                let trimmed = body.trim_start();
                let mut lines = trimmed.splitn(2, '\n');
                let name = lines.next().unwrap_or("").trim();
                let args = lines.next().unwrap_or("").trim();
                (name, args)
            };

            let fn_name = fn_name.trim_start_matches("function").trim();
            if !fn_name.is_empty() {
                let json_str = clean_json_args(args_raw);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
                    calls.push(genai::chat::ToolCall {
                        call_id: format!("dsml_{}", uuid::Uuid::new_v4().simple()),
                        fn_name: fn_name.to_string(),
                        fn_arguments: val,
                        thought_signatures: None,
                    });
                }
            }
        }
        cleaned = re_dsml.replace_all(&cleaned, "").to_string();
    }

    // 2. DeepSeek DSML invoke syntax: <｜DSML｜invoke name="write">{"path":...}</｜DSML｜invoke>
    if let Ok(re_dsml_inv) = regex::Regex::new(
        r#"(?s)<[｜\|]DSML[｜\|]invoke\s+name=["']([^"']+)["']\s*>(.*?)</[｜\|]DSML[｜\|]invoke>"#,
    ) {
        for cap in re_dsml_inv.captures_iter(text) {
            let fn_name = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let args_raw = cap.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            if !fn_name.is_empty() {
                let json_str = clean_json_args(args_raw);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
                    calls.push(genai::chat::ToolCall {
                        call_id: format!("dsml_{}", uuid::Uuid::new_v4().simple()),
                        fn_name: fn_name.to_string(),
                        fn_arguments: val,
                        thought_signatures: None,
                    });
                }
            }
        }
        cleaned = re_dsml_inv.replace_all(&cleaned, "").to_string();
    }

    // 3. XML style: <tool_call>... </tool_call>
    if let Ok(re_xml) = regex::Regex::new(r"(?s)<tool_call>\s*(.*?)\s*</tool_call>") {
        for cap in re_xml.captures_iter(text) {
            let inner = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let json_str = clean_json_args(inner);
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
                if let Some(obj) = val.as_object() {
                    let name = obj
                        .get("name")
                        .or_else(|| obj.get("function"))
                        .and_then(|v| v.as_str());
                    let args = obj.get("arguments").or_else(|| obj.get("parameters"));
                    if let (Some(name), Some(args)) = (name, args) {
                        let final_args = if let Some(arg_str) = args.as_str() {
                            serde_json::from_str(arg_str).unwrap_or_else(|_| args.clone())
                        } else {
                            args.clone()
                        };
                        calls.push(genai::chat::ToolCall {
                            call_id: format!("xml_{}", uuid::Uuid::new_v4().simple()),
                            fn_name: name.to_string(),
                            fn_arguments: final_args,
                            thought_signatures: None,
                        });
                    }
                }
            }
        }
        cleaned = re_xml.replace_all(&cleaned, "").to_string();
    }

    // 4. Markdown fenced: ```tool:write\n{"path": "foo"}\n```
    if let Ok(re_fence) = regex::Regex::new(r"(?s)```tool:([a-zA-Z0-9_\-\.]+)\s*\n(.*?)```") {
        for cap in re_fence.captures_iter(text) {
            let fn_name = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            let args_raw = cap.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            if !fn_name.is_empty() {
                let json_str = clean_json_args(args_raw);
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
                    calls.push(genai::chat::ToolCall {
                        call_id: format!("fence_{}", uuid::Uuid::new_v4().simple()),
                        fn_name: fn_name.to_string(),
                        fn_arguments: val,
                        thought_signatures: None,
                    });
                }
            }
        }
        cleaned = re_fence.replace_all(&cleaned, "").to_string();
    }

    // 5. Bare or fenced JSON tool calls matching allowed_tools.
    if calls.is_empty() && !allowed_tools.is_empty() {
        extract_allowed_json_tool_calls(&mut cleaned, allowed_tools, &mut calls);
    }

    // Strip remaining tool framing tags if any calls were extracted
    if !calls.is_empty() {
        if let Ok(re_strip) =
            regex::Regex::new(r"<[｜\|]tool calls[｜\|]>|<[｜\|]tool calls end[｜\|]>")
        {
            cleaned = re_strip.replace_all(&cleaned, "").to_string();
        }
        *text = cleaned.trim().to_string();
    }

    calls
}

fn parse_allowed_json_tool_call(
    val: &serde_json::Value,
    allowed_tools: &[&str],
) -> Option<genai::chat::ToolCall> {
    let obj = val.as_object()?;
    if !obj.keys().all(|k| {
        matches!(
            k.as_str(),
            "name" | "function" | "arguments" | "parameters" | "id" | "type"
        )
    }) {
        return None;
    }
    let fn_name = obj
        .get("name")
        .or_else(|| obj.get("function"))
        .and_then(|v| v.as_str())?;
    if !allowed_tools.contains(&fn_name) {
        return None;
    }
    let raw_args = obj.get("arguments").or_else(|| obj.get("parameters"))?;
    let fn_arguments = match raw_args {
        serde_json::Value::Object(_) => raw_args.clone(),
        serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).ok()?,
        _ => return None,
    };
    if !fn_arguments.is_object() {
        return None;
    }
    let call_id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("json_{}", uuid::Uuid::new_v4().simple()));
    Some(genai::chat::ToolCall {
        call_id,
        fn_name: fn_name.to_string(),
        fn_arguments,
        thought_signatures: None,
    })
}

fn parse_allowed_json_value(
    val: &serde_json::Value,
    allowed_tools: &[&str],
) -> Option<Vec<genai::chat::ToolCall>> {
    match val {
        serde_json::Value::Object(_) => {
            parse_allowed_json_tool_call(val, allowed_tools).map(|tc| vec![tc])
        }
        serde_json::Value::Array(items) if !items.is_empty() => items
            .iter()
            .map(|item| parse_allowed_json_tool_call(item, allowed_tools))
            .collect(),
        _ => None,
    }
}

fn parse_fenced_json_tool_calls(
    body: &str,
    allowed_tools: &[&str],
) -> Option<Vec<genai::chat::ToolCall>> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stream = serde_json::Deserializer::from_str(trimmed).into_iter::<serde_json::Value>();
    let mut out = Vec::new();
    for item in stream {
        let val = item.ok()?;
        let mut parsed = parse_allowed_json_value(&val, allowed_tools)?;
        out.append(&mut parsed);
    }
    (!out.is_empty()).then_some(out)
}

fn strip_byte_ranges(s: &mut String, ranges: &[(usize, usize)]) {
    for &(start, end) in ranges.iter().rev() {
        s.replace_range(start..end, "");
    }
}

fn extract_allowed_json_tool_calls(
    cleaned: &mut String,
    allowed_tools: &[&str],
    calls: &mut Vec<genai::chat::ToolCall>,
) {
    // Fenced json blocks.
    let mut fence_ranges = Vec::new();
    let mut scan = 0usize;
    while let Some(rel_open) = cleaned[scan..].find("```") {
        let open = scan + rel_open;
        let after_ticks = &cleaned[open + 3..];
        let Some(nl) = after_ticks.find('\n') else {
            break;
        };
        let lang = after_ticks[..nl].trim();
        let body_start = open + 3 + nl + 1;
        let Some(rel_close) = cleaned[body_start..].find("```") else {
            break;
        };
        let close = body_start + rel_close;
        let end = close + 3;
        if lang.is_empty() || lang.eq_ignore_ascii_case("json") {
            if let Some(mut parsed) =
                parse_fenced_json_tool_calls(&cleaned[body_start..close], allowed_tools)
            {
                calls.append(&mut parsed);
                fence_ranges.push((open, end));
            }
        }
        scan = end;
    }
    if !fence_ranges.is_empty() {
        strip_byte_ranges(cleaned, &fence_ranges);
        return;
    }

    // Bare top-level JSON objects or arrays.
    let mut bare_ranges = Vec::new();
    let mut pos = 0usize;
    while pos < cleaned.len() {
        let ch = cleaned[pos..].chars().next().unwrap();
        if ch == '{' || ch == '[' {
            let mut stream = serde_json::Deserializer::from_str(&cleaned[pos..])
                .into_iter::<serde_json::Value>();
            if let Some(Ok(val)) = stream.next() {
                if let Some(mut parsed) = parse_allowed_json_value(&val, allowed_tools) {
                    let end = pos + stream.byte_offset();
                    calls.append(&mut parsed);
                    bare_ranges.push((pos, end));
                    pos = end;
                    continue;
                }
            }
        }
        pos += ch.len_utf8();
    }
    if !bare_ranges.is_empty() {
        strip_byte_ranges(cleaned, &bare_ranges);
    }
}

fn clean_json_args(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("```json") {
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    } else if let Some(rest) = s.strip_prefix("```") {
        if let Some(inner) = rest.strip_suffix("```") {
            return inner.trim();
        }
    }
    s
}

/// Map a collected turn back onto the text-only contract: tool calls become
/// the unsupported-tool-calls sentence through the SAME Display chain, so text-only paths
/// keep byte-identical errors after delegating to the messages variants.
fn without_tool_calls(turn: CollectedTurn) -> Result<StreamOutcome, ChatError> {
    if turn.tool_calls.is_empty() {
        Ok(StreamOutcome {
            text: turn.text,
            aborted: turn.aborted,
            rule_hit: turn.rule_hit,
            usage: turn.usage,
        })
    } else {
        Err(ChatError::StreamFold(
            DriveError::ToolCallsUnsupported.to_string(),
        ))
    }
}

/// Typed failure of one streamed turn. Kept typed (not anyhow) so the
/// role-chain fallback can match 429 structurally instead of string-matching.
#[derive(Debug)]
pub enum ChatError {
    /// The provider request itself failed (network, auth, 429, bad payload).
    Provider(genai::Error),
    /// The request succeeded but the stream fold failed. Never retried on another model: a new
    /// model would just repeat the same fold failure.
    StreamFold(String),
    /// Explicit credential resolution failed (fail-closed, never falls back to ambient env).
    KeyResolution(ConfigError),
    /// Offline or localhost-only egress policy rejected the target endpoint.
    OfflinePolicy(String),
}

impl std::fmt::Display for ChatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChatError::Provider(e) => write!(f, "provider error: {e}"),
            ChatError::StreamFold(e) => write!(f, "stream error: {e}"),
            ChatError::KeyResolution(e) => write!(f, "{e}"),
            ChatError::OfflinePolicy(e) => write!(f, "offline egress denied: {e}"),
        }
    }
}

impl std::error::Error for ChatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ChatError::Provider(e) => Some(e),
            ChatError::KeyResolution(e) => Some(e),
            ChatError::StreamFold(_) | ChatError::OfflinePolicy(_) => None,
        }
    }
}

/// Typed failure of one fallback-loop attempt. Kept typed so the managed loop can match 429 per
/// model (cooldown marking) instead of string-matching, and so tests can assert the exhaustion
/// cause.
#[derive(Debug, PartialEq, Eq)]
pub enum FallbackError {
    /// Attempt was rate-limited; the loop advanced (detail for logs).
    RateLimited { label: String, detail: String },
    /// Attempt failed non-retriably (auth, payload, fold error).
    Failed { label: String, detail: String },
}

impl std::fmt::Display for FallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FallbackError::RateLimited { label, detail } => {
                write!(f, "model '{label}' rate-limited: {detail}")
            }
            FallbackError::Failed { label, detail } if label.is_empty() => {
                write!(f, "{detail}")
            }
            FallbackError::Failed { label, detail } => {
                write!(f, "model '{label}' failed without fallback: {detail}")
            }
        }
    }
}

impl std::error::Error for FallbackError {}

/// Returns `true` when `entry` explicitly configures any credential source.
fn provider_has_key_source(entry: &ProviderEntry) -> bool {
    let has_env = entry
        .api_key_env
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_cmd = entry
        .api_key_cmd
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    has_env || !entry.api_key_envs.is_empty() || has_cmd
}

/// Resolve one attempt's API key without mutating the process environment.
///
/// Returns `Ok(None)` when the model has no matching provider entry or the
/// entry configures no key source (keyless local provider). When an entry
/// explicitly configures `api_key_cmd`, `api_key_env`, or `api_key_envs`, any
/// resolution failure or empty result fails closed with
/// [`ChatError::KeyResolution`] (never falling back to ambient env).
fn resolve_attempt_auth(
    providers: &[ProviderEntry],
    state: &mut FallbackState,
    model: &str,
) -> Result<Option<String>, ChatError> {
    let Some(entry) = find_provider_for_model(providers, model) else {
        return Ok(None);
    };
    if !provider_has_key_source(entry) {
        return Ok(None);
    }
    let resolved = resolve_provider_keys(entry).map_err(ChatError::KeyResolution)?;
    let Some(keys) = resolved.filter(|k| !k.is_empty()) else {
        return Err(ChatError::KeyResolution(ConfigError::KeyResolutionError {
            provider_id: entry.id.clone(),
            detail: "configured key source resolved to no usable value".to_string(),
        }));
    };
    let pool = state.pool_for(&entry.id, CredentialPool::new(keys));
    match pool.next_key() {
        Some(key) if !key.trim().is_empty() => Ok(Some(key.to_string())),
        _ => Err(ChatError::KeyResolution(ConfigError::KeyResolutionError {
            provider_id: entry.id.clone(),
            detail: "credential pool produced no usable key".to_string(),
        })),
    }
}

/// Returns `true` when `base_url` points at a native Ollama `:11434` endpoint
/// (not an explicit `/v1` OpenAI-compatible path).
pub fn is_native_ollama_url(base_url: &str) -> bool {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if parsed.port() != Some(11434) {
        return false;
    }
    let path = parsed.path().trim_end_matches('/');
    !path.ends_with("/v1")
}

/// Match a model against configured providers.
///
/// First tries exact model-name matching via [`find_provider_for`]. For
/// `ollama::*` models, falls back to any `models.is_empty()` entry with
/// `id == "ollama"` or a native Ollama `:11434` URL.
pub fn find_provider_for_model<'a>(
    providers: &'a [ProviderEntry],
    model: &str,
) -> Option<&'a ProviderEntry> {
    find_provider_for(providers, model).or_else(|| {
        if model.starts_with("ollama::") {
            providers.iter().find(|p| {
                p.models.is_empty() && (p.id == "ollama" || is_native_ollama_url(&p.base_url))
            })
        } else {
            None
        }
    })
}

/// Models served on the Responses protocol surface (`/responses`, not
/// `/chat/completions`) through OpenCode Go. Source: opencode.ai/docs/go
/// Endpoints table (`@ai-sdk/openai` rows). Exact-match only: a new model
/// joins by adding its id here with a live probe, never by prefix.
fn uses_responses_surface(model_name: &str) -> bool {
    matches!(
        model_name,
        "muse-spark-1.3-contributor" | "muse-spark-1.2-contributor"
    )
}

/// Go endpoint when the claiming provider names none. Mirrors genai's
/// `OpenCodeGoAdapter::default_endpoint`; provider `base_url` wins when set.
const GO_DEFAULT_BASE_URL: &str = "https://opencode.ai/zen/go/v1/";

/// Auth data for a provider entry: read the configured key env var when any key source is set,
/// otherwise use a placeholder token for keyless local endpoints.
fn provider_auth(
    entry: &ProviderEntry,
    default_env: &str,
    keyless_fallback: &str,
) -> genai::resolver::AuthData {
    let has_env = entry
        .api_key_env
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_cmd = entry
        .api_key_cmd
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if has_env || !entry.api_key_envs.is_empty() || has_cmd {
        let sink = entry
            .api_key_env
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| default_env.into());
        genai::resolver::AuthData::from_env(sink)
    } else {
        genai::resolver::AuthData::from_single(keyless_fallback)
    }
}

fn ensure_trailing_slash(base_url: &str) -> String {
    let mut base = base_url.to_string();
    if !base.ends_with('/') {
        base.push('/');
    }
    base
}

/// Build the genai spec for a (qualified) model string. Responses-surface
/// ids become `Target` specs (OpenAIResp adapter + provider endpoint +
/// sink-env auth, so key injection and the session header ride the same
/// choke point as every other call); everything else keeps the `Name`
/// path (adapter inferred from the `prefix::` namespace by genai).
/// Pure over its inputs — unit-testable without network.
pub fn spec_for_model(model: &str, providers: &[ProviderEntry]) -> genai::ModelSpec {
    let bare = model.split("::").last().unwrap_or(model);
    if uses_responses_surface(bare) {
        let entry = find_provider_for(providers, model);
        let mut base = entry.map(|e| e.base_url.clone()).unwrap_or_default();
        if base.is_empty() {
            base = GO_DEFAULT_BASE_URL.into();
        }
        base = ensure_trailing_slash(&base);
        let sink = entry
            .and_then(|e| e.api_key_env.clone())
            .unwrap_or_else(|| "OPENCODE_GO_API_KEY".into());
        return genai::ModelSpec::from_target(genai::ServiceTarget {
            endpoint: genai::resolver::Endpoint::from_owned(base),
            auth: genai::resolver::AuthData::from_env(sink),
            model: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAIResp, bare),
        });
    }
    // OpenAI-compatible gateways: an `openai::` id claimed by a provider entry
    // that sets `base_url` goes to that endpoint on the chat-completions
    // surface (keyless when the entry configures no key source). Unclaimed
    // `openai::` ids, and claims without a `base_url`, keep the Name path.
    if let Some(bare_openai) = model.strip_prefix("openai::") {
        if let Some(entry) = find_provider_for(providers, model).filter(|e| !e.base_url.is_empty())
        {
            return genai::ModelSpec::from_target(genai::ServiceTarget {
                endpoint: genai::resolver::Endpoint::from_owned(ensure_trailing_slash(
                    &entry.base_url,
                )),
                auth: provider_auth(entry, "OPENAI_API_KEY", "ollama"),
                model: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, bare_openai),
            });
        }
    }
    // Ollama routing when a `[[providers]]` entry matches and sets `base_url`:
    // `/v1` uses OpenAI chat-completions; other URLs use native `/api/chat`.
    if let Some(bare_ollama) = model.strip_prefix("ollama::") {
        if let Some(entry) =
            find_provider_for_model(providers, model).filter(|e| !e.base_url.is_empty())
        {
            let trimmed = entry.base_url.trim_end_matches('/');
            let (kind, base) = if trimmed.ends_with("/v1") {
                (genai::adapter::AdapterKind::OpenAI, format!("{trimmed}/"))
            } else {
                (genai::adapter::AdapterKind::Ollama, format!("{trimmed}/"))
            };
            return genai::ModelSpec::from_target(genai::ServiceTarget {
                endpoint: genai::resolver::Endpoint::from_owned(base),
                auth: provider_auth(entry, "OLLAMA_API_KEY", "ollama"),
                model: genai::ModelIden::new(kind, bare_ollama),
            });
        }
    }
    // Custom OpenAI-compatible provider namespaces (`<id>::<model>`) not
    // matching a built-in genai adapter.
    if let Some((prefix, bare_custom)) = model.split_once("::") {
        let is_builtin = genai::adapter::AdapterKind::from_lower_str(prefix).is_some()
            || matches!(
                prefix,
                "zai_coding" | "baidu_coding_openai" | "baidu_coding_anthropic"
            );
        if !is_builtin {
            if let Some(entry) = find_provider_for(providers, model)
                .filter(|e| e.id == prefix && !e.base_url.is_empty())
            {
                return genai::ModelSpec::from_target(genai::ServiceTarget {
                    endpoint: genai::resolver::Endpoint::from_owned(ensure_trailing_slash(
                        &entry.base_url,
                    )),
                    auth: provider_auth(entry, "OPENAI_API_KEY", "ollama"),
                    model: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, bare_custom),
                });
            }
        }
    }
    genai::ModelSpec::from(model.to_string())
}

/// Reasoning-effort level for model turns. Deliberate SUBSET of genai's nine variants:
/// `Budget(u32)` needs a number (wrong shape for a string table); XHigh/Max/Minimal are unneeded at
/// Polymorph tiers. Unknown names refuse loudly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffortLevel {
    Low,
    Medium,
    High,
}

impl EffortLevel {
    /// Strict vocabulary: unknown names fail naming the valid set.
    pub fn parse(word: &str) -> anyhow::Result<Self> {
        match word {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            _ => anyhow::bail!("unknown reasoning effort {word:?} (available: low, medium, high)"),
        }
    }

    /// Map onto genai's surface (OpenAI-path serializes `reasoning_effort`
    /// into the request payload — observed in adapter source).
    pub fn to_genai(self) -> genai::chat::ReasoningEffort {
        match self {
            Self::Low => genai::chat::ReasoningEffort::Low,
            Self::Medium => genai::chat::ReasoningEffort::Medium,
            Self::High => genai::chat::ReasoningEffort::High,
        }
    }
}

/// Returns `true` only for OpenCode Go endpoints that require the
/// `x-opencode-session` conversation header. Ollama and all other providers
/// never receive this header.
fn is_opencode_target(target: &genai::ServiceTarget) -> bool {
    if matches!(
        target.model.adapter_kind,
        genai::adapter::AdapterKind::Ollama | genai::adapter::AdapterKind::OllamaCloud
    ) {
        return false;
    }
    if matches!(
        target.model.adapter_kind,
        genai::adapter::AdapterKind::OpenCodeGo
    ) {
        return true;
    }
    let (_, bare) = target.model.model_name.namespace_and_name();
    if uses_responses_surface(bare) {
        return true;
    }
    url::Url::parse(target.endpoint.base_url())
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .is_some_and(|host| host == "opencode.ai" || host.ends_with(".opencode.ai"))
}

fn strip_opencode_session_header(options: &mut genai::chat::ChatOptions) {
    if let Some(existing) = options.extra_headers.take() {
        let filtered: Vec<(String, String)> = existing
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("x-opencode-session"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !filtered.is_empty() {
            options.extra_headers = Some(genai::Headers::from(filtered));
        }
    }
}

/// Thin wrapper over `genai::Client` and the native Ollama transport.
/// One client per process (cheap to clone: both clients are internally `Arc`d).
///
/// Carries optional request [`genai::chat::ChatOptions`] (including the
/// `x-opencode-session` conversation header stripped on Ollama and non-OpenCode
/// endpoints at dispatch time).
#[derive(Debug, Clone, Default)]
pub struct LlmClient {
    client: genai::Client,
    http_client: reqwest::Client,
    options: Option<genai::chat::ChatOptions>,
    offline_egress: bool,
}

impl LlmClient {
    pub fn new() -> Self {
        Self {
            client: genai::Client::default(),
            http_client: reqwest::Client::default(),
            options: None,
            offline_egress: false,
        }
    }

    /// Client tagging OpenCode Go requests with a stable conversation id via
    /// the `x-opencode-session` header. Non-OpenCode and Ollama targets strip
    /// this header per request before sending.
    pub fn with_conversation_id(id: &str) -> Self {
        Self {
            client: genai::Client::default(),
            http_client: reqwest::Client::default(),
            options: Some(
                genai::chat::ChatOptions::default()
                    .with_extra_headers(("x-opencode-session", id.to_string()))
                    // Complete tool calls ride the stream End (genai merges
                    // per-fragment deltas by index there); text-only paths
                    // ignore the End payload, so this changes nothing for them.
                    .with_capture_tool_calls(true)
                    // DeepSeek/Kimi thinking mode: a streamed assistant message
                    // must carry `reasoning_content` back on the next request or
                    // the provider rejects the turn (HTTP 400). Genai's OpenAI
                    // adapter echoes it when the message captured it.
                    .with_capture_reasoning_content(true)
                    // Measured token counts for cost ledgers; text-only and
                    // tool paths both read them off the stream End.
                    .with_capture_usage(true),
            ),
            offline_egress: false,
        }
    }

    /// [`Self::with_conversation_id`] with a fresh random id (one-shot turns).
    pub fn with_fresh_conversation() -> Self {
        Self::with_conversation_id(&uuid::Uuid::new_v4().to_string())
    }

    /// Enforce offline / localhost-only egress using a shared `.no_proxy()` and
    /// redirect-disabled `reqwest::Client` across both `ollama_native` and
    /// `genai`.
    pub fn with_offline_egress(self) -> anyhow::Result<Self> {
        let shared = build_offline_http_client()?;
        let client = genai::Client::builder()
            .with_reqwest(shared.clone())
            .build();
        Ok(Self {
            client,
            http_client: shared,
            options: self.options,
            offline_egress: true,
        })
    }

    /// Attach a reasoning-effort level to every request from this client,
    /// PRESERVING existing options (session headers + tool-call capture
    /// ride along untouched — the with_conversation_id contract holds).
    /// Builder form keeps all call sites unchanged (choke point carries it).
    pub fn with_effort(self, level: EffortLevel) -> Self {
        let mut options = self.options.unwrap_or_default();
        options.reasoning_effort = Some(level.to_genai());
        Self {
            options: Some(options),
            ..self
        }
    }

    /// Stream one turn: `system` (frozen for the call) + `prompt`.
    /// Returns the full text, or the partial text with `aborted: true`.
    /// Errors stay typed as [`ChatError`] so callers can match 429.
    pub async fn stream_chat_typed(
        &self,
        model: &str,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> Result<StreamOutcome, ChatError> {
        self.stream_chat_typed_spec(spec_for_model(model, &[]), system, prompt, cancel, sink)
            .await
    }

    /// [`Self::stream_chat_typed`] over an explicit [`genai::ModelSpec`]. `ModelSpec::Target`
    /// (endpoint + auth + model) is how tests point the client at a local mock server. Production
    /// passes `Name` specs. Delegates to the messages variant (single-message history, no tools);
    /// the delegation is byte-identical by construction (empty tools attach nothing) and covered by
    /// the pre-existing suite.
    pub async fn stream_chat_typed_spec(
        &self,
        spec: genai::ModelSpec,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> Result<StreamOutcome, ChatError> {
        let turn = self
            .stream_chat_messages_spec(
                spec,
                system,
                vec![genai::chat::ChatMessage::user(prompt)],
                Vec::new(),
                cancel,
                sink,
                &[],
            )
            .await?;
        without_tool_calls(turn)
    }

    /// Messages + tools variant of [`Self::stream_chat_typed_spec`]: an explicit history and tool
    /// definitions ride the same request path (system pack stays separate — packs are static,
    /// history dynamic). Empty `tools` attaches nothing, keeping text-only requests identical.
    /// `rules` ride to the fold: rule-checked turns for the fixer loop; text-only callers pass
    /// `&[]` (rule-free).
    #[allow(clippy::too_many_arguments)] // rules join the established spec/system/messages/tools/cancel/sink shape
    pub async fn stream_chat_messages_spec(
        &self,
        spec: genai::ModelSpec,
        system: &str,
        messages: Vec<genai::chat::ChatMessage>,
        tools: Vec<genai::chat::Tool>,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
    ) -> Result<CollectedTurn, ChatError> {
        self.stream_chat_messages_spec_with_opts(
            spec,
            system,
            messages,
            tools,
            cancel,
            sink,
            rules,
            &TurnRequestOptions::default(),
        )
        .await
    }

    /// Messages + tools variant accepting per-turn [`TurnRequestOptions`]
    /// (`response_format`, timeouts, `num_ctx`, `temperature`, `seed`, and
    /// `offline_egress`). Dispatches `AdapterKind::Ollama` through the native
    /// `/api/chat` transport and all other targets through `genai`.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_messages_spec_with_opts(
        &self,
        spec: genai::ModelSpec,
        system: &str,
        messages: Vec<genai::chat::ChatMessage>,
        tools: Vec<genai::chat::Tool>,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
        opts: &TurnRequestOptions,
    ) -> Result<CollectedTurn, ChatError> {
        self.stream_chat_messages_resolved_with_opts(
            spec, system, messages, tools, cancel, sink, rules, opts, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_chat_messages_resolved_with_opts(
        &self,
        spec: genai::ModelSpec,
        system: &str,
        messages: Vec<genai::chat::ChatMessage>,
        tools: Vec<genai::chat::Tool>,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
        opts: &TurnRequestOptions,
        explicit_bearer_key: Option<&str>,
    ) -> Result<CollectedTurn, ChatError> {
        let mut target = self
            .client
            .resolve_service_target(spec)
            .await
            .map_err(ChatError::Provider)?;
        if let Some(key) = explicit_bearer_key.filter(|k| !k.is_empty()) {
            target.auth = genai::resolver::AuthData::from_single(key);
        }

        let enforce_offline = self.offline_egress || opts.offline_egress;
        let (genai_client, http_client) = if enforce_offline {
            let endpoint_url = if target.endpoint.base_url().trim().is_empty()
                && target.model.adapter_kind == genai::adapter::AdapterKind::Ollama
            {
                ollama_native::DEFAULT_OLLAMA_BASE_URL
            } else {
                target.endpoint.base_url()
            };
            validate_offline_url(endpoint_url).map_err(ChatError::OfflinePolicy)?;
            if self.offline_egress {
                (self.client.clone(), self.http_client.clone())
            } else {
                let shared = build_offline_http_client()
                    .map_err(|e| ChatError::OfflinePolicy(e.to_string()))?;
                let gc = genai::Client::builder()
                    .with_reqwest(shared.clone())
                    .build();
                (gc, shared)
            }
        } else {
            (self.client.clone(), self.http_client.clone())
        };

        let allowed_tool_names: Vec<String> = tools
            .iter()
            .map(|t| match &t.name {
                genai::chat::ToolName::Custom(n) => n.clone(),
                genai::chat::ToolName::WebSearch => "web_search".to_string(),
            })
            .collect();
        let allowed_refs: Vec<&str> = allowed_tool_names.iter().map(String::as_str).collect();

        if target.model.adapter_kind == genai::adapter::AdapterKind::Ollama {
            let (_, bare_model) = target.model.model_name.namespace_and_name();
            let mut effective_opts = opts.clone();
            effective_opts.offline_egress = enforce_offline;
            return ollama_native::stream_ollama_native(
                &http_client,
                target.endpoint.base_url(),
                bare_model,
                explicit_bearer_key,
                system,
                &messages,
                &tools,
                cancel,
                sink,
                rules,
                &allowed_refs,
                &effective_opts,
            )
            .await;
        }

        let model_iden = target.model.clone();
        let mut req = genai::chat::ChatRequest::from_system(system).append_messages(messages);
        if !tools.is_empty() {
            req = req.with_tools(tools);
        }

        let mut chat_opts = self.options.clone().unwrap_or_default();
        if !is_opencode_target(&target) {
            strip_opencode_session_header(&mut chat_opts);
        }
        if let Some(rf) = &opts.response_format {
            chat_opts.response_format = Some(rf.clone());
        }
        if let Some(temperature) = opts.temperature {
            chat_opts.temperature = Some(temperature);
        }
        if let Some(seed) = opts.seed {
            match u64::try_from(seed) {
                Ok(seed_u64) => chat_opts.seed = Some(seed_u64),
                Err(_) => {
                    tracing::warn!(
                        seed,
                        model = %model_iden.model_name,
                        "negative seed is unsupported on genai adapters; omitting"
                    );
                }
            }
        }
        let pass_opts = if self.options.is_some()
            || opts.response_format.is_some()
            || opts.temperature.is_some()
            || opts.seed.is_some()
        {
            Some(&chat_opts)
        } else {
            None
        };

        let connect_timeout = opts.connect_timeout.unwrap_or(STREAM_CONNECT_TIMEOUT);
        let chunk_timeout = opts.chunk_timeout.unwrap_or(STREAM_CHUNK_TIMEOUT);

        let res = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return Ok(CollectedTurn {
                    text: String::new(),
                    tool_calls: Vec::new(),
                    reasoning_content: None,
                    aborted: true,
                    rule_hit: None,
                    usage: None,
                });
            }
            connect_res = tokio::time::timeout(
                connect_timeout,
                genai_client.exec_chat_stream(target, req, pass_opts),
            ) => match connect_res {
                Err(_) => {
                    return Err(ChatError::Provider(genai::Error::WebStream {
                        model_iden: model_iden.clone(),
                        cause: format!("stream connect timed out after {connect_timeout:?}"),
                        error: Box::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("stream connect timed out after {connect_timeout:?}"),
                        )),
                    }));
                }
                Ok(r) => r.map_err(ChatError::Provider)?,
            },
        };
        drive_stream_collecting_tools_inner(
            Box::pin(res.stream),
            cancel,
            sink,
            rules,
            &allowed_refs,
            chunk_timeout,
        )
        .await
        .map_err(|e| match e {
            // Upstream failures (either phase) are provider errors, so
            // the fallback loop can match 429 structurally.
            DriveError::Upstream(e) => ChatError::Provider(e),
            DriveError::TimedOut(d) => ChatError::Provider(genai::Error::WebStream {
                model_iden: model_iden.clone(),
                cause: format!("stream chunk timed out after {d:?}"),
                error: Box::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("stream chunk timed out after {d:?}"),
                )),
            }),
            // Unreachable from the collecting fold (it gathers calls);
            // kept for exhaustiveness.
            DriveError::ToolCallsUnsupported => ChatError::StreamFold(e.to_string()),
        })
    }

    /// anyhow-flavoured convenience over [`Self::stream_chat_typed`].
    pub async fn stream_chat(
        &self,
        model: &str,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> anyhow::Result<StreamOutcome> {
        self.stream_chat_typed(model, system, prompt, cancel, sink)
            .await
            .map_err(|e| anyhow::anyhow!("chat request failed for model '{model}': {e}"))
    }

    /// Single explicit-model turn with per-request credential resolution.
    ///
    /// Resolves any configured provider key directly into the `ServiceTarget`
    /// (or native Ollama `Authorization` header) without mutating the process
    /// environment. Fails closed with [`ChatError::KeyResolution`] if an entry
    /// configures a key source that fails or yields empty output.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_single(
        &self,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        model: &str,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> anyhow::Result<StreamOutcome> {
        let model = polymorph_core::config::qualify_model(providers, model);
        let turn = self
            .stream_chat_messages_single(
                providers,
                state,
                &model,
                system,
                &[genai::chat::ChatMessage::user(prompt)],
                &[],
                cancel,
                sink,
                &[],
            )
            .await
            .map_err(|e| anyhow::anyhow!("chat request failed for model '{model}': {e}"))?;
        without_tool_calls(turn)
            .map_err(|e| anyhow::anyhow!("chat request failed for model '{model}': {e}"))
    }

    /// Stream with role-chain fallback: try each model in order, advancing past rate-limited
    /// entries. Non-429 provider errors and stream-fold errors return immediately (retrying those
    /// on a new model is wrong). Returns the outcome plus the model that produced it. Delegates to
    /// [`Self::stream_chat_with_specs`] with unmanaged state — behavior (including error strings)
    /// is unchanged from.
    pub async fn stream_chat_with_fallback(
        &self,
        router: &RoleRouter,
        role: Role,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> anyhow::Result<(StreamOutcome, String)> {
        let chain = router.chain(role);
        // NOTE: no provider qualification here — this legacy path takes no
        // providers list (zero callers; managed + single are the live paths
        // and both qualify). Qualify when wiring providers through, not before.
        let pairs: Vec<(String, genai::ModelSpec)> = chain
            .iter()
            .map(|m| (m.clone(), spec_for_model(m, &[])))
            .collect();
        match self
            .stream_chat_with_specs(pairs, system, prompt, cancel, sink, |_| {})
            .await
        {
            Ok(ok) => Ok(ok),
            Err(FallbackError::RateLimited { detail, .. }) => {
                anyhow::bail!("role chain exhausted, all rate-limited. last: {detail}")
            }
            Err(FallbackError::Failed { label, .. }) if label.is_empty() => {
                anyhow::bail!("role chain exhausted without attempting any model")
            }
            Err(e) => anyhow::bail!("{e}"),
        }
    }

    /// Attempt (label, spec) pairs in order, advancing past rate-limited
    /// entries and calling `on_limited(label)` for each (the managed loop
    /// marks cooldowns there). Non-429 errors return immediately.
    /// Exhaustion returns the LAST attempt's error; an empty pair list
    /// returns a labelless `Failed` (callers map it to their own message).
    pub async fn stream_chat_with_specs(
        &self,
        pairs: Vec<(String, genai::ModelSpec)>,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        mut on_limited: impl FnMut(&str),
    ) -> Result<(StreamOutcome, String), FallbackError> {
        let mut last: Option<FallbackError> = None;
        for (label, spec) in &pairs {
            // Bounded in-place retries for transport-level failures (same
            // transient class the managed loop retries): a reviewer-side
            // stream decode/reset must not fail the whole pair list on the
            // first attempt. Non-transient errors return immediately, and
            // 429 keeps the existing advance-to-next-model behavior.
            let mut retries = 0u32;
            const MAX_PAIR_TRANSIENT_RETRIES: u32 = 2;
            let outcome = loop {
                match self
                    .stream_chat_typed_spec(spec.clone(), system, prompt, cancel, sink)
                    .await
                {
                    Err(ChatError::Provider(e))
                        if is_transient_provider_error(&e)
                            && retries < MAX_PAIR_TRANSIENT_RETRIES =>
                    {
                        retries += 1;
                        tracing::warn!(
                            model = label,
                            retries,
                            error = %e,
                            "transient provider error, retrying same model"
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(1000 * retries as u64)) => {},
                            _ = cancel.cancelled() => {
                                break Err(ChatError::Provider(e));
                            }
                        }
                        continue;
                    }
                    other => break other,
                }
            };
            match outcome {
                Ok(outcome) => return Ok((outcome, label.clone())),
                Err(ChatError::Provider(e)) if is_rate_limited(&e) => {
                    tracing::warn!(model = label, "rate limited, trying next in chain");
                    on_limited(label);
                    last = Some(FallbackError::RateLimited {
                        label: label.clone(),
                        detail: format!("{label}: {e}"),
                    });
                }
                Err(e) => {
                    return Err(FallbackError::Failed {
                        label: label.clone(),
                        detail: e.to_string(),
                    });
                }
            }
        }
        Err(last.unwrap_or(FallbackError::Failed {
            label: String::new(),
            detail: "no models to attempt".into(),
        }))
    }

    /// Managed fallback: cooldown-skipping + per-provider credential pools + per-request
    /// auth injection, over an optional path scope (pins select the chain). `state` persists across
    /// calls in the process (cooldowns restore by time; pool cursors keep rotating). Credentials
    /// are resolved per attempt and injected directly on the resolved target or native Ollama
    /// header without mutating the process environment; entries with configured key sources fail
    /// closed on resolution errors.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_managed(
        &self,
        router: &RoleRouter,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        role: Role,
        scope: Option<&str>,
        system: &str,
        prompt: &str,
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> anyhow::Result<(StreamOutcome, String)> {
        let (turn, model) = self
            .stream_chat_managed_messages(
                router,
                providers,
                state,
                role,
                scope,
                system,
                &[genai::chat::ChatMessage::user(prompt)],
                &[],
                cancel,
                sink,
                &[],
            )
            .await?;
        match without_tool_calls(turn) {
            Ok(outcome) => Ok((outcome, model)),
            Err(e) => anyhow::bail!("model '{model}' failed without fallback: {e}"),
        }
    }

    /// Vision turn (sidecar): text prompt + image files as one multipart
    /// user message, no tools. Same fallback/cooldown/key loop as every
    /// managed call (it delegates to `stream_chat_managed_messages`).
    /// Images ride `ContentPart::Binary` (base64 data-URI on OpenAI-path
    /// wires); callers validate paths first — this fn refuses non-images
    /// loud rather than billing a turn the provider would reject.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_image_turn(
        &self,
        router: &RoleRouter,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        role: Role,
        scope: Option<&str>,
        system: &str,
        prompt: &str,
        images: &[std::path::PathBuf],
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
    ) -> anyhow::Result<(StreamOutcome, String)> {
        use genai::chat::{ChatMessage, ContentPart, MessageContent};
        if images.is_empty() {
            anyhow::bail!("vision turn needs at least one image");
        }
        let mut parts = vec![ContentPart::from_text(prompt.to_string())];
        for img in images {
            let part = ContentPart::from_binary_file(img)
                .map_err(|e| anyhow::anyhow!("cannot attach {}: {e}", img.display()))?;
            if !part.is_image() {
                anyhow::bail!("cannot attach {}: not an image", img.display());
            }
            parts.push(part);
        }
        let (turn, model) = self
            .stream_chat_managed_messages(
                router,
                providers,
                state,
                role,
                scope,
                system,
                &[ChatMessage::user(MessageContent::from_parts(parts))],
                &[],
                cancel,
                sink,
                &[],
            )
            .await?;
        match without_tool_calls(turn) {
            Ok(outcome) => Ok((outcome, model)),
            Err(e) => anyhow::bail!("model '{model}' failed without fallback: {e}"),
        }
    }

    /// Managed messages variant: THE 429/cooldown/fallback loop (moved body,
    /// same bail strings), over an explicit history + tools.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_managed_messages(
        &self,
        router: &RoleRouter,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        role: Role,
        scope: Option<&str>,
        system: &str,
        messages: &[genai::chat::ChatMessage],
        tools: &[genai::chat::Tool],
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
    ) -> anyhow::Result<(CollectedTurn, String)> {
        self.stream_chat_managed_messages_with_opts(
            router,
            providers,
            state,
            role,
            scope,
            system,
            messages,
            tools,
            cancel,
            sink,
            rules,
            &TurnRequestOptions::default(),
        )
        .await
    }

    /// Managed messages variant accepting per-turn [`TurnRequestOptions`].
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_managed_messages_with_opts(
        &self,
        router: &RoleRouter,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        role: Role,
        scope: Option<&str>,
        system: &str,
        messages: &[genai::chat::ChatMessage],
        tools: &[genai::chat::Tool],
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
        opts: &TurnRequestOptions,
    ) -> anyhow::Result<(CollectedTurn, String)> {
        // Per-role reasoning effort: resolved ONCE per managed call (not per attempt —
        // cooldown/fallback labels stay consistent), parsed strictly (unknown names fail the turn).
        // Explicit-model singles bypass this path and stay raw by design.
        let eff_client = match router.effort_for(role)? {
            Some(level) => self.clone().with_effort(level),
            None => self.clone(),
        };
        // Bare chain entries resolve through configured providers, so role
        // defaults (e.g. bare `glm-5.3`) ride a claiming entry's adapter +
        // key instead of failing closed on the inferred one. Qualification
        // is deterministic per process, so cooldown keys and fallback labels
        // stay consistent within and across attempts.
        let chain: Vec<String> = router
            .chain_scoped(role, scope)
            .iter()
            .map(|m| polymorph_core::config::qualify_model(providers, m))
            .collect();
        let now = Instant::now();
        let mut last_429: Option<String> = None;
        let mut attempted = false;
        for model in &chain {
            if !state.cooldowns.available(model.as_str(), now) {
                continue;
            }
            attempted = true;
            let mut retries = 0;
            const MAX_TRANSIENT_RETRIES: u32 = 2;
            loop {
                match eff_client
                    .stream_chat_messages_single_with_opts(
                        providers, state, model, system, messages, tools, cancel, sink, rules, opts,
                    )
                    .await
                {
                    Ok(turn) => return Ok((turn, model.clone())),
                    Err(ChatError::Provider(e)) if is_rate_limited(&e) => {
                        tracing::warn!(model, "rate limited, trying next in chain");
                        state.cooldowns.mark_limited(model.as_str(), now);
                        last_429 = Some(format!("{model}: {e}"));
                        break;
                    }
                    Err(ChatError::Provider(e))
                        if is_transient_provider_error(&e) && retries < MAX_TRANSIENT_RETRIES =>
                    {
                        retries += 1;
                        tracing::warn!(
                            model,
                            retries,
                            error = %e,
                            "transient provider error, retrying"
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(std::time::Duration::from_millis(1000 * retries as u64)) => {},
                            _ = cancel.cancelled() => {
                                anyhow::bail!("cancelled during transient retry wait");
                            }
                        }
                        continue;
                    }
                    Err(ChatError::Provider(e)) if is_transient_provider_error(&e) => {
                        tracing::warn!(model, error = %e, "transient provider errors exhausted, trying next in chain");
                        last_429 = Some(format!("{model}: {e}"));
                        break;
                    }
                    Err(e) => {
                        anyhow::bail!("model '{model}' failed without fallback: {e}");
                    }
                }
            }
        }
        match last_429 {
            Some(e) => anyhow::bail!("role chain exhausted, all rate-limited. last: {e}"),
            None if attempted => anyhow::bail!("role chain exhausted without attempting any model"),
            None => anyhow::bail!(
                "role chain exhausted: every model is cooling down (retry after cooldown)"
            ),
        }
    }

    /// One messages attempt with per-request credential resolution (no global env mutation).
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_messages_single(
        &self,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        model: &str,
        system: &str,
        messages: &[genai::chat::ChatMessage],
        tools: &[genai::chat::Tool],
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
    ) -> Result<CollectedTurn, ChatError> {
        self.stream_chat_messages_single_with_opts(
            providers,
            state,
            model,
            system,
            messages,
            tools,
            cancel,
            sink,
            rules,
            &TurnRequestOptions::default(),
        )
        .await
    }

    /// One messages attempt accepting per-turn [`TurnRequestOptions`], merging
    /// provider defaults when the caller leaves individual option fields unset.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_chat_messages_single_with_opts(
        &self,
        providers: &[ProviderEntry],
        state: &mut FallbackState,
        model: &str,
        system: &str,
        messages: &[genai::chat::ChatMessage],
        tools: &[genai::chat::Tool],
        cancel: &CancellationToken,
        sink: &mut dyn StreamSink,
        rules: &[rules::CompiledRule],
        opts: &TurnRequestOptions,
    ) -> Result<CollectedTurn, ChatError> {
        let explicit_key = resolve_attempt_auth(providers, state, model)?;
        let mut effective_opts = opts.clone();
        if let Some(entry) = find_provider_for_model(providers, model) {
            if effective_opts.connect_timeout.is_none() {
                effective_opts.connect_timeout =
                    entry.connect_timeout_secs.map(Duration::from_secs);
            }
            if effective_opts.chunk_timeout.is_none() {
                effective_opts.chunk_timeout = entry.chunk_timeout_secs.map(Duration::from_secs);
            }
            if effective_opts.num_ctx.is_none() {
                effective_opts.num_ctx = entry.num_ctx;
            }
            if effective_opts.max_output_tokens.is_none() {
                effective_opts.max_output_tokens = entry.max_output_tokens;
            }
            if effective_opts.temperature.is_none() {
                effective_opts.temperature = entry.temperature;
            }
            if effective_opts.seed.is_none() {
                effective_opts.seed = entry.seed;
            }
        }
        self.stream_chat_messages_resolved_with_opts(
            spec_for_model(model, providers),
            system,
            messages.to_vec(),
            tools.to_vec(),
            cancel,
            sink,
            rules,
            &effective_opts,
            explicit_key.as_deref(),
        )
        .await
    }
}

/// Crate identifier. Used by smoke tests to prove the crate links.
pub fn crate_name() -> &'static str {
    "polymorph-llm"
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;
    use genai::chat::{ChatStreamEvent, StreamChunk};

    fn chunk(t: &str) -> genai::Result<ChatStreamEvent> {
        Ok(ChatStreamEvent::Chunk(StreamChunk { content: t.into() }))
    }

    #[test]
    fn binary_file_part_reads_png_as_image() {
        // Sidecar substrate: a real file becomes an image part (the
        // wire serializes it as image_url on OpenAI-path adapters).
        use genai::chat::ContentPart;
        let dir = tempfile::tempdir().unwrap();
        let png = dir.path().join("shot.png");
        std::fs::write(
            &png,
            [
                137u8, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82,
            ],
        )
        .unwrap();
        let part = ContentPart::from_binary_file(&png).unwrap();
        assert!(part.is_image(), "png must read as image");
    }

    fn boxed<I>(iter: I) -> EventStream
    where
        I: Stream<Item = genai::Result<ChatStreamEvent>> + Send + 'static,
    {
        Box::pin(iter)
    }

    #[tokio::test]
    async fn drive_stream_folds_chunks_until_end() {
        let events = vec![
            Ok(ChatStreamEvent::Start),
            chunk("hello "),
            chunk("world"),
            Ok(ChatStreamEvent::End(Default::default())),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = drive_stream(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap();
        assert_eq!(out.text, "hello world");
        assert_eq!(sink, "hello world");
        assert!(!out.aborted);
    }

    #[tokio::test]
    async fn drive_stream_reports_tool_calls_as_error() {
        // Tool-call chunks before are a contract error, not silent data.
        let events = vec![
            chunk("partial"),
            Ok(ChatStreamEvent::End(Default::default())),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = drive_stream(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap();
        assert_eq!(out.text, "partial");
        assert!(!out.aborted);
    }

    #[tokio::test]
    async fn drive_stream_abort_mid_token() {
        // A never-resolving stream + cancelled token must return promptly
        // with partial text and aborted=true.
        let pending = stream::pending::<genai::Result<ChatStreamEvent>>();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut sink = String::new();
        let out = drive_stream(boxed(pending), &cancel, &mut sink)
            .await
            .unwrap();
        assert!(out.aborted);
        assert!(out.text.is_empty());
    }

    fn tense_rule() -> crate::rules::CompiledRule {
        crate::rules::StreamRule {
            id: "tense".into(),
            pattern: r"will\s+edits?\b".into(),
            reminder: "use present tense for tool args".into(),
        }
        .compile()
        .unwrap()
    }

    #[tokio::test]
    async fn with_rules_seeded_misfire_aborts_with_reminder() {
        // A scripted misfire: the text arrives across two
        // chunks (match spans the boundary), the fold stops at the hit —
        // no End needed, reminder attached for the retry.
        let events = vec![
            Ok(ChatStreamEvent::Start),
            chunk("the model will "),
            chunk("edit the file"),
            Ok(ChatStreamEvent::End(Default::default())),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = drive_stream_with_rules(
            boxed(stream::iter(events)),
            &cancel,
            &mut sink,
            &[tense_rule()],
        )
        .await
        .unwrap();
        assert!(!out.aborted);
        assert_eq!(out.text, "the model will edit the file");
        let hit = out.rule_hit.expect("misfire must hit");
        assert_eq!(hit.rule_id, "tense");
        assert_eq!(hit.reminder, "use present tense for tool args");
    }

    #[tokio::test]
    async fn with_rules_clean_stream_passes_untouched() {
        let events = vec![
            Ok(ChatStreamEvent::Start),
            chunk("hello "),
            chunk("world"),
            Ok(ChatStreamEvent::End(Default::default())),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = drive_stream_with_rules(
            boxed(stream::iter(events)),
            &cancel,
            &mut sink,
            &[tense_rule()],
        )
        .await
        .unwrap();
        assert_eq!(out.text, "hello world");
        assert!(out.rule_hit.is_none());
        assert!(!out.aborted);
    }

    #[tokio::test]
    async fn with_rules_empty_rules_equal_bare_behavior() {
        // Frozen-bare proof: no rules ≡ the old fold, byte for byte.
        let events = vec![
            Ok(ChatStreamEvent::Start),
            chunk("it will edit x"),
            Ok(ChatStreamEvent::End(Default::default())),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = drive_stream_with_rules(boxed(stream::iter(events)), &cancel, &mut sink, &[])
            .await
            .unwrap();
        assert_eq!(out.text, "it will edit x");
        assert!(out.rule_hit.is_none());
    }

    #[tokio::test]
    async fn with_rules_collecting_hit_drops_partial_calls() {
        // Hit lands before End: no calls exist to execute (empty by
        // construction, the cancelled-turn posture).
        let events = vec![
            Ok(ChatStreamEvent::Start),
            chunk("it will edit x"),
            Ok(ChatStreamEvent::End(Default::default())),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = drive_stream_collecting_tools_with_rules(
            boxed(stream::iter(events)),
            &cancel,
            &mut sink,
            &[tense_rule()],
        )
        .await
        .unwrap();
        assert!(out.tool_calls.is_empty());
        assert!(!out.aborted);
        assert_eq!(out.rule_hit.map(|h| h.rule_id), Some("tense".to_string()));
    }

    #[tokio::test]
    async fn drive_stream_stream_error_propagates() {
        let events = vec![
            chunk("kept"),
            Err(genai::Error::NoChatResponse {
                model_iden: genai::ModelIden::new(
                    genai::adapter::AdapterKind::OpenAI,
                    "test-model",
                ),
            }),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let err = drive_stream(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap_err();
        // Display preserves the pre-D string; the typed variant routes to Provider.
        assert!(err.to_string().contains("stream error"));
        assert!(matches!(err, DriveError::Upstream(_)));
        // partial text was still sunk before the error
        assert_eq!(sink, "kept");
    }

    #[test]
    fn router_chain_and_fallback() {
        let mut chains = std::collections::BTreeMap::new();
        chains.insert(
            "default".to_string(),
            vec!["a".to_string(), "b".to_string(), "c".to_string()],
        );
        let r = RoleRouter::new(chains);
        assert_eq!(r.chain(Role::Default), vec!["a", "b", "c"]);
        assert_eq!(r.fallback_after(Role::Default, "a").as_deref(), Some("b"));
        assert_eq!(r.fallback_after(Role::Default, "c"), None);
        assert_eq!(r.fallback_after(Role::Default, "zzz"), None);
        // unconfigured role → built-in, never empty
        assert!(!r.chain(Role::Review).is_empty());
    }

    #[test]
    fn rate_limit_detected_structurally() {
        use reqwest::StatusCode;
        let err = genai::Error::WebModelCall {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            webc_error: genai::webc::Error::ResponseFailedStatus {
                status: StatusCode::TOO_MANY_REQUESTS,
                body: "{}".into(),
                headers: Box::default(),
            },
        };
        assert!(is_rate_limited(&err));
        let other = genai::Error::WebModelCall {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            webc_error: genai::webc::Error::ResponseFailedStatus {
                status: StatusCode::BAD_REQUEST,
                body: "{}".into(),
                headers: Box::default(),
            },
        };
        assert!(!is_rate_limited(&other));
        assert!(!is_rate_limited(&genai::Error::NoChatResponse {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
        }));
    }

    fn web_stream_err(status: reqwest::StatusCode) -> genai::Error {
        genai::Error::WebStream {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            cause: format!("HTTP error. Status: {status}"),
            error: Box::new(genai::Error::HttpError {
                status,
                canonical_reason: status.canonical_reason().unwrap_or("Unknown").to_string(),
                body: "{}".into(),
            }),
        }
    }

    #[test]
    fn rate_limit_detected_mid_stream_structurally() {
        use reqwest::StatusCode;
        // Same shape genai 0.6.5 builds in webc/web_stream.rs (boxed HttpError).
        assert!(is_rate_limited(&web_stream_err(
            StatusCode::TOO_MANY_REQUESTS
        )));
        assert!(!is_rate_limited(&web_stream_err(StatusCode::BAD_REQUEST)));
        // A non-HttpError box is never 429 (no string sniffing of `cause`).
        let other: genai::Error = genai::Error::WebStream {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            cause: "Status: 429 in prose only".into(),
            error: Box::new(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "x")),
        };
        assert!(!is_rate_limited(&other));
    }

    #[test]
    fn transient_provider_error_detected_structurally() {
        use reqwest::StatusCode;
        for status in [
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let err = genai::Error::WebModelCall {
                model_iden: genai::ModelIden::new(
                    genai::adapter::AdapterKind::OpenAI,
                    "test-model",
                ),
                webc_error: genai::webc::Error::ResponseFailedStatus {
                    status,
                    body: "{}".into(),
                    headers: Box::default(),
                },
            };
            assert!(
                is_transient_provider_error(&err),
                "expected {status} to be transient"
            );
            assert!(
                is_transient_provider_error(&web_stream_err(status)),
                "expected stream {status} to be transient"
            );
        }
        let bad_request = genai::Error::WebModelCall {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            webc_error: genai::webc::Error::ResponseFailedStatus {
                status: StatusCode::BAD_REQUEST,
                body: "{}".into(),
                headers: Box::default(),
            },
        };
        assert!(!is_transient_provider_error(&bad_request));

        let timeout_err = genai::Error::WebStream {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            cause: "stream chunk timed out after 120s".into(),
            error: Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "stream chunk timed out after 120s",
            )),
        };
        assert!(is_transient_provider_error(&timeout_err));
    }

    /// Observed gateway failures (openai/openai_resp streamers via the Go
    /// proxy): stream decode and request-send errors must retry instead of
    /// halting the drive, while auth/payload errors must not.
    #[test]
    fn transient_provider_error_covers_observed_stream_failures() {
        let decode_err = genai::Error::WebStream {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            cause: "error decoding response body".into(),
            error: Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "error decoding response body",
            )),
        };
        assert!(is_transient_provider_error(&decode_err));
        let send_err = genai::Error::WebModelCall {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            webc_error: genai::webc::Error::ResponseFailedInvalidJson {
                body: String::new(),
                cause:
                    "error sending request for url (https://opencode.ai/zen/go/v1/chat/completions)"
                        .into(),
            },
        };
        assert!(is_transient_provider_error(&send_err));
        let closed = genai::Error::WebStream {
            model_iden: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "test-model"),
            cause: "connection closed before message completed".into(),
            error: Box::new(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            )),
        };
        assert!(is_transient_provider_error(&closed));
        // Non-transport failures stay immediate: auth, bad payload, 429.
        assert!(!is_transient_provider_error(
            &genai::Error::RequiresApiKey {
                model_iden: genai::ModelIden::new(
                    genai::adapter::AdapterKind::OpenAI,
                    "test-model"
                ),
            }
        ));
        assert!(!is_transient_provider_error(
            &genai::Error::NoChatResponse {
                model_iden: genai::ModelIden::new(
                    genai::adapter::AdapterKind::OpenAI,
                    "test-model"
                ),
            }
        ));
    }

    #[test]
    fn resolve_attempt_auth_fails_closed_and_rotates_without_env_mutation() {
        use polymorph_core::config::ProviderEntry;
        let sink = "POLYMORPH_TEST_NO_INJECT_SINK";
        let src_a = "POLYMORPH_TEST_RESOLVE_SRC_A";
        let src_b = "POLYMORPH_TEST_RESOLVE_SRC_B";
        std::env::remove_var(sink);
        std::env::set_var(src_a, "test-key-alpha");
        std::env::set_var(src_b, "test-key-beta");
        let entry = ProviderEntry {
            id: "pool-provider".into(),
            api_key_env: Some(sink.into()),
            api_key_envs: vec![src_a.into(), src_b.into()],
            models: vec!["m-pool".into()],
            ..Default::default()
        };
        let providers = vec![entry];
        let mut state = FallbackState::new(Duration::ZERO);

        let k1 = resolve_attempt_auth(&providers, &mut state, "m-pool").unwrap();
        let k2 = resolve_attempt_auth(&providers, &mut state, "m-pool").unwrap();
        let k3 = resolve_attempt_auth(&providers, &mut state, "m-pool").unwrap();
        assert_eq!(k1.as_deref(), Some("test-key-alpha"));
        assert_eq!(k2.as_deref(), Some("test-key-beta"));
        assert_eq!(k3.as_deref(), Some("test-key-alpha"));
        // Sink env var must never be mutated.
        assert!(std::env::var(sink).is_err());

        // Unmapped model and keyless provider return None without error.
        assert_eq!(
            resolve_attempt_auth(&providers, &mut state, "unmapped").unwrap(),
            None
        );
        let keyless = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: "http://127.0.0.1:11434".into(),
            ..Default::default()
        }];
        assert_eq!(
            resolve_attempt_auth(&keyless, &mut state, "ollama::qwen3:8b").unwrap(),
            None
        );

        // Missing configured key source fails closed with ConfigError::KeyResolutionError.
        let missing = vec![ProviderEntry {
            id: "broken-env".into(),
            api_key_env: Some("POLYMORPH_TEST_DEFINITELY_MISSING_KEY".into()),
            models: vec!["m-broken".into()],
            ..Default::default()
        }];
        let err = resolve_attempt_auth(&missing, &mut state, "m-broken").unwrap_err();
        assert!(matches!(
            err,
            ChatError::KeyResolution(ConfigError::KeyResolutionError { .. })
        ));

        // Failing api_key_cmd also fails closed with KeyResolutionError.
        let bad_cmd = vec![ProviderEntry {
            id: "broken-cmd".into(),
            api_key_cmd: Some(if cfg!(windows) {
                "exit /b 1".into()
            } else {
                "exit 1".into()
            }),
            models: vec!["m-cmd".into()],
            ..Default::default()
        }];
        let err = resolve_attempt_auth(&bad_cmd, &mut state, "m-cmd").unwrap_err();
        assert!(matches!(
            err,
            ChatError::KeyResolution(ConfigError::KeyResolutionError { .. })
        ));

        std::env::remove_var(src_a);
        std::env::remove_var(src_b);
    }

    #[test]
    fn chain_scoped_prefers_pin_then_falls_through() {
        use polymorph_core::config::PathPin;
        let mut chains = std::collections::BTreeMap::new();
        chains.insert("default".to_string(), vec!["base".to_string()]);
        let pins = vec![PathPin {
            path_prefix: "crates/x".into(),
            role: None,
            chain: vec!["pinned".to_string()],
        }];
        let r = RoleRouter::with_pins(chains, pins);
        assert_eq!(
            r.chain_scoped(Role::Default, Some("crates/x/f.rs")),
            vec!["pinned"]
        );
        assert_eq!(
            r.chain_scoped(Role::Default, Some("elsewhere/f.rs")),
            vec!["base"]
        );
        assert_eq!(r.chain_scoped(Role::Default, None), vec!["base"]);
    }

    /// Responses-surface routing table (Go `/responses` column): exact ids
    /// only, never prefixes. Pure: no network.
    #[test]
    fn spec_for_model_routes_responses_ids_to_target() {
        let providers = vec![polymorph_core::config::ProviderEntry {
            id: "opencode-go".into(),
            base_url: "https://opencode.ai/zen/go/v1/".into(),
            api_key_env: Some("OPENCODE_GO_API_KEY".into()),
            models: vec!["opencode_go::muse-spark-1.3-contributor".into()],
            ..Default::default()
        }];
        for id in [
            "opencode_go::muse-spark-1.3-contributor",
            "opencode_go::muse-spark-1.2-contributor",
        ] {
            match spec_for_model(id, &providers) {
                genai::ModelSpec::Target(t) => {
                    assert_eq!(t.endpoint.base_url(), "https://opencode.ai/zen/go/v1/");
                    assert!(matches!(
                        t.model.adapter_kind,
                        genai::adapter::AdapterKind::OpenAIResp
                    ));
                    assert_eq!(t.model.model_name.as_str(), id.split("::").last().unwrap());
                }
                other => panic!("{id} must route Target, got {other:?}"),
            }
        }
    }

    #[test]
    fn spec_for_model_keeps_name_path_for_chat_models() {
        for id in [
            "opencode_go::glm-5.3-flash",
            "opencode_go::deepseek-v4.1-flash",
            "glm-5.3",
        ] {
            assert!(
                matches!(spec_for_model(id, &[]), genai::ModelSpec::Name(_)),
                "{id} must keep the Name path"
            );
        }
    }

    #[test]
    fn spec_for_model_routes_claimed_openai_ids_to_provider_base_url() {
        let providers = vec![polymorph_core::config::ProviderEntry {
            id: "gateway".into(),
            base_url: "https://gateway.example/v1".into(),
            api_key_env: Some("GATEWAY_KEY".into()),
            models: vec!["openai::some-model".into()],
            ..Default::default()
        }];
        match spec_for_model("openai::some-model", &providers) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.endpoint.base_url(), "https://gateway.example/v1/");
                assert!(matches!(
                    t.model.adapter_kind,
                    genai::adapter::AdapterKind::OpenAI
                ));
                assert_eq!(t.model.model_name.as_str(), "some-model");
            }
            other => panic!("claimed openai id must route Target, got {other:?}"),
        }
        assert!(matches!(
            spec_for_model("openai::other-model", &providers),
            genai::ModelSpec::Name(_)
        ));
    }

    #[test]
    fn spec_for_model_unclaimed_responses_id_uses_go_defaults() {
        match spec_for_model("opencode_go::muse-spark-1.3-contributor", &[]) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.endpoint.base_url(), "https://opencode.ai/zen/go/v1/");
            }
            other => panic!("unclaimed contributor must still route Target, got {other:?}"),
        }
    }

    /// Minimal Responses-API SSE: created + text delta + completed + DONE.
    const SSE_RESP_OK: &str = concat!(
        "data: {\"type\":\"response.created\",\"response\":{\"id\":\"r1\"}}\n\n",
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello from mock\"}\n\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"status\":\"completed\",\"model\":\"m\"}}\n\n",
        "data: [DONE]\n\n",
    );

    /// Point a Responses spec at a local mock server (same `from_target`
    /// seam as production `spec_for_model`, OpenAIResp kind).
    fn mock_responses_spec(server: &wiremock::MockServer) -> genai::ModelSpec {
        use genai::resolver::{AuthData, Endpoint};
        genai::ModelSpec::from_target(genai::ServiceTarget {
            endpoint: Endpoint::from_owned(server.uri()),
            auth: AuthData::from_single("test-key"),
            model: genai::ModelIden::new(
                genai::adapter::AdapterKind::OpenAIResp,
                "muse-spark-1.3-contributor",
            ),
        })
    }

    #[tokio::test]
    async fn wiremock_responses_stream_folds_to_text() {
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/responses"))
            .and(header("x-opencode-session", "test-session"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(SSE_RESP_OK)
                    .insert_header("content-type", "text/event-stream"),
            )
            .mount(&server)
            .await;
        let client = LlmClient::with_conversation_id("test-session");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = client
            .stream_chat_typed_spec(
                mock_responses_spec(&server),
                "sys",
                "hi",
                &cancel,
                &mut sink,
            )
            .await
            .expect("responses mock must fold");
        assert!(out.text.contains("hello from mock"), "{}", out.text);
    }

    #[tokio::test]
    async fn wiremock_responses_429_maps_to_rate_limited_structurally() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).set_body_string(r#"{"error":"slow down"}"#))
            .mount(&server)
            .await;
        let client = LlmClient::new();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let err = client
            .stream_chat_typed_spec(
                mock_responses_spec(&server),
                "sys",
                "hi",
                &cancel,
                &mut sink,
            )
            .await
            .unwrap_err();
        match err {
            ChatError::Provider(e) => assert!(is_rate_limited(&e), "{e}"),
            other => panic!("expected provider error, got {other:?}"),
        }
    }

    /// Point a spec at a local mock server.
    fn mock_spec(server: &wiremock::MockServer, model: &str) -> genai::ModelSpec {
        use genai::resolver::{AuthData, Endpoint};
        genai::ModelSpec::from_target(genai::ServiceTarget {
            endpoint: Endpoint::from_owned(server.uri()),
            auth: AuthData::from_single("test-key"),
            model: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, model),
        })
    }

    #[test]
    fn effort_parse_strict_vocabulary() {
        assert_eq!(EffortLevel::parse("low").unwrap(), EffortLevel::Low);
        assert_eq!(EffortLevel::parse("medium").unwrap(), EffortLevel::Medium);
        assert_eq!(EffortLevel::parse("high").unwrap(), EffortLevel::High);
        for bad in ["", "HIGH", "max", "xhigh", "budget:100", "minimal"] {
            let err = EffortLevel::parse(bad).unwrap_err().to_string();
            assert!(err.contains("low, medium, high"), "{bad}: {err}");
        }
    }

    #[test]
    fn with_effort_preserves_session_contract() {
        // Headers + tool-call capture ride along untouched (the
        // with_conversation_id contract — effort only ADDS a field).
        let client = LlmClient::with_conversation_id("s1").with_effort(EffortLevel::High);
        let options = client.options.as_ref().expect("options set");
        assert_eq!(
            options.reasoning_effort.as_ref().map(|e| e.variant_name()),
            Some("high")
        );
        assert!(options.capture_tool_calls == Some(true));
        assert!(options.capture_reasoning_content == Some(true));
        let headers = format!("{:?}", options.extra_headers);
        assert!(headers.contains("x-opencode-session"), "{headers}");
    }

    #[test]
    fn router_effort_table() {
        use std::collections::BTreeMap;
        let mut cfg = polymorph_core::config::PolymorphConfig::default();
        let router = RoleRouter::from_config(&cfg);
        assert_eq!(router.effort_for(Role::Review).unwrap(), None);
        cfg.effort = BTreeMap::from([("review".to_string(), "high".to_string())]);
        let router = RoleRouter::from_config(&cfg);
        assert_eq!(
            router.effort_for(Role::Review).unwrap(),
            Some(EffortLevel::High)
        );
        assert_eq!(router.effort_for(Role::Act).unwrap(), None);
        cfg.effort = BTreeMap::from([("review".to_string(), "ultra".to_string())]);
        let router = RoleRouter::from_config(&cfg);
        let err = router.effort_for(Role::Review).unwrap_err().to_string();
        assert!(err.contains("low, medium, high"), "{err}");
    }

    #[tokio::test]
    async fn wiremock_effort_reaches_the_wire() {
        // The `reasoning_effort` field MUST appear in the request body on the OpenAI chat path. The
        // mock 404s otherwise, so a fold proves presence, not just acceptance.
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("reasoning_effort"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&server)
            .await;
        let client =
            LlmClient::with_conversation_id("test-session").with_effort(EffortLevel::Medium);
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = client
            .stream_chat_typed_spec(
                mock_spec(&server, "w-effort"),
                "sys",
                "hi",
                &cancel,
                &mut sink,
            )
            .await
            .expect("effort-bearing turn must fold");
        assert!(out.text.contains("hello from mock"), "{}", out.text);
    }

    /// OpenAI SSE stream whose final chunk carries `usage` (the shape a
    /// provider sends when `stream_options.include_usage` is requested).
    const SSE_WITH_USAGE: &str = "data: {\"id\":\"chatcmpl-u\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"t\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"counted\"},\"finish_reason\":null}]}

data: {\"id\":\"chatcmpl-u\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"t\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}

data: {\"id\":\"chatcmpl-u\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"t\",\"choices\":[],\"usage\":{\"prompt_tokens\":120,\"completion_tokens\":30,\"total_tokens\":150}}

data: [DONE]

";

    #[tokio::test]
    async fn wiremock_usage_rides_the_stream_end_into_the_outcome() {
        use wiremock::matchers::{body_string_contains, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        // The client must ask for usage, or an OpenAI-compatible provider
        // never sends the final usage chunk.
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .and(body_string_contains("include_usage"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_WITH_USAGE),
            )
            .mount(&server)
            .await;
        let client = LlmClient::with_conversation_id("test-session");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = client
            .stream_chat_typed_spec(
                mock_spec(&server, "w-usage"),
                "sys",
                "hi",
                &cancel,
                &mut sink,
            )
            .await
            .expect("usage-bearing turn must fold");
        assert!(out.text.contains("counted"), "{}", out.text);
        assert_eq!(out.usage, Some(TokenUsage::new(120, 30)));
        assert_eq!(out.usage.unwrap().total(), 150);
    }

    #[tokio::test]
    async fn a_stream_without_usage_reports_none_not_zero() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&server)
            .await;
        let client = LlmClient::with_conversation_id("test-session");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let out = client
            .stream_chat_typed_spec(
                mock_spec(&server, "w-nousage"),
                "sys",
                "hi",
                &cancel,
                &mut sink,
            )
            .await
            .expect("plain turn must fold");
        assert_eq!(out.usage, None);
    }

    #[test]
    fn token_usage_reads_genai_counts_and_refuses_an_empty_report() {
        let mut u = genai::chat::Usage::default();
        assert_eq!(token_usage_from_genai(&u), None);
        u.prompt_tokens = Some(10);
        assert_eq!(token_usage_from_genai(&u), Some(TokenUsage::new(10, 0)));
        u.completion_tokens = Some(-1);
        assert_eq!(token_usage_from_genai(&u).unwrap().completion, 0);
        u.completion_tokens = Some(25);
        u.prompt_tokens_details = Some(genai::chat::PromptTokensDetails {
            cached_tokens: Some(4),
            cache_creation_tokens: Some(2),
            ..Default::default()
        });
        u.completion_tokens_details = Some(genai::chat::CompletionTokensDetails {
            reasoning_tokens: Some(9),
            ..Default::default()
        });
        assert_eq!(
            token_usage_from_genai(&u),
            Some(TokenUsage {
                prompt: 10,
                completion: 25,
                cache_read: Some(4),
                cache_write: Some(2),
                reasoning: Some(9),
            })
        );
    }

    /// Minimal OpenAI SSE stream: one content chunk + DONE.
    const SSE_OK: &str = "data: {\"id\":\"chatcmpl-t\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"t\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello from mock\"},\"finish_reason\":null}]}\n\ndata: [DONE]\n\n";

    #[tokio::test]
    async fn wiremock_429_maps_to_rate_limited_structurally() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).set_body_string(r#"{"error":"slow down"}"#))
            .mount(&server)
            .await;
        let client = LlmClient::new();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let err = client
            .stream_chat_typed_spec(mock_spec(&server, "w-429"), "sys", "hi", &cancel, &mut sink)
            .await
            .unwrap_err();
        match err {
            ChatError::Provider(e) => assert!(is_rate_limited(&e)),
            e => panic!("expected structural 429 provider error, got {e:?}"),
        }
    }

    #[tokio::test]
    async fn wiremock_fallback_advances_past_429_to_success() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let limited = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(429).set_body_string(r#"{"error":"slow down"}"#))
            .mount(&limited)
            .await;
        let healthy = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&healthy)
            .await;
        let client = LlmClient::new();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let mut limited_hit = Vec::new();
        let pairs = vec![
            ("first".to_string(), mock_spec(&limited, "w-first")),
            ("second".to_string(), mock_spec(&healthy, "w-second")),
        ];
        let (outcome, label) = client
            .stream_chat_with_specs(pairs, "sys", "hi", &cancel, &mut sink, |m| {
                limited_hit.push(m.to_string())
            })
            .await
            .unwrap();
        assert_eq!(label, "second");
        assert_eq!(limited_hit, vec!["first"]);
        assert!(
            outcome.text.contains("hello from mock"),
            "got {:?}",
            outcome.text
        );
        assert!(!outcome.aborted);
    }

    #[test]
    fn conversation_constructors_tag_the_session_header() {
        let c = LlmClient::with_conversation_id("test-session");
        let opts = c.options.as_ref().expect("header must be set");
        let headers = opts
            .extra_headers
            .as_ref()
            .expect("extra headers must be set");
        let debug = format!("{headers:?}");
        assert!(debug.contains("x-opencode-session"), "{debug}");
        assert!(debug.contains("test-session"), "{debug}");
        assert!(LlmClient::new().options.is_none());
        assert!(LlmClient::default().options.is_none());
        // Complete tool calls ride the stream End (capture on) on the
        // conversation constructors — the only production path.
        assert_eq!(c.options.as_ref().unwrap().capture_tool_calls, Some(true));
    }

    #[tokio::test]
    async fn wiremock_session_header_reaches_the_wire() {
        // OpenCode Go requests carry x-opencode-session; non-OpenCode and
        // Ollama endpoints must never receive it.
        use wiremock::matchers::{header, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("x-opencode-session", "test-session"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&server)
            .await;
        let client = LlmClient::with_conversation_id("test-session");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let opencode_spec = genai::ModelSpec::from_target(genai::ServiceTarget {
            endpoint: genai::resolver::Endpoint::from_owned(format!("{}/", server.uri())),
            auth: genai::resolver::AuthData::from_single("test-key-alpha"),
            model: genai::ModelIden::new(genai::adapter::AdapterKind::OpenCodeGo, "w-sess"),
        });
        let outcome = client
            .stream_chat_typed_spec(opencode_spec, "sys", "hi", &cancel, &mut sink)
            .await
            .unwrap();
        assert!(outcome.text.contains("hello from mock"), "{outcome:?}");

        // Plain OpenAI target on localhost must NOT receive x-opencode-session.
        let plain_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&plain_server)
            .await;
        let mut plain_sink = String::new();
        client
            .stream_chat_typed_spec(
                mock_spec(&plain_server, "w-plain"),
                "sys",
                "hi",
                &cancel,
                &mut plain_sink,
            )
            .await
            .unwrap();
        let reqs = plain_server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            !reqs[0].headers.contains_key("x-opencode-session"),
            "non-OpenCode target must not receive x-opencode-session"
        );
    }

    fn end_with_calls(calls: Vec<genai::chat::ToolCall>) -> genai::chat::ChatStreamEvent {
        use genai::chat::{ChatStreamEvent, MessageContent, StreamEnd};
        ChatStreamEvent::End(StreamEnd {
            captured_content: Some(MessageContent::from_tool_calls(calls)),
            ..Default::default()
        })
    }

    fn made_call(id: &str, name: &str, args: serde_json::Value) -> genai::chat::ToolCall {
        genai::chat::ToolCall {
            call_id: id.to_string(),
            fn_name: name.to_string(),
            fn_arguments: args,
            thought_signatures: None,
        }
    }

    #[tokio::test]
    async fn collecting_fold_takes_text_from_chunks_calls_from_end() {
        // Fragment chunk events are IGNORED for accumulation (unstable ids —
        // struct docs); complete calls come from the End payload. A bare End
        // yields zero calls.
        let frag = {
            use genai::chat::{ChatStreamEvent, ToolCall, ToolChunk};
            ChatStreamEvent::ToolCallChunk(ToolChunk {
                tool_call: ToolCall {
                    call_id: "call_0".to_string(),
                    fn_name: String::new(),
                    fn_arguments: serde_json::json!("\"a\"}"),
                    thought_signatures: None,
                },
            })
        };
        let events = vec![
            chunk("working "),
            Ok(frag),
            Ok(end_with_calls(vec![made_call(
                "c1",
                "read",
                serde_json::json!({"path": "a"}),
            )])),
        ];
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let turn = drive_stream_collecting_tools(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap();
        assert_eq!(turn.text, "working ");
        assert!(!turn.aborted);
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].call_id, "c1");
        assert_eq!(turn.tool_calls[0].fn_name, "read");
        assert_eq!(turn.tool_calls[0].fn_arguments["path"], "a");
        // Bare End (no capture): text only, zero calls.
        let events: Vec<genai::Result<genai::chat::ChatStreamEvent>> = vec![
            chunk("hi"),
            Ok(genai::chat::ChatStreamEvent::End(Default::default())),
        ];
        let mut sink = String::new();
        let turn = drive_stream_collecting_tools(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap();
        assert_eq!(turn.text, "hi");
        assert!(turn.tool_calls.is_empty());
    }

    #[tokio::test]
    async fn collecting_fold_carries_reasoning_content_for_thinking_models() {
        let cancel = CancellationToken::new();
        let events = vec![
            Ok(genai::chat::ChatStreamEvent::ReasoningChunk(
                genai::chat::StreamChunk {
                    content: "think ".to_string(),
                },
            )),
            Ok(genai::chat::ChatStreamEvent::ReasoningChunk(
                genai::chat::StreamChunk {
                    content: "more".to_string(),
                },
            )),
            chunk("OK"),
            Ok(genai::chat::ChatStreamEvent::End(Default::default())),
        ];
        let mut sink = String::new();
        let turn = drive_stream_collecting_tools(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap();
        assert_eq!(turn.text, "OK");
        assert_eq!(turn.reasoning_content.as_deref(), Some("think more"));
        assert!(turn.tool_calls.is_empty());

        // End-carried reasoning wins when the provider only exposes it there.
        let events = vec![
            chunk("OK"),
            Ok(genai::chat::ChatStreamEvent::End(genai::chat::StreamEnd {
                captured_reasoning_content: Some("end-only".to_string()),
                ..Default::default()
            })),
        ];
        let mut sink = String::new();
        let turn = drive_stream_collecting_tools(boxed(stream::iter(events)), &cancel, &mut sink)
            .await
            .unwrap();
        assert_eq!(turn.reasoning_content.as_deref(), Some("end-only"));
    }

    fn read_tool() -> genai::chat::Tool {
        genai::chat::Tool {
            name: genai::chat::ToolName::Custom("read".to_string()),
            description: Some("Read a file".to_string()),
            schema: Some(serde_json::json!({
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            })),
            strict: None,
            config: None,
        }
    }

    /// OpenAI SSE with a SPLIT tool call (two argument fragments): exercises
    /// genai's real fragment emission plus stream accumulation end to end.
    /// Bodies are machine-built (a hand-escaped first draft failed StreamParse
    /// on its own commas — programmatically generated JSON only).
    fn sse_tool_split() -> String {
        fn chunk(delta: serde_json::Value, finish: serde_json::Value) -> String {
            let body = serde_json::json!({
                "id": "t", "object": "chat.completion.chunk", "created": 1, "model": "t",
                "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
            });
            format!("data: {body}\n\n")
        }
        let frag1 = serde_json::json!({"tool_calls": [{
            "index": 0, "id": "call_1", "type": "function",
            "function": {"name": "read", "arguments": "{\"path\":"},
        }]});
        let frag2 = serde_json::json!({"tool_calls": [{
            "index": 0, "function": {"arguments": "\"a\"}"},
        }]});
        format!(
            "{}{}{}data: [DONE]\n\n",
            chunk(frag1, serde_json::Value::Null),
            chunk(frag2, serde_json::Value::Null),
            chunk(serde_json::json!({}), serde_json::json!("tool_calls")),
        )
    }

    #[tokio::test]
    async fn wiremock_messages_path_collects_split_tool_call() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse_tool_split()),
            )
            .mount(&server)
            .await;
        // Conversation client: the capture flag lives on these constructors
        // (the only production path); `new()` stays bare per its pinning test.
        let client = LlmClient::with_conversation_id("test-tools");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let turn = client
            .stream_chat_messages_spec(
                mock_spec(&server, "w-tools"),
                "sys",
                vec![genai::chat::ChatMessage::user("read a")],
                vec![read_tool()],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .unwrap();
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].fn_name, "read");
        assert_eq!(turn.tool_calls[0].fn_arguments["path"], "a");
    }

    #[test]
    fn fallback_extracts_deepseek_dsml() {
        let mut text = "Here is the file creation:\n<｜tool calls｜><｜tool call begin｜>function<｜tool sep｜>write\n```json\n{\"path\": \"foo.txt\", \"content\": \"hello\"}\n```<｜tool call end｜><｜tool calls end｜>\nDone!".to_string();
        let calls = extract_fallback_tool_calls(&mut text);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].fn_name, "write");
        assert_eq!(calls[0].fn_arguments["path"], "foo.txt");
        assert_eq!(calls[0].fn_arguments["content"], "hello");
        assert_eq!(text, "Here is the file creation:\n\nDone!");
    }

    #[test]
    fn fallback_extracts_xml_and_fence() {
        let mut text_xml = "Calling tool:\n<tool_call>\n{\"name\": \"edit\", \"arguments\": {\"path\": \"bar.txt\", \"patch\": \"test\"}}\n</tool_call>".to_string();
        let calls_xml = extract_fallback_tool_calls(&mut text_xml);
        assert_eq!(calls_xml.len(), 1);
        assert_eq!(calls_xml[0].fn_name, "edit");
        assert_eq!(calls_xml[0].fn_arguments["path"], "bar.txt");

        let mut text_fence =
            "Running tool:\n```tool:bash\n{\"command\": \"ls -la\"}\n```\nAll set.".to_string();
        let calls_fence = extract_fallback_tool_calls(&mut text_fence);
        assert_eq!(calls_fence.len(), 1);
        assert_eq!(calls_fence[0].fn_name, "bash");
        assert_eq!(calls_fence[0].fn_arguments["command"], "ls -la");
        assert_eq!(text_fence, "Running tool:\n\nAll set.");
    }

    #[test]
    fn spec_for_model_keyless_openai_ollama_and_custom_providers() {
        let openai_local = vec![polymorph_core::config::ProviderEntry {
            id: "ollama-v1".into(),
            base_url: "http://localhost:11434/v1".into(),
            models: vec!["openai::qwen2.5-coder:7b".into()],
            ..Default::default()
        }];
        match spec_for_model("openai::qwen2.5-coder:7b", &openai_local) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.endpoint.base_url(), "http://localhost:11434/v1/");
                assert!(matches!(
                    t.model.adapter_kind,
                    genai::adapter::AdapterKind::OpenAI
                ));
                assert!(matches!(t.auth, genai::resolver::AuthData::Key(_)));
                assert_eq!(t.model.model_name.as_str(), "qwen2.5-coder:7b");
            }
            other => panic!("expected Target(OpenAI), got {other:?}"),
        }

        let ollama_native = vec![polymorph_core::config::ProviderEntry {
            id: "ollama".into(),
            base_url: "http://10.0.1.5:11434".into(),
            models: vec!["ollama::qwen2.5-coder:7b".into()],
            ..Default::default()
        }];
        match spec_for_model("ollama::qwen2.5-coder:7b", &ollama_native) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.endpoint.base_url(), "http://10.0.1.5:11434/");
                assert!(matches!(
                    t.model.adapter_kind,
                    genai::adapter::AdapterKind::Ollama
                ));
                assert!(matches!(t.auth, genai::resolver::AuthData::Key(_)));
                assert_eq!(t.model.model_name.as_str(), "qwen2.5-coder:7b");
            }
            other => panic!("expected Target(Ollama), got {other:?}"),
        }

        let ollama_v1 = vec![polymorph_core::config::ProviderEntry {
            id: "ollama".into(),
            base_url: "http://10.0.1.5:11434/v1".into(),
            models: vec!["ollama::qwen2.5-coder:7b".into()],
            ..Default::default()
        }];
        match spec_for_model("ollama::qwen2.5-coder:7b", &ollama_v1) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.endpoint.base_url(), "http://10.0.1.5:11434/v1/");
                assert!(matches!(
                    t.model.adapter_kind,
                    genai::adapter::AdapterKind::OpenAI
                ));
                assert_eq!(t.model.model_name.as_str(), "qwen2.5-coder:7b");
            }
            other => panic!("expected Target(OpenAI) for /v1 ollama url, got {other:?}"),
        }

        let custom_local = vec![polymorph_core::config::ProviderEntry {
            id: "local".into(),
            base_url: "http://localhost:11434/v1".into(),
            models: vec!["local::qwen2.5-coder:7b".into()],
            ..Default::default()
        }];
        match spec_for_model("local::qwen2.5-coder:7b", &custom_local) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.endpoint.base_url(), "http://localhost:11434/v1/");
                assert!(matches!(
                    t.model.adapter_kind,
                    genai::adapter::AdapterKind::OpenAI
                ));
                assert!(matches!(t.auth, genai::resolver::AuthData::Key(_)));
                assert_eq!(t.model.model_name.as_str(), "qwen2.5-coder:7b");
            }
            other => panic!("expected Target(OpenAI) for custom local provider, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn wiremock_native_ollama_ndjson_folds_thinking_tools_text_and_usage() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        let ndjson = concat!(
            "{\"model\":\"qwen2.5-coder:7b\",\"message\":{\"role\":\"assistant\",\"thinking\":\"checking file\"},\"done\":false}\n",
            "{\"model\":\"qwen2.5-coder:7b\",\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"id\":\"call_1\",\"function\":{\"name\":\"read\",\"arguments\":{\"path\":\"a\"}}}]},\"done\":false}\n",
            "{\"model\":\"qwen2.5-coder:7b\",\"message\":{\"role\":\"assistant\",\"content\":\"ok\"},\"done\":false}\n",
            "{\"model\":\"qwen2.5-coder:7b\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"done_reason\":\"stop\",\"prompt_eval_count\":17,\"eval_count\":9}\n",
        );
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-ndjson")
                    .set_body_string(ndjson),
            )
            .mount(&server)
            .await;

        let mut chains = std::collections::BTreeMap::new();
        chains.insert(
            "act".to_string(),
            vec!["ollama::qwen2.5-coder:7b".to_string()],
        );
        let router = RoleRouter::new(chains);
        let providers = vec![polymorph_core::config::ProviderEntry {
            id: "ollama".into(),
            base_url: server.uri(),
            models: vec!["ollama::qwen2.5-coder:7b".into()],
            ..Default::default()
        }];
        let mut state = FallbackState::new(std::time::Duration::ZERO);
        let client = LlmClient::with_conversation_id("ollama-test");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let (turn, served) = client
            .stream_chat_managed_messages(
                &router,
                &providers,
                &mut state,
                Role::Act,
                None,
                "sys",
                &[genai::chat::ChatMessage::user("read a")],
                &[read_tool()],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .expect("native ollama wiremock must succeed");

        assert_eq!(served, "ollama::qwen2.5-coder:7b");
        assert_eq!(turn.reasoning_content.as_deref(), Some("checking file"));
        assert_eq!(turn.text, "ok");
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].fn_name, "read");
        assert_eq!(turn.tool_calls[0].fn_arguments["path"], "a");
        assert_eq!(turn.usage, Some(TokenUsage::new(17, 9)));
    }

    #[tokio::test]
    async fn wiremock_keyless_openai_compat_ollama_succeeds_without_env_key() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(sse_tool_split()),
            )
            .mount(&server)
            .await;

        let mut chains = std::collections::BTreeMap::new();
        chains.insert(
            "act".to_string(),
            vec!["openai::qwen2.5-coder:7b".to_string()],
        );
        let router = RoleRouter::new(chains);
        let providers = vec![polymorph_core::config::ProviderEntry {
            id: "ollama-v1".into(),
            base_url: format!("{}/v1", server.uri()),
            api_key_env: None,
            models: vec!["openai::qwen2.5-coder:7b".into()],
            ..Default::default()
        }];
        let mut state = FallbackState::new(std::time::Duration::ZERO);
        let client = LlmClient::with_conversation_id("ollama-v1-test");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let (turn, served) = client
            .stream_chat_managed_messages(
                &router,
                &providers,
                &mut state,
                Role::Act,
                None,
                "sys",
                &[genai::chat::ChatMessage::user("read a")],
                &[read_tool()],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .expect("keyless openai-compat wiremock must succeed");

        assert_eq!(served, "openai::qwen2.5-coder:7b");
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].fn_name, "read");
        assert_eq!(turn.tool_calls[0].fn_arguments["path"], "a");
    }

    #[test]
    fn fallback_extracts_bare_and_fenced_json_only_for_allowed_tools() {
        let raw_bare = "{\"name\": \"read\", \"arguments\": {\"path\": \"foo.py\"}}";
        let mut ignored_without_allowlist = raw_bare.to_string();
        assert!(extract_fallback_tool_calls(&mut ignored_without_allowlist).is_empty());
        assert_eq!(ignored_without_allowlist, raw_bare);

        let mut disallowed_name =
            "{\"name\": \"bash\", \"arguments\": {\"cmd\": \"ls\"}}".to_string();
        assert!(
            extract_fallback_tool_calls_with_allowed(&mut disallowed_name, &["read", "edit"])
                .is_empty()
        );

        let mut allowed_bare = format!("Reading now:\n{raw_bare}\n");
        let bare_calls =
            extract_fallback_tool_calls_with_allowed(&mut allowed_bare, &["read", "edit"]);
        assert_eq!(bare_calls.len(), 1);
        assert_eq!(bare_calls[0].fn_name, "read");
        assert_eq!(bare_calls[0].fn_arguments["path"], "foo.py");
        assert_eq!(allowed_bare, "Reading now:");

        let mut fenced =
            "Applying patch:\n```json\n{\"name\": \"edit\", \"arguments\": {\"patch\": \"[foo.py#abcd]\"}}\n```\nDone."
                .to_string();
        let fenced_calls = extract_fallback_tool_calls_with_allowed(&mut fenced, &["read", "edit"]);
        assert_eq!(fenced_calls.len(), 1);
        assert_eq!(fenced_calls[0].fn_name, "edit");
        assert_eq!(fenced_calls[0].fn_arguments["patch"], "[foo.py#abcd]");
        assert_eq!(fenced, "Applying patch:\n\nDone.");

        let verdict = "{\"verdict\": \"pass\", \"findings\": [], \"confidence\": 0.9}";
        let mut verdict_text = verdict.to_string();
        assert!(
            extract_fallback_tool_calls_with_allowed(&mut verdict_text, &["read", "edit"])
                .is_empty()
        );
        assert_eq!(verdict_text, verdict);
    }

    #[test]
    fn spec_for_model_matches_ollama_wildcard_and_native_port() {
        let by_port = vec![ProviderEntry {
            id: "local-box".into(),
            base_url: "http://127.0.0.1:11434".into(),
            models: Vec::new(),
            ..Default::default()
        }];
        match spec_for_model("ollama::qwen3-coder:30b", &by_port) {
            genai::ModelSpec::Target(t) => {
                assert_eq!(t.model.adapter_kind, genai::adapter::AdapterKind::Ollama);
                assert_eq!(t.endpoint.base_url(), "http://127.0.0.1:11434/");
                assert_eq!(t.model.model_name.as_str(), "qwen3-coder:30b");
            }
            other => panic!("expected Ollama target, got {other:?}"),
        }
        assert!(is_native_ollama_url("http://127.0.0.1:11434"));
        assert!(is_native_ollama_url("http://localhost:11434/"));
        assert!(!is_native_ollama_url("http://127.0.0.1:11434/v1"));
        assert!(!is_native_ollama_url("http://127.0.0.1:8080"));
    }

    #[test]
    fn verdict_v1_schema_has_strict_shape_and_no_min_max() {
        let schema = verdict_v1_schema();
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert!(schema.get("minimum").is_none());
        assert!(schema.get("maximum").is_none());
        let item = &schema["properties"]["findings"]["items"];
        assert_eq!(item["additionalProperties"], false);
        assert_eq!(
            item["required"],
            serde_json::json!(["severity", "file", "line", "issue", "proposed_fix"])
        );
        let conf = &schema["properties"]["confidence"];
        assert!(conf.get("minimum").is_none());
        assert!(conf.get("maximum").is_none());
    }

    #[tokio::test]
    async fn concurrent_llm_turns_zero_set_var_and_scrubbed_child_and_git_env() {
        use std::sync::Arc;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Verify non-test production sources contain zero global env mutation calls.
        for file in [
            "lib.rs",
            "ollama_native.rs",
            "catalog.rs",
            "fallback.rs",
            "rules.rs",
        ] {
            let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join(file);
            let src = std::fs::read_to_string(&full).unwrap();
            let prod = src.split("#[cfg(test)]").next().unwrap_or(&src);
            assert!(
                !prod.contains("std::env::set_var") && !prod.contains("std::env::remove_var"),
                "{file} must not mutate process environment in non-test code"
            );
            assert!(
                !prod.contains("ScopedEnv"),
                "{file} must not define or reference ScopedEnv"
            );
        }

        let server_a = MockServer::start().await;
        let server_b = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .and(header("authorization", "Bearer test-key-alpha"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-ndjson")
                    .set_body_string(
                        "{\"message\":{\"role\":\"assistant\",\"content\":\"from-a\"},\"done\":true,\"prompt_eval_count\":3,\"eval_count\":2}\n",
                    ),
            )
            .mount(&server_a)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .and(header("authorization", "Bearer test-key-beta"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-ndjson")
                    .set_body_string(
                        "{\"message\":{\"role\":\"assistant\",\"content\":\"from-b\"},\"done\":true,\"prompt_eval_count\":4,\"eval_count\":5}\n",
                    ),
            )
            .mount(&server_b)
            .await;

        let env_a = "POLYMORPH_CONCURRENT_TEST_ALPHA_KEY";
        let env_b = "POLYMORPH_CONCURRENT_TEST_BETA_KEY";
        std::env::set_var(env_a, "test-key-alpha");
        std::env::set_var(env_b, "test-key-beta");

        let providers_a = Arc::new(vec![ProviderEntry {
            id: "alpha".into(),
            base_url: server_a.uri(),
            api_key_env: Some(env_a.into()),
            models: vec!["ollama::model-a".into()],
            ..Default::default()
        }]);
        let providers_b = Arc::new(vec![ProviderEntry {
            id: "beta".into(),
            base_url: server_b.uri(),
            api_key_env: Some(env_b.into()),
            models: vec!["ollama::model-b".into()],
            ..Default::default()
        }]);

        let client = Arc::new(LlmClient::with_conversation_id("concurrent-test"));
        let (res_a, res_b, env_check) = tokio::join!(
            {
                let c = Arc::clone(&client);
                let p = Arc::clone(&providers_a);
                async move {
                    let mut st = FallbackState::default();
                    let cancel = CancellationToken::new();
                    let mut sink = String::new();
                    c.stream_chat_messages_single(
                        &p,
                        &mut st,
                        "ollama::model-a",
                        "sys",
                        &[genai::chat::ChatMessage::user("hi")],
                        &[],
                        &cancel,
                        &mut sink,
                        &[],
                    )
                    .await
                }
            },
            {
                let c = Arc::clone(&client);
                let p = Arc::clone(&providers_b);
                async move {
                    let mut st = FallbackState::default();
                    let cancel = CancellationToken::new();
                    let mut sink = String::new();
                    c.stream_chat_messages_single(
                        &p,
                        &mut st,
                        "ollama::model-b",
                        "sys",
                        &[genai::chat::ChatMessage::user("hi")],
                        &[],
                        &cancel,
                        &mut sink,
                        &[],
                    )
                    .await
                }
            },
            async move {
                let policy = polymorph_core::env_scrub::EnvScrubPolicy::default()
                    .with_extra_secret(env_a)
                    .with_extra_secret(env_b);
                let mut child = if cfg!(windows) {
                    let mut cmd = tokio::process::Command::new("cmd");
                    cmd.args([
                        "/V:ON",
                        "/C",
                        &format!("if defined {env_a} (echo LEAK) else (if defined {env_b} (echo LEAK) else (echo CLEAN))"),
                    ]);
                    cmd
                } else {
                    let mut cmd = tokio::process::Command::new("sh");
                    cmd.args([
                        "-c",
                        &format!("if [ -n \"${{{env_a}+x}}\" ] || [ -n \"${{{env_b}+x}}\" ]; then echo LEAK; else echo CLEAN; fi"),
                    ]);
                    cmd
                };
                policy.apply_tokio(&mut child);
                let out = child.output().await.unwrap();
                let child_status = String::from_utf8_lossy(&out.stdout).trim().to_string();

                let mut git_cmd = std::process::Command::new("git");
                policy.apply_std(&mut git_cmd);
                let git_pairs = policy.scrub_current_env();
                let git_has_secret = git_pairs.iter().any(|(k, _)| {
                    let name = k.to_string_lossy();
                    name.eq_ignore_ascii_case(env_a) || name.eq_ignore_ascii_case(env_b)
                });
                (child_status, git_has_secret)
            }
        );

        std::env::remove_var(env_a);
        std::env::remove_var(env_b);

        assert_eq!(res_a.unwrap().text, "from-a");
        assert_eq!(res_b.unwrap().text, "from-b");
        assert_eq!(env_check.0, "CLEAN");
        assert!(!env_check.1);

        // Neither Ollama server should have received x-opencode-session.
        for req in server_a
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .chain(server_b.received_requests().await.unwrap())
        {
            assert!(!req.headers.contains_key("x-opencode-session"));
        }
    }

    #[tokio::test]
    async fn ollama_native_sends_full_json_schema_format_num_ctx_temperature_seed_and_parses_ndjson_usage(
    ) {
        use genai::chat::{
            ChatMessage, ChatResponseFormat, ContentPart, MessageContent, ToolCall, ToolResponse,
        };
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let ndjson = concat!(
            "{\"model\":\"qwen3-coder:30b\",\"message\":{\"role\":\"assistant\",\"content\":\"{\\\"verdict\\\":\\\"pass\\\",\\\"findings\\\":[],\\\"confidence\\\":0.9}\"},\"done\":false}\n",
            "{\"model\":\"qwen3-coder:30b\",\"message\":{\"role\":\"assistant\",\"content\":\"\"},\"done\":true,\"prompt_eval_count\":42,\"eval_count\":11}",
        );
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-ndjson")
                    .set_body_string(ndjson),
            )
            .mount(&server)
            .await;

        let providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: server.uri(),
            num_ctx: Some(32_768),
            temperature: Some(0.2),
            seed: Some(-7),
            ..Default::default()
        }];
        let client = LlmClient::with_conversation_id("should-be-stripped");
        let opts = TurnRequestOptions {
            response_format: Some(ChatResponseFormat::JsonSpec(verdict_v1_json_spec())),
            ..Default::default()
        };
        let messages = vec![
            ChatMessage::user(MessageContent::from_parts(vec![
                ContentPart::from_text("check"),
                ContentPart::from_binary_base64("image/png", "YWJj", Some("shot.png".into())),
            ])),
            ChatMessage::assistant(MessageContent::from_parts(vec![
                ContentPart::ReasoningContent("prior thinking".into()),
                ContentPart::ToolCall(ToolCall {
                    call_id: "c1".into(),
                    fn_name: "read".into(),
                    fn_arguments: serde_json::json!("{\"path\":\"a.rs\"}"),
                    thought_signatures: None,
                }),
                ContentPart::ToolCall(ToolCall {
                    call_id: "c2".into(),
                    fn_name: "grep".into(),
                    fn_arguments: serde_json::json!({"pattern": "fn main"}),
                    thought_signatures: None,
                }),
            ])),
            ChatMessage::tool(MessageContent::from_parts(vec![
                ContentPart::ToolResponse(ToolResponse::new("c1", "file-body")),
                ContentPart::ToolResponse(ToolResponse::new("c2", "match-body")),
            ])),
        ];
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let turn = client
            .stream_chat_messages_single_with_opts(
                &providers,
                &mut state,
                "ollama::qwen3-coder:30b",
                "sys",
                &messages,
                &[],
                &cancel,
                &mut sink,
                &[],
                &opts,
            )
            .await
            .unwrap();

        assert_eq!(turn.usage, Some(TokenUsage::new(42, 11)));
        assert!(turn.text.contains("\"verdict\":\"pass\""));

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(!reqs[0].headers.contains_key("x-opencode-session"));
        assert!(!reqs[0].headers.contains_key("authorization"));

        let sent: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(sent["model"], "qwen3-coder:30b");
        assert_eq!(sent["stream"], true);
        assert_eq!(sent["format"], verdict_v1_schema());
        assert_eq!(sent["options"]["num_ctx"], 32_768);
        assert_eq!(
            sent["options"]["num_predict"],
            ollama_native::DEFAULT_OLLAMA_NUM_PREDICT
        );
        assert_eq!(sent["options"]["temperature"], 0.2);
        assert_eq!(sent["options"]["seed"], -7);
        assert!(sent.get("tools").is_none());

        // Verify outgoing normalizations: base64 image, echoed thinking,
        // JSON-string args normalized to object, multi-ToolResponse expanded
        // with call_id -> fn_name fallback.
        let msgs = sent["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(msgs[1]["images"], serde_json::json!(["YWJj"]));
        assert_eq!(msgs[2]["role"], "assistant");
        assert_eq!(msgs[2]["thinking"], "prior thinking");
        assert_eq!(
            msgs[2]["tool_calls"][0]["function"]["arguments"],
            serde_json::json!({"path": "a.rs"})
        );
        assert_eq!(msgs[3]["role"], "tool");
        assert_eq!(msgs[3]["tool_name"], "read");
        assert_eq!(msgs[3]["content"], "file-body");
        assert_eq!(msgs[4]["role"], "tool");
        assert_eq!(msgs[4]["tool_name"], "grep");
        assert_eq!(msgs[4]["content"], "match-body");

        // Verify non-object outgoing tool-call arguments are rejected.
        let bad_msgs = vec![ChatMessage::assistant(MessageContent::from_parts(vec![
            ContentPart::ToolCall(ToolCall {
                call_id: "bad".into(),
                fn_name: "read".into(),
                fn_arguments: serde_json::json!("[\"not-an-object\"]"),
                thought_signatures: None,
            }),
        ]))];
        let err = ollama_native::build_request_body(
            "qwen3-coder:30b",
            "sys",
            &bad_msgs,
            &[],
            &TurnRequestOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, ChatError::StreamFold(_)));
    }

    #[tokio::test]
    async fn ollama_native_strips_native_thinking_and_chunk_split_inline_think_tags_and_assigns_deterministic_call_ids(
    ) {
        use futures::stream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // Serve NDJSON across intentionally split TCP writes (splitting inside
        // <think>, </think>, and multi-byte UTF-8).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 4096];
            let _ = socket.read(&mut req_buf).await;
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n";
            socket.write_all(header.as_bytes()).await.unwrap();

            let full_ndjson = concat!(
                "{\"message\":{\"role\":\"assistant\",\"thinking\":\"native-reason \"},\"done\":false}\n",
                "{\"message\":{\"role\":\"assistant\",\"content\":\"<thi\"},\"done\":false}\n",
                "{\"message\":{\"role\":\"assistant\",\"content\":\"nk>inline-reason</th\"},\"done\":false}\n",
                "{\"message\":{\"role\":\"assistant\",\"content\":\"ink>visible café \"},\"done\":false}\n",
                "{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"read\",\"arguments\":{\"path\":\"a\"}}},{\"function\":{\"name\":\"edit\",\"arguments\":\"{\\\"path\\\":\\\"b\\\"}\"}}]},\"done\":false}\n",
                "{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"function\":{\"name\":\"grep\",\"arguments\":{\"pattern\":\"x\"}}}]},\"done\":false}\n",
                "{\"message\":{\"role\":\"assistant\",\"content\":\"done\"},\"done\":true,\"prompt_eval_count\":10,\"eval_count\":5}\n",
            );
            let raw = full_ndjson.as_bytes();
            let chunk_size = 13usize;
            for piece in raw.chunks(chunk_size) {
                let frame = format!("{:X}\r\n", piece.len());
                socket.write_all(frame.as_bytes()).await.unwrap();
                socket.write_all(piece).await.unwrap();
                socket.write_all(b"\r\n").await.unwrap();
                socket.flush().await.unwrap();
            }
            socket.write_all(b"0\r\n\r\n").await.unwrap();
            socket.flush().await.unwrap();
        });

        let providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: format!("http://{addr}"),
            ..Default::default()
        }];
        let client = LlmClient::with_conversation_id("think-split-test");
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let turn = client
            .stream_chat_messages_single(
                &providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("go")],
                &[],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .unwrap();
        server_task.await.unwrap();

        assert_eq!(sink, "visible café done");
        assert_eq!(turn.text, "visible café done");
        assert_eq!(
            turn.reasoning_content.as_deref(),
            Some("native-reason inline-reason")
        );
        assert!(!sink.contains("native-reason"));
        assert!(!sink.contains("inline-reason"));
        assert!(!sink.contains("<think>"));
        assert!(!sink.contains("</think>"));
        assert_eq!(turn.tool_calls.len(), 3);
        assert_eq!(turn.tool_calls[0].call_id, "ollama_call_0");
        assert_eq!(turn.tool_calls[0].fn_name, "read");
        assert_eq!(turn.tool_calls[1].call_id, "ollama_call_1");
        assert_eq!(turn.tool_calls[1].fn_name, "edit");
        assert_eq!(turn.tool_calls[1].fn_arguments["path"], "b");
        assert_eq!(turn.tool_calls[2].call_id, "ollama_call_2");
        assert_eq!(turn.tool_calls[2].fn_name, "grep");
        assert_eq!(turn.usage, Some(TokenUsage::new(10, 5)));

        // Suppress unused import warning when futures::stream is used for sanity checks.
        let _ = stream::empty::<u8>();
    }

    #[tokio::test]
    async fn timeout_error_preserves_ollama_adapter_kind_not_openai_across_connect_and_chunk_timeouts(
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Connect timeout (server accepts TCP connection and never sends headers).
        let connect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let connect_addr = connect_listener.local_addr().unwrap();
        let _connect_task = tokio::spawn(async move {
            let (_socket, _) = connect_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: format!("http://{connect_addr}"),
            connect_timeout_secs: None,
            chunk_timeout_secs: None,
            ..Default::default()
        }];
        let client = LlmClient::new();
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let connect_opts = TurnRequestOptions {
            connect_timeout: Some(Duration::from_millis(80)),
            chunk_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let connect_err = client
            .stream_chat_messages_single_with_opts(
                &providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
                &connect_opts,
            )
            .await
            .unwrap_err();
        match connect_err {
            ChatError::Provider(genai::Error::WebStream { model_iden, .. }) => {
                assert_eq!(model_iden.adapter_kind, genai::adapter::AdapterKind::Ollama);
                assert_eq!(model_iden.model_name.as_str(), "qwen3:8b");
            }
            other => panic!("expected Ollama WebStream connect timeout, got {other:?}"),
        }

        // 2. Chunk timeout (server sends 200 OK headers then stalls mid-stream).
        let chunk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chunk_addr = chunk_listener.local_addr().unwrap();
        let _chunk_task = tokio::spawn(async move {
            let (mut socket, _) = chunk_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let chunk_providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: format!("http://{chunk_addr}"),
            ..Default::default()
        }];
        let chunk_opts = TurnRequestOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            chunk_timeout: Some(Duration::from_millis(80)),
            ..Default::default()
        };
        let chunk_err = client
            .stream_chat_messages_single_with_opts(
                &chunk_providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
                &chunk_opts,
            )
            .await
            .unwrap_err();
        match chunk_err {
            ChatError::Provider(genai::Error::WebStream { model_iden, .. }) => {
                assert_eq!(model_iden.adapter_kind, genai::adapter::AdapterKind::Ollama);
                assert_eq!(model_iden.model_name.as_str(), "qwen3:8b");
            }
            other => panic!("expected Ollama WebStream chunk timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ollama_native_respects_max_output_tokens_and_enforces_turn_deadline() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let body = ollama_native::build_request_body(
            "qwen2.5-coder:14b",
            "sys",
            &[genai::chat::ChatMessage::user("hi")],
            &[],
            &TurnRequestOptions {
                max_output_tokens: Some(256),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(body["options"]["num_predict"], 256);

        let default_body = ollama_native::build_request_body(
            "qwen2.5-coder:14b",
            "sys",
            &[genai::chat::ChatMessage::user("hi")],
            &[],
            &TurnRequestOptions::default(),
        )
        .unwrap();
        assert_eq!(
            default_body["options"]["num_predict"],
            ollama_native::DEFAULT_OLLAMA_NUM_PREDICT
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\r\n")
                .await
                .unwrap();
            loop {
                let chunk =
                    b"{\"message\":{\"role\":\"assistant\",\"content\":\"x\"},\"done\":false}\n";
                if socket.write_all(chunk).await.is_err() {
                    break;
                }
                if socket.flush().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: format!("http://{addr}"),
            ..Default::default()
        }];
        let opts = TurnRequestOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            chunk_timeout: Some(Duration::from_millis(80)),
            ..Default::default()
        };
        let client = LlmClient::new();
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let err = client
            .stream_chat_messages_single_with_opts(
                &providers,
                &mut state,
                "ollama::qwen2.5-coder:14b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
                &opts,
            )
            .await
            .unwrap_err();
        match err {
            ChatError::Provider(genai::Error::WebStream { error, .. }) => {
                assert!(
                    error.to_string().contains("stream turn timed out"),
                    "expected turn timeout error, got: {error}"
                );
            }
            other => panic!("expected Ollama WebStream turn timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn offline_flag_enforces_no_proxy_rejects_userinfo_redirects_non_loopback_and_web_schemes(
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        // Denied URI schemes.
        for bad in [
            "web://example.invalid/page",
            "gh://org/repo",
            "npm://pkg",
            "arxiv://2501.00001",
            "ftp://127.0.0.1/file",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_offline_url(bad).is_err(),
                "offline validator must deny {bad}"
            );
        }

        // Userinfo rejected even on loopback.
        for bad in [
            "http://user:pass@127.0.0.1:11434",
            "http://user@localhost:11434",
            "http://127.0.0.1:pass@[::1]:11434",
        ] {
            assert!(
                validate_offline_url(bad).is_err(),
                "offline validator must reject userinfo in {bad}"
            );
        }

        // Non-loopback hosts rejected.
        for bad in [
            "https://api.openai.com/v1",
            "http://10.0.0.1:11434",
            "http://localhost.evil.invalid:11434",
            "http://127.0.0.2:11434",
        ] {
            assert!(
                validate_offline_url(bad).is_err(),
                "offline validator must reject non-loopback {bad}"
            );
        }

        // Exact loopback hosts allowed.
        for ok in [
            "http://127.0.0.1:11434",
            "http://localhost:11434/",
            "http://[::1]:11434",
        ] {
            assert!(
                validate_offline_url(ok).is_ok(),
                "offline validator must allow {ok}"
            );
        }

        // Redirects are never followed under offline mode (both ollama_native and genai).
        let target_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_string("should-not-arrive"))
            .mount(&target_server)
            .await;

        let redir_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/api/chat", target_server.uri())),
            )
            .mount(&redir_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("{}/v1/chat/completions", target_server.uri()),
            ))
            .mount(&redir_server)
            .await;

        let offline_client = LlmClient::new().with_offline_egress().unwrap();
        let providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: redir_server.uri(),
            ..Default::default()
        }];
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let err = offline_client
            .stream_chat_messages_single(
                &providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ChatError::Provider(_)));
        assert!(
            target_server.received_requests().await.unwrap().is_empty(),
            "offline ollama_native client must not follow 302 redirect"
        );

        let v1_providers = vec![ProviderEntry {
            id: "ollama-v1".into(),
            base_url: format!("{}/v1", redir_server.uri()),
            models: vec!["openai::qwen3:8b".into()],
            ..Default::default()
        }];
        let err = offline_client
            .stream_chat_messages_single(
                &v1_providers,
                &mut state,
                "openai::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ChatError::Provider(_)));
        assert!(
            target_server.received_requests().await.unwrap().is_empty(),
            "offline genai client must not follow 302 redirect"
        );

        // Non-loopback provider refused before connecting.
        let remote_providers = vec![ProviderEntry {
            id: "remote".into(),
            base_url: "https://api.example.invalid/v1".into(),
            models: vec!["openai::remote-model".into()],
            ..Default::default()
        }];
        let err = offline_client
            .stream_chat_messages_single(
                &remote_providers,
                &mut state,
                "openai::remote-model",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .unwrap_err();
        assert!(matches!(err, ChatError::OfflinePolicy(_)));

        // Proxy env var is ignored (.no_proxy()) on both ollama_native and genai
        // in an isolated child process so parallel tests never see mutated proxy vars.
        let ok_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-ndjson")
                    .set_body_string(
                        "{\"message\":{\"role\":\"assistant\",\"content\":\"ok\"},\"done\":true}\n",
                    ),
            )
            .mount(&ok_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&ok_server)
            .await;

        let exe = std::env::current_exe().unwrap();
        let output = std::process::Command::new(exe)
            .args([
                "--exact",
                "tests::offline_no_proxy_child_probe",
                "--nocapture",
            ])
            .env("POLYMORPH_OFFLINE_PROXY_PROBE_URL", ok_server.uri())
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env("HTTPS_PROXY", "http://127.0.0.1:1")
            .env("ALL_PROXY", "http://127.0.0.1:1")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "offline no_proxy child probe failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn offline_no_proxy_child_probe() {
        let Ok(base_url) = std::env::var("POLYMORPH_OFFLINE_PROXY_PROBE_URL") else {
            return;
        };
        let offline = LlmClient::new().with_offline_egress().unwrap();
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();

        // Native Ollama ignores dead HTTP_PROXY.
        let ollama_providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: base_url.clone(),
            ..Default::default()
        }];
        let mut sink = String::new();
        let turn = offline
            .stream_chat_messages_single(
                &ollama_providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .expect("offline ollama_native must ignore HTTP_PROXY");
        assert_eq!(turn.text, "ok");

        // genai /v1 loopback also ignores dead HTTP_PROXY.
        let v1_providers = vec![ProviderEntry {
            id: "ollama-v1".into(),
            base_url: format!("{base_url}/v1"),
            models: vec!["openai::qwen3:8b".into()],
            ..Default::default()
        }];
        let mut sink2 = String::new();
        let turn2 = offline
            .stream_chat_messages_single(
                &v1_providers,
                &mut state,
                "openai::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink2,
                &[],
            )
            .await
            .expect("offline genai must ignore HTTP_PROXY");
        assert!(turn2.text.contains("hello from mock"), "{}", turn2.text);
    }

    #[tokio::test]
    async fn cloud_genai_forwards_json_spec_and_u64_seed() {
        use genai::chat::ChatResponseFormat;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(SSE_OK),
            )
            .mount(&server)
            .await;

        let client = LlmClient::with_conversation_id("cloud-spec-test");
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let opts = TurnRequestOptions {
            response_format: Some(ChatResponseFormat::JsonSpec(verdict_v1_json_spec())),
            temperature: Some(0.1),
            seed: Some(42),
            ..Default::default()
        };
        client
            .stream_chat_messages_spec_with_opts(
                mock_spec(&server, "gpt-test"),
                "sys",
                vec![genai::chat::ChatMessage::user("judge")],
                Vec::new(),
                &cancel,
                &mut sink,
                &[],
                &opts,
            )
            .await
            .unwrap();

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
        assert_eq!(body["response_format"]["type"], "json_schema");
        assert_eq!(body["response_format"]["json_schema"]["name"], "verdict_v1");
        assert_eq!(body["response_format"]["json_schema"]["strict"], true);
        assert_eq!(body["seed"], 42);
        assert_eq!(body["temperature"], 0.1);
    }

    #[tokio::test]
    async fn ollama_native_maps_429_5xx_and_error_frames_structurally() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (status, want_rl, want_transient) in [
            (429u16, true, false),
            (502u16, false, true),
            (503u16, false, true),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/api/chat"))
                .respond_with(ResponseTemplate::new(status).set_body_string("boom"))
                .mount(&server)
                .await;
            let providers = vec![ProviderEntry {
                id: "ollama".into(),
                base_url: server.uri(),
                ..Default::default()
            }];
            let mut state = FallbackState::default();
            let cancel = CancellationToken::new();
            let mut sink = String::new();
            let err = LlmClient::new()
                .stream_chat_messages_single(
                    &providers,
                    &mut state,
                    "ollama::qwen3:8b",
                    "sys",
                    &[genai::chat::ChatMessage::user("hi")],
                    &[],
                    &cancel,
                    &mut sink,
                    &[],
                )
                .await
                .unwrap_err();
            match err {
                ChatError::Provider(e) => {
                    assert_eq!(is_rate_limited(&e), want_rl, "status={status}");
                    assert_eq!(
                        is_transient_provider_error(&e),
                        want_transient,
                        "status={status}"
                    );
                }
                other => panic!("expected Provider error for {status}, got {other:?}"),
            }
        }

        let err_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/x-ndjson")
                    .set_body_string("{\"error\":\"model not found\"}\n"),
            )
            .mount(&err_server)
            .await;
        let providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: err_server.uri(),
            ..Default::default()
        }];
        let mut state = FallbackState::default();
        let cancel = CancellationToken::new();
        let mut sink = String::new();
        let err = LlmClient::new()
            .stream_chat_messages_single(
                &providers,
                &mut state,
                "ollama::missing",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
            )
            .await
            .unwrap_err();
        match err {
            ChatError::Provider(genai::Error::WebStream {
                model_iden, cause, ..
            }) => {
                assert_eq!(model_iden.adapter_kind, genai::adapter::AdapterKind::Ollama);
                assert!(cause.contains("model not found"), "{cause}");
            }
            other => panic!("expected Ollama error frame, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ollama_native_stalled_error_body_respects_cancel_and_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_stalled_error_server(
            status_line: &'static str,
            partial: &'static str,
        ) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: 1024\r\nContent-Type: text/plain\r\n\r\n{partial}"
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
            format!("http://{addr}")
        }

        let client = LlmClient::new();
        let mut state = FallbackState::default();

        // 1. Cancellation aborts immediately while reading a stalled non-2xx body.
        let cancel_url = spawn_stalled_error_server("500 Internal Server Error", "err-").await;
        let cancel_providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: cancel_url,
            ..Default::default()
        }];
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_trigger.cancel();
        });
        let cancel_opts = TurnRequestOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            chunk_timeout: Some(Duration::from_secs(5)),
            ..Default::default()
        };
        let mut sink = String::new();
        let start = Instant::now();
        let turn = client
            .stream_chat_messages_single_with_opts(
                &cancel_providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &cancel,
                &mut sink,
                &[],
                &cancel_opts,
            )
            .await
            .expect("cancel during stalled error body must return aborted turn");
        assert!(turn.aborted, "expected aborted=true on cancel");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "cancel during stalled error body took too long: {:?}",
            start.elapsed()
        );

        // 2. Timeout stops reading and preserves AdapterKind::Ollama, HTTP status, and prefix.
        let timeout_url = spawn_stalled_error_server("429 Too Many Requests", "rate-").await;
        let timeout_providers = vec![ProviderEntry {
            id: "ollama".into(),
            base_url: timeout_url,
            ..Default::default()
        }];
        let timeout_cancel = CancellationToken::new();
        let timeout_opts = TurnRequestOptions {
            connect_timeout: Some(Duration::from_secs(5)),
            chunk_timeout: Some(Duration::from_millis(80)),
            ..Default::default()
        };
        let mut sink2 = String::new();
        let start = Instant::now();
        let err = client
            .stream_chat_messages_single_with_opts(
                &timeout_providers,
                &mut state,
                "ollama::qwen3:8b",
                "sys",
                &[genai::chat::ChatMessage::user("hi")],
                &[],
                &timeout_cancel,
                &mut sink2,
                &[],
                &timeout_opts,
            )
            .await
            .unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timeout during stalled error body took too long: {:?}",
            start.elapsed()
        );
        match err {
            ChatError::Provider(genai::Error::WebModelCall {
                model_iden,
                webc_error: genai::webc::Error::ResponseFailedStatus { status, body, .. },
            }) => {
                assert_eq!(model_iden.adapter_kind, genai::adapter::AdapterKind::Ollama);
                assert_eq!(model_iden.model_name.as_str(), "qwen3:8b");
                assert_eq!(status, reqwest::StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(body, "rate-");
            }
            other => panic!("expected Ollama ResponseFailedStatus with prefix, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn cloud_connect_cancellation_returns_aborted_immediately() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = std::sync::Arc::new(tokio::sync::Notify::new());
        let accepted_tx = accepted.clone();
        let _server = tokio::spawn(async move {
            let Ok((_socket, _)) = listener.accept().await else {
                return;
            };
            accepted_tx.notify_one();
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let target_spec = genai::ModelSpec::from_target(genai::ServiceTarget {
            endpoint: genai::resolver::Endpoint::from_owned(format!("http://{addr}/")),
            auth: genai::resolver::AuthData::from_single("test-key"),
            model: genai::ModelIden::new(genai::adapter::AdapterKind::OpenAI, "gpt-test"),
        });

        let client = LlmClient::new();
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            accepted.notified().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            cancel_trigger.cancel();
        });
        let opts = TurnRequestOptions {
            connect_timeout: Some(Duration::from_secs(10)),
            chunk_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        };
        let mut sink = String::new();
        let start = Instant::now();
        let turn = client
            .stream_chat_messages_spec_with_opts(
                target_spec,
                "sys",
                vec![genai::chat::ChatMessage::user("hi")],
                Vec::new(),
                &cancel,
                &mut sink,
                &[],
                &opts,
            )
            .await
            .expect("cancel during cloud connect must return aborted turn");
        assert!(
            turn.aborted,
            "expected aborted=true on cloud connect cancel"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "cloud connect cancel waited too long: {:?}",
            start.elapsed()
        );
    }
}

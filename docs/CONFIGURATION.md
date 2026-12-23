# Polymorph Configuration Guide

Polymorph uses a **six-layer trust-aware** TOML configuration model powered by
`figment`. Project repositories are **untrusted by default** so cloning a
foreign repository cannot execute commands, exfiltrate credentials, or weaken
policy ceilings.

## Precedence Order (Lowest to Highest)

1. **User configuration** (`~/.config/polymorph/config.toml` or `%USERPROFILE%\.config\polymorph\config.toml`) — **trusted**
2. **Project configuration** (`./.polymorph/config.toml`) — **untrusted by default** (strict default-deny allowlist unless trusted)
3. **Environment variables** (`POLYMORPH_*` and provider API key variables) — **trusted**
4. **CLI flags** (`--db`, `--debug`, `--offline`, `--trust-repo-config`, `--no-project-config`, `--strict-config`, and subcommand flags) — **trusted**
5. **User policy ceiling** (`~/.config/polymorph/policy.toml`) — **trusted ceiling**
6. **System policy ceiling** (`/etc/polymorph/policy.toml` or `%ProgramData%\polymorph\policy.toml`) — **immutable admin ceiling**

Inspect the resolved merged TOML configuration (with `# trust`,
`# config_sha256`, `# stripped_keys`, and `# policy_digest` header comments) at
any time with:

```bash
polymorph config show
```

### Trust-Gated Project Configuration & Trusted-Repos Store

When `./.polymorph/config.toml` is **untrusted**:
- Only safe non-executable tuning keys are accepted (e.g., `[options] debug`,
  clamped `[agent]` bounds, `create_seed`, `edit_format`, monotonic
  `lsp_error_gate`/`reviewer_tools`, additive `protect_paths`, `[advisor] enabled`,
  and conjunctive `[permissions]`).
- Privileged execution and exfiltration sinks are **stripped fail-closed**
  (fatal exit `2` under `--strict-config`): `[[providers]]`, `[roles]`,
  `[effort]`, `[[pins]]`, `[[hooks]]`, `[[mcp_servers]]`, `[[lsp_servers]]`,
  `[[dap_adapters]]`, `[renderdoc]`, `[web]`, and `[agent]` keys `verify_cmds`,
  `verify_timeout_secs`, `drive_on_fail`, `command_change_max_files`,
  `ledger_path`, `local_extra_tools`, `env_passthrough`.
- Untrusted repositories never override compiled-in embedded prompt packs with
  committed `./prompts/` files.

Trust records are stored in **`~/.config/polymorph/trusted-repos.toml`**
(`0o600` on Unix), pinning `(canonical_root, config_sha256, trusted_at,
trusted_by)`. A single-byte edit to `./.polymorph/config.toml` invalidates the
trust record and demotes the repo back to untrusted.

```bash
polymorph trust add [<DIR>] [--yes]
polymorph trust list [--json]
polymorph trust revoke [<DIR>]
```

---

## 1. Providers & Per-Call Credential Injection (`[[providers]]`)

Each `[[providers]]` entry registers an OpenAI-compatible or native Ollama LLM
endpoint and maps how credentials are supplied.

```toml
[[providers]]
id = "openrouter"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
# Optional: execute a command per attempt to fetch the key (15s timeout, stdout trimmed, never logged)
api_key_cmd = "op read op://Personal/OpenRouter/credential"
# Optional: additional env-var key sources for round-robin on 429
api_key_envs = ["OPENROUTER_KEY_1", "OPENROUTER_KEY_2"]
# Optional transport, timeout, decoding, and pricing overrides
connect_timeout_secs = 60
chunk_timeout_secs = 120
allow_insecure_http = false
cost_input_micros_per_mtok = 3000000
cost_output_micros_per_mtok = 15000000
```

| Field | Default | Description |
|-------|---------|-------------|
| `id` | required | Provider identifier |
| `base_url` | adapter default | Endpoint URL. Non-loopback URLs must use `https://` unless `allow_insecure_http = true` |
| `api_key_env` / `api_key_envs` | none | Environment variable(s) holding API keys |
| `api_key_cmd` | none | Command run per attempt to fetch a key (bounded with process-tree timeout) |
| `connect_timeout_secs` | `180` (Ollama), `60` (cloud) | TCP/TLS/header connect timeout |
| `chunk_timeout_secs` | `300` (Ollama), `120` (cloud) | Per-stream-chunk idle timeout |
| `num_ctx` | `16384` (native Ollama) | Context window sent in Ollama `options.num_ctx` |
| `temperature` | none | Sampling temperature override |
| `seed` | none | Deterministic sampling seed (`i64`) |
| `allow_insecure_http` | `false` | Explicitly permit plain `http://` to a non-loopback host (user config/policy only) |
| `cost_input_micros_per_mtok` | catalog | Integer microdollars per 1M prompt tokens (`1 USD = 1_000_000`) |
| `cost_output_micros_per_mtok` | catalog | Integer microdollars per 1M completion tokens |

- **Non-global credential security:** Credentials resolved from `api_key_cmd`,
  `api_key_env`, or `api_key_envs` are attached directly per call via
  `AuthData::from_single` (or per-request `Authorization` headers on native
  Ollama) with **zero global `std::env::set_var` mutation**. All child
  processes run through centralized environment scrubbing. Secrets
  are redacted from `Debug` formatting and `tracing` logs.

### Self-hosted and Ollama

Omit `api_key_env` and `api_key_cmd` for keyless local endpoints. See
[OLLAMA-QUICKSTART.md](OLLAMA-QUICKSTART.md) for setup details.

```toml
# Native Ollama (/api/chat: recommended for full JSON schema, options.num_ctx, thinking stripping)
[[providers]]
id = "ollama"
base_url = "http://127.0.0.1:11434"
models = ["ollama::qwen3-coder:30b"]
num_ctx = 32768
temperature = 0.2
connect_timeout_secs = 180
chunk_timeout_secs = 300

# OpenAI-compatible gateway (/v1/chat/completions)
[[providers]]
id = "ollama-v1"
base_url = "http://127.0.0.1:11434/v1"
models = ["openai::qwen3-coder:30b"]
```

---

## 2. Role Chains, Reasoning Effort & Path Pins (`[roles]`, `[effort]`, `[[pins]]`)

Polymorph routes turns by role (`default`, `smol`, `plan`, `act`, `review`).
Each role maps to an ordered fallback chain of `provider::model` specs (or bare
model names resolved against claiming providers).

```toml
[roles]
default = ["openrouter::deepseek/deepseek-chat", "openrouter::google/gemini-2.5-flash"]
act     = ["openrouter::deepseek/deepseek-chat"]
review  = ["openrouter::anthropic/claude-sonnet-4"]
plan    = ["openrouter::anthropic/claude-sonnet-4"]
smol    = ["openrouter::google/gemini-2.5-flash"]

[effort]
# Valid values: "low", "medium", "high"
review = "high"
plan   = "high"
act    = "medium"

[[pins]]
path_prefix = "crates/polymorph-review"
role        = "act"
chain       = ["openrouter::anthropic/claude-sonnet-4"]
```

---

## 3. Permissions & Conjunctive `LayeredGate` (`[permissions]`)

Tool calls in agentic turns (`--tools`) are evaluated by **`LayeredGate`**,
which requires a tool call to pass **every** active layer conjunctively:

`user_gate` **AND** `project_gate` **AND** `user_policy_gate` **AND** `system_policy_gate`

```toml
[permissions]
allow = ["read", "write", "edit", "grep", "glob", "bash"]
deny  = [
  "bash:rm",
  "bash:rmdir",
  "bash:del",
  "bash:erase",
  "bash:Remove-Item",
  "bash:unlink",
  "bash:git push",
  "bash:git reset",
  "bash:git clean",
]
```

- **Monotonic deny:** An empty `project.allow` enforces `project.deny` only and
  never widens `user.allow`. `project.deny = []` never clears a deny rule from
  `user`, `user_policy`, or `system_policy` — even when the repo is trusted.
- **URI scheme separation:** `web://`, `gh://`, `npm://`, and `arxiv://` gate
  on `web_extract:`; `git://` gates on `split_plan:`; `renderdoc://` gates on
  `renderdoc:`. Unknown schemes fail closed.
- **Normalized `bash:` gate:** Sub-commands are tokenized across shell chaining
  (`&&`, `||`, `;`, `|`, `$(...)`, backticks), env assignments, quotes,
  absolute paths, `git` global flags, and interpreter wrappers (`sh -c`,
  `cmd /c`, `pwsh -c`, `python -c`, `node -e`).

---

## 4. Network Egress Policy (`[policy]`)

Controls outbound HTTP egress across Polymorph's own HTTP clients:

```toml
[policy]
# "localhost_only" | "allowlist" | "unrestricted"
network_egress = "unrestricted"
allowed_hosts = ["api.openai.com", "openrouter.ai"]
allow_insecure_http = false
```

- `--offline` forces `network_egress = "localhost_only"` semantics: shared
  `reqwest::Client` built with `.no_proxy()` and `Policy::none()` (no redirects),
  empty URL userinfo, strict loopback hosts (`localhost`, `127.0.0.1`, `::1`),
  and hard-denies `update-catalog`, `web_search`, `web_extract`, and web URI
  schemes.

---

## 5. Agent & Reviewer-Loop Hardening (`[agent]`, `[advisor]`)

```toml
[agent]
# Edit format: "auto" (str_replace for Ollama/local coder models, hashline for cloud),
# "hashline", or "str_replace"
edit_format = "auto"

# Additional protected path globs (additive union when project config is untrusted)
protect_paths = ["config/production/**"]

# Optional default append-only hash-chained ledger path (trusted/user config only)
ledger_path = ".polymorph/ledger.jsonl"

# Expose extra tools (LSP/DAP/MCP/web) on local Ollama endpoints (default: false, keeps <= 6 core tools)
local_extra_tools = false

# Explicit allowlist of ambient env vars passed through child env scrubbing (trusted/user config only)
env_passthrough = []

# Bounds & loop hardening
max_tool_rounds = 30
max_bonus_tool_rounds = 3
create_seed = true
lsp_error_gate = true
reviewer_tools = true
reviewer_tool_rounds = 4
verify_cmds = ["cargo test --workspace", "cargo clippy --workspace --all-targets -- -D warnings"]
verify_timeout_secs = 600
drive_on_fail = "rollback"
tool_output_inline_bytes = 16384
tool_output_keep_files   = 200
tool_history_budget_bytes = 262144
tool_history_keep_rounds  = 2

[advisor]
enabled = false
```

---

## 6. Script Hooks (`[[hooks]]`)

Run shell commands on `pre`, `post`, or `stop` (requires trusted/user config):

```toml
[[hooks]]
event = "pre"
command = "python scripts/check_tool_policy.py"
timeout_secs = 10
```

Exit `0` allows the tool call; any non-zero exit denies it (convention: `2` for
policy rejection, stderr fed back as reason).

---

## 7. MCP Servers (`[[mcp_servers]]`)

Enrolls external MCP stdio servers (trusted/user config only). Tools are
exposed under `<id>_<tool_name>` and governed by `LayeredGate`. To expose
Polymorph itself as an MCP server (`polymorph mcp`), see
[INTERPOSER.md](INTERPOSER.md).

```toml
[[mcp_servers]]
id = "example"
cmd = "example-mcp"
args = ["--stdio"]
```

---

## 8. Language Servers (`[[lsp_servers]]`) & Debug Adapters (`[[dap_adapters]]`)

Enrolls LSP servers and DAP adapters (trusted/user config only). Loopback DAP
TCP discovery defaults to `allow_tcp_attach = false`.

```toml
[[lsp_servers]]
id = "rust"
cmd = "rust-analyzer"
languages = ["rust"]

[[lsp_servers]]
id = "python"
cmd = "basedpyright-langserver"
args = ["--stdio"]
languages = ["python"]

[[dap_adapters]]
id = "python"
cmd = "python"
args = ["-m", "debugpy.adapter"]
languages = ["python"]
```

See [lsp-servers.md](lsp-servers.md) and [dap-adapters.md](dap-adapters.md) for
the 35 language keys, 32 enrolled servers, and adapter setup details.

---

## 9. Web Search & URI Schemes (`[web]`)

Connects `web_search`, `web_extract`, and `read` URI schemes (`web://`,
`https://`, `gh://`, `npm://`, `arxiv://`) to a local
[`serica`](https://github.com/walkthestars/serica) HTTP instance (trusted/user
config only; disabled under `--offline`):

```toml
[web]
base_url = "http://127.0.0.1:3000"
timeout_secs = 30
```

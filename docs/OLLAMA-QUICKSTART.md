# Ollama Quickstart

Run Polymorph locally against [Ollama](https://ollama.com/) with zero cloud API keys, zero per-token fees, and strict loopback-only egress.

For full flag and configuration references, see [CLI.md](CLI.md), [CONFIGURATION.md](CONFIGURATION.md), [WORKFLOWS.md](WORKFLOWS.md), and [THREAT-MODEL.md](THREAT-MODEL.md).

---

## 1. Install Ollama and pull a coding model

Install Ollama for your platform, start the local daemon (default listen address `http://127.0.0.1:11434`), and pull a coding model that fits your GPU or system memory:

```bash
ollama pull qwen2.5-coder:14b
ollama list
```

Verify the native API responds on loopback:

```bash
curl -s http://127.0.0.1:11434/api/tags
```

---

## 2. Initialize Polymorph for Ollama

Generate or merge a user-scope Ollama provider configuration (`~/.config/polymorph/config.toml`, trusted by default, with `num_ctx = 32768`, `temperature = 0.2`, `edit_format = "auto"`) and create a reusable `Modelfile.polymorph` template:

```bash
polymorph init --client ollama --scope user --model qwen2.5-coder:14b
```

Preview changes without writing any files using `--dry-run`:

```bash
polymorph init --client ollama --scope user --model qwen2.5-coder:14b --dry-run
```

> If you omit `--scope user`, `polymorph init` writes `.polymorph/config.toml` in the current repository, which is untrusted by default until you run `polymorph trust add`.

If you want to customize context length or sampling in Ollama directly, build a local model tag from the generated `Modelfile.polymorph`:

```dockerfile
FROM qwen2.5-coder:14b
PARAMETER num_ctx 32768
PARAMETER temperature 0.2
```

```bash
# Project scope:
ollama create polymorph-coder -f .polymorph/Modelfile.polymorph
# User scope:
# ollama create polymorph-coder -f ~/.config/polymorph/Modelfile.polymorph
```

Then reference `ollama::polymorph-coder` in `~/.config/polymorph/config.toml` (or pass `--model polymorph-coder` to `polymorph init`).

---

## 3. Why the native Ollama URL matters

Always configure the **native Ollama base URL** (`http://127.0.0.1:11434`), **not** the OpenAI-compatible gateway (`http://127.0.0.1:11434/v1`).

| Capability | Native (`http://127.0.0.1:11434`) | OpenAI-compatible (`/v1`) |
| --- | --- | --- |
| Explicit `num_ctx` option | Sent on every request (runtime default `16384`; `polymorph init` writes `num_ctx = 32768` into config and `Modelfile.polymorph`) | Falls back to Ollama's stock/default context window unless overridden in the model |
| Structured reviewer verdicts | Full JSON Schema passed via `format` | Limited compatibility; higher risk of malformed JSON |
| Reasoning / think tags | Strips native `thinking` fields and chunk-split inline `<think>...</think>` blocks | Depends on gateway pass-through |
| Token usage accounting | Parses measured prompt/completion counts from NDJSON | May omit or approximate counts |
| Cost reporting | Recorded honestly as `$0` (`estimated_cost_micros = 0`, `cost_source = "local_zero"`) | Treated as a generic remote endpoint unless configured |

Keep the provider URL on loopback (`http://127.0.0.1:11434`, `http://localhost:11434`, or `http://[::1]:11434`) so `--offline` permits it without warnings.

Example `~/.config/polymorph/config.toml` entry:

```toml
[[providers]]
id = "ollama"
base_url = "http://127.0.0.1:11434"
models = ["ollama::qwen2.5-coder:14b"]
num_ctx = 32768
temperature = 0.2

[roles]
default = ["ollama::qwen2.5-coder:14b"]
act     = ["ollama::qwen2.5-coder:14b"]
review  = ["ollama::qwen2.5-coder:14b"]

[agent]
edit_format = "auto"
```

With `edit_format = "auto"`, Polymorph selects `str_replace` edits for Ollama models (and `hashline` edits for cloud models).

---

## 4. Run preflight diagnostics (`doctor`)

Before launching a drive, run the read-only, zero-token preflight check:

```bash
polymorph doctor --check-ollama --offline
```

For machine-readable `doctor-v1` JSON output:

```bash
polymorph doctor --check-ollama --offline --json
```

`doctor` checks configuration trust, loopback-only offline settings, Ollama model availability (`/api/tags`), configured `num_ctx` against the model's reported context ceiling (`/api/show`), `/v1` endpoint warnings, tool count warnings, embedded catalog status, `git`, LSP servers, verify commands, and proof backends. Exit code `0` means pass or warn; exit code `1` means one or more checks failed.

---

## 5. Run an offline verified drive

Run a local fixer + clean-context reviewer loop with loopback-only enforcement, test protection, append-only hash-chained ledger logging, and a signed-ready receipt:

```bash
polymorph review drive \
  --offline \
  --edit-format auto \
  --protect-tests \
  --tools \
  --goal "Fix division-by-zero handling in calc.py" \
  --criteria "1) divide(a, 0) raises ValueError 2) existing tests pass" \
  --artifact-file calc.py \
  --verify-cmd "pytest" \
  --ledger .polymorph/ledger.jsonl \
  --receipt-out .polymorph/receipt.json
```

Key flags:

- `--offline`: enforces `localhost_only` HTTP egress (no proxy, no redirects, no userinfo URLs, strict loopback hosts, and web tools/catalog updates denied).
- `--edit-format auto`: selects `str_replace` for Ollama.
- `--protect-tests`: blocks fixer edits to common test files and verification scripts.
- `--ledger .polymorph/ledger.jsonl`: appends `fsync`'d hash-chained `ledger-v1` events (flushes an `interrupted` record on `Ctrl-C`).
- `--receipt-out .polymorph/receipt.json`: atomically writes a `receipt-v1` summary with pre/post artifact SHA-256 digests, measured token counts, `$0` local cost, and `ledger_head_hash`.

Verify the resulting ledger offline at any time:

```bash
polymorph ledger verify .polymorph/ledger.jsonl
```

Export an offline single-file HTML trace or Markdown report:

```bash
polymorph trace export --events .polymorph/ledger.jsonl --out .polymorph/trace.html
polymorph report --events .polymorph/ledger.jsonl --format md
```

---

## 6. Troubleshooting

### `num_ctx` exceeds VRAM ceiling

- **Symptom:** Severe slowdown (CPU/RAM offload), out-of-memory errors, or a `provider.ollama` warning from `polymorph doctor --check-ollama`.
- **Fix:** Lower `num_ctx` (for example to `16384` or `8192`) in both `Modelfile.polymorph` and your `[[providers]]` entry, or switch to a smaller quantization/parameter size. Keep `num_ctx` at or below the model's reported `context_length`.

### Too many tools exposed (`local_extra_tools`)

- **Symptom:** `polymorph doctor --check-ollama` warns that more than 6 tools are active for a local provider, or a smaller local model selects the wrong tool arguments.
- **Fix:** Disable optional extra tools (`local_extra_tools = false` under `[agent]`) and restrict `[permissions] allow` to the minimal set needed for the task (typically `["read", "edit", "write", "grep", "glob", "bash"]`).

### `/v1` endpoint warning

- **Symptom:** `doctor` warns that the Ollama provider URL ends in `/v1`.
- **Fix:** Remove the trailing `/v1` so Polymorph uses the native `/api/chat` transport (e.g., `http://127.0.0.1:11434`). This restores per-request `num_ctx`, full JSON Schema `format` enforcement, `think` stripping, and measured usage parsing.

### Request or cold-load timeouts

- **Symptom:** First turn times out while Ollama loads model weights from disk, or long reviewer responses hit the timeout.
- **Fix:** Pre-warm the model (`ollama run <model> ""` or set `OLLAMA_KEEP_ALIVE=30m` on the Ollama server), and raise the provider timeout in `~/.config/polymorph/config.toml`. Note that `--offline` blocks non-loopback endpoints, HTTP redirects, and system proxies; confirm `base_url` uses `http://127.0.0.1:11434` rather than a LAN IP or hostname.

### Locked workspace or interrupted rollback journal

- **Exit code `3`:** Another Polymorph process holds `.polymorph/drive.lock`. Wait for it to finish before retrying.
- **Exit code `4`:** A previous run crashed leaving `.polymorph/active-rollback/`. Inspect it and run either `polymorph rollback recover` (restore pre-drive originals) or `polymorph rollback discard` (keep current working tree and clear the journal).

See [THREAT-MODEL.md](THREAT-MODEL.md) for deployment guidance when running untrusted repositories with `--offline` (pair with a container or network namespace if you also need to restrict child `bash` or `--verify-cmd` sockets).

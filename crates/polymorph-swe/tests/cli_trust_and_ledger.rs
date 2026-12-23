//! End-to-end CLI tests covering trust boundaries, ledgers, onboarding, and exports.
//!
//! Every test executes the real compiled `polymorph` binary
//! (`env!("CARGO_BIN_EXE_polymorph")`) against isolated temp homes/repos and
//! real `wiremock::MockServer` HTTP endpoints. Zero stubs, zero `#[ignore]`.

#[path = "../../polymorph-ais/tests/support/fake_solver.rs"]
mod fake_solver;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde_json::{json, Value};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

fn polymorph_bin() -> &'static str {
    env!("CARGO_BIN_EXE_polymorph")
}

fn python_cmd() -> &'static str {
    for candidate in ["python", "python3"] {
        if Command::new(candidate)
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return candidate;
        }
    }
    "python"
}

fn base_cmd(cwd: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(polymorph_bin());
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("POLYMORPH_LEDGER_SIGNING_KEY")
        .env_remove("POLYMORPH_AIS_SOLVER")
        .env_remove("POLYMORPH_PROMPTS_DIR")
        .stdin(std::process::Stdio::null());
    cmd
}

fn write_user_config(home: &Path, toml_text: &str) {
    let dir = home.join(".config").join("polymorph");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), toml_text).unwrap();
}

fn init_git_repo(dir: &Path) {
    let run = |args: &[&str]| {
        let out = polymorph_core::git_safe::git_std_command(
            Some(dir),
            &polymorph_core::env_scrub::EnvScrubPolicy::default(),
        )
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "dev@example.com"]);
    run(&["config", "user.name", "Polymorph Test"]);
    run(&["add", "-A"]);
    run(&["commit", "-q", "-m", "initial"]);
}

fn ollama_ndjson_text(
    model: &str,
    text: &str,
    prompt_tokens: u64,
    completion_tokens: u64,
) -> String {
    let c1 = json!({
        "model": model,
        "created_at": "2026-12-23T00:00:00Z",
        "message": { "role": "assistant", "content": text },
        "done": false,
    });
    let c2 = json!({
        "model": model,
        "created_at": "2026-12-23T00:00:00Z",
        "message": { "role": "assistant", "content": "" },
        "done": true,
        "done_reason": "stop",
        "prompt_eval_count": prompt_tokens,
        "eval_count": completion_tokens,
    });
    format!("{c1}\n{c2}\n")
}

fn ollama_ndjson_tool_call(
    model: &str,
    tool_name: &str,
    args: Value,
    prompt_tokens: u64,
    completion_tokens: u64,
) -> String {
    let c1 = json!({
        "model": model,
        "created_at": "2026-12-23T00:00:00Z",
        "message": {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "function": {
                    "name": tool_name,
                    "arguments": args,
                }
            }]
        },
        "done": false,
    });
    let c2 = json!({
        "model": model,
        "created_at": "2026-12-23T00:00:00Z",
        "message": { "role": "assistant", "content": "" },
        "done": true,
        "done_reason": "stop",
        "prompt_eval_count": prompt_tokens,
        "eval_count": completion_tokens,
    });
    format!("{c1}\n{c2}\n")
}

fn openai_sse_text(model: &str, text: &str, prompt_tokens: u64, completion_tokens: u64) -> String {
    let c1 = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000u64,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "content": text },
            "finish_reason": null,
        }]
    });
    let c2 = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000u64,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": "stop",
        }]
    });
    let c3 = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000u64,
        "model": model,
        "choices": [],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
    });
    format!("data: {c1}\n\ndata: {c2}\n\ndata: {c3}\n\ndata: [DONE]\n\n")
}

fn openai_sse_tool_call(
    model: &str,
    tool_name: &str,
    args: Value,
    prompt_tokens: u64,
    completion_tokens: u64,
) -> String {
    let args_str = serde_json::to_string(&args).unwrap();
    let c1 = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000u64,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {
                "role": "assistant",
                "tool_calls": [{
                    "index": 0,
                    "id": "call_fix_1",
                    "type": "function",
                    "function": {
                        "name": tool_name,
                        "arguments": args_str,
                    }
                }]
            },
            "finish_reason": null,
        }]
    });
    let c2 = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000u64,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": "tool_calls",
        }]
    });
    let c3 = json!({
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1_700_000_000u64,
        "model": model,
        "choices": [],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
    });
    format!("data: {c1}\n\ndata: {c2}\n\ndata: {c3}\n\ndata: [DONE]\n\n")
}

fn pass_verdict_json() -> String {
    json!({
        "verdict": "pass",
        "findings": [],
        "confidence": 0.95
    })
    .to_string()
}

fn fail_verdict_json(file: &str, issue: &str, fix: &str) -> String {
    json!({
        "verdict": "fail",
        "findings": [{
            "severity": "P1",
            "file": file,
            "line": 2,
            "issue": issue,
            "proposed_fix": fix,
        }],
        "confidence": 0.9
    })
    .to_string()
}

fn request_is_fixer(body: &Value) -> bool {
    body.get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| !tools.is_empty())
}

fn request_has_tool_result(body: &Value) -> bool {
    body.get("messages")
        .and_then(Value::as_array)
        .is_some_and(|msgs| {
            msgs.iter()
                .any(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
        })
}

fn request_contains_fixed_code(body: &Value) -> bool {
    let raw = serde_json::to_string(body).unwrap_or_default();
    raw.contains("return a + b")
}

fn request_tool_name_for_edit(body: &Value) -> &'static str {
    let has_edit = body
        .get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| {
            tools.iter().any(|t| {
                t.get("function")
                    .and_then(|f| f.get("name"))
                    .and_then(Value::as_str)
                    == Some("edit")
            })
        });
    if has_edit {
        "edit"
    } else {
        "write"
    }
}

struct CalcFixResponder {
    native: bool,
    model: String,
    review_prompt_tokens: u64,
    review_completion_tokens: u64,
    fix_prompt_tokens: u64,
    fix_completion_tokens: u64,
    calls: Arc<AtomicUsize>,
}

impl Respond for CalcFixResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
        let is_fixer = request_is_fixer(&body);
        let (resp_text, content_type) = if is_fixer {
            if request_has_tool_result(&body) {
                let text = "Updated calc.py so add returns a + b.";
                if self.native {
                    (
                        ollama_ndjson_text(
                            &self.model,
                            text,
                            self.fix_prompt_tokens,
                            self.fix_completion_tokens,
                        ),
                        "application/x-ndjson",
                    )
                } else {
                    (
                        openai_sse_text(
                            &self.model,
                            text,
                            self.fix_prompt_tokens,
                            self.fix_completion_tokens,
                        ),
                        "text/event-stream",
                    )
                }
            } else {
                let tool = request_tool_name_for_edit(&body);
                let args = if tool == "edit" {
                    json!({
                        "path": "calc.py",
                        "old_string": "return a - b",
                        "new_string": "return a + b",
                    })
                } else {
                    json!({
                        "path": "calc.py",
                        "content": "def add(a, b):\n    return a + b\n",
                    })
                };
                if self.native {
                    (
                        ollama_ndjson_tool_call(
                            &self.model,
                            tool,
                            args,
                            self.fix_prompt_tokens,
                            self.fix_completion_tokens,
                        ),
                        "application/x-ndjson",
                    )
                } else {
                    (
                        openai_sse_tool_call(
                            &self.model,
                            tool,
                            args,
                            self.fix_prompt_tokens,
                            self.fix_completion_tokens,
                        ),
                        "text/event-stream",
                    )
                }
            }
        } else {
            let verdict = if request_contains_fixed_code(&body) {
                pass_verdict_json()
            } else {
                fail_verdict_json(
                    "calc.py",
                    "add subtracts instead of adding",
                    "update calc.py to add a and b",
                )
            };
            if self.native {
                (
                    ollama_ndjson_text(
                        &self.model,
                        &verdict,
                        self.review_prompt_tokens,
                        self.review_completion_tokens,
                    ),
                    "application/x-ndjson",
                )
            } else {
                (
                    openai_sse_text(
                        &self.model,
                        &verdict,
                        self.review_prompt_tokens,
                        self.review_completion_tokens,
                    ),
                    "text/event-stream",
                )
            }
        };
        ResponseTemplate::new(200)
            .insert_header("content-type", content_type)
            .set_body_string(resp_text)
    }
}

fn setup_calc_repo() -> (tempfile::TempDir, tempfile::TempDir) {
    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        repo.path().join("calc.py"),
        "def add(a, b):\n    return a - b\n",
    )
    .unwrap();
    std::fs::write(
        repo.path().join("test_calc.py"),
        "from calc import add\nassert add(2, 3) == 5, f'got {add(2, 3)}'\n",
    )
    .unwrap();
    init_git_repo(repo.path());
    (repo, home)
}

fn read_json(path: &Path) -> Value {
    let raw = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}\n{raw}", path.display()))
}

fn assert_ledger_verifies(cwd: &Path, home: &Path, ledger: &Path) {
    let out = base_cmd(cwd, home)
        .args(["ledger", "verify"])
        .arg(ledger)
        .output()
        .expect("run ledger verify");
    assert_eq!(
        out.status.code(),
        Some(0),
        "ledger verify failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn ollama_e2e_calc_py_passes_with_mutation_native_and_v1() {
    let py = python_cmd();
    for native in [true, false] {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let endpoint_path = if native {
            "/api/chat"
        } else {
            "/v1/chat/completions"
        };
        let base_url = if native {
            server.uri()
        } else {
            format!("{}/v1", server.uri())
        };
        Mock::given(method("POST"))
            .and(path(endpoint_path))
            .respond_with(CalcFixResponder {
                native,
                model: "qwen-test".to_string(),
                review_prompt_tokens: 100,
                review_completion_tokens: 20,
                fix_prompt_tokens: 150,
                fix_completion_tokens: 30,
                calls: calls.clone(),
            })
            .mount(&server)
            .await;

        let (repo, home) = setup_calc_repo();
        let model_spec = "ollama::qwen-test";
        write_user_config(
            home.path(),
            &format!(
                r#"
[[providers]]
id = "ollama"
base_url = "{base_url}"
models = ["ollama::qwen-test"]

[roles]
default = ["{model_spec}"]
review = ["{model_spec}"]
act = ["{model_spec}"]
plan = ["{model_spec}"]

[permissions]
allow = ["read", "grep", "glob", "edit", "write"]
"#
            ),
        );

        let events_path = repo.path().join("out").join("events.json");
        let ledger_path = repo.path().join("out").join("ledger.jsonl");
        let receipt_path = repo.path().join("out").join("receipt.json");
        let sarif_path = repo.path().join("out").join("findings.sarif");
        let attest_path = repo.path().join("out").join("attest.dsse.json");
        let verify_cmd = format!("{py} test_calc.py");

        let out = base_cmd(repo.path(), home.path())
            .args([
                "review",
                "drive",
                "--goal",
                "Fix the add function in calc.py so test_calc.py passes",
                "--artifact-file",
                "calc.py",
                "--tools",
                "--edit-format",
                "str_replace",
                "--max-rounds",
                "3",
                "--verify-cmd",
                &verify_cmd,
                "--events-json",
            ])
            .arg(&events_path)
            .arg("--ledger")
            .arg(&ledger_path)
            .arg("--receipt-out")
            .arg(&receipt_path)
            .arg("--sarif-out")
            .arg(&sarif_path)
            .arg("--attest-out")
            .arg(&attest_path)
            .output()
            .expect("run polymorph review drive");

        assert_eq!(
            out.status.code(),
            Some(0),
            "native={native} drive failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            calls.load(Ordering::SeqCst) >= 3,
            "native={native}: expected review->fix->review calls"
        );

        // calc.py actually mutated on disk and passes python test_calc.py.
        let calc = std::fs::read_to_string(repo.path().join("calc.py")).unwrap();
        assert!(
            calc.contains("return a + b"),
            "native={native}: calc.py not mutated: {calc}"
        );
        let py_out = Command::new(py)
            .current_dir(repo.path())
            .arg("test_calc.py")
            .output()
            .expect("run python test_calc.py");
        assert!(py_out.status.success(), "python test_calc.py failed");

        // receipt-v1 assertions.
        let receipt = read_json(&receipt_path);
        assert_eq!(receipt["schema_version"], "receipt-v1");
        assert_eq!(receipt["verdict"], "passed");
        assert_eq!(receipt["estimated_cost_micros"], json!(0));
        assert!(receipt["ledger_head_hash"].as_str().is_some());

        // ledger-v1 verifies cleanly.
        assert_ledger_verifies(repo.path(), home.path(), &ledger_path);

        // SARIF 2.1.0 is valid and preserves real file:line locations.
        let sarif = read_json(&sarif_path);
        assert_eq!(sarif["version"], "2.1.0");
        assert!(sarif["runs"].is_array());
        let results = sarif["runs"][0]["results"]
            .as_array()
            .expect("sarif results array");
        assert!(
            !results.is_empty(),
            "native={native}: expected at least one SARIF finding result"
        );
        let phys = &results[0]["locations"][0]["physicalLocation"];
        assert_eq!(
            phys["artifactLocation"]["uri"], "calc.py",
            "native={native}: expected real artifact URI in SARIF: {phys}"
        );
        assert_eq!(
            phys["region"]["startLine"], 2,
            "native={native}: expected real startLine in SARIF: {phys}"
        );

        // DSSE v1 / in-toto Statement v1 is valid (unsigned warning on stderr).
        let attest = read_json(&attest_path);
        assert_eq!(attest["payloadType"], "application/vnd.in-toto+json");
        let payload_bytes = BASE64_STD
            .decode(attest["payload"].as_str().unwrap())
            .unwrap();
        let stmt: Value = serde_json::from_slice(&payload_bytes).unwrap();
        assert_eq!(stmt["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(
            stmt["predicateType"],
            "https://shienar.com/polymorph/drive/v1"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("UNSIGNED"),
            "expected UNSIGNED warning on stderr"
        );
    }
}

struct AlwaysFailResponder {
    model: String,
}

impl Respond for AlwaysFailResponder {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
        let is_review = body
            .get("messages")
            .and_then(Value::as_array)
            .is_some_and(|msgs| {
                let s = serde_json::to_string(msgs).unwrap_or_default();
                s.contains("verdict") || s.contains("findings")
            });
        let text = if is_review {
            fail_verdict_json("PLAN.md", "task incomplete", "complete the task")
        } else {
            "cannot resolve task".to_string()
        };
        ResponseTemplate::new(200)
            .insert_header("content-type", "application/x-ndjson")
            .set_body_string(ollama_ndjson_text(&self.model, &text, 50, 10))
    }
}

#[tokio::test]
async fn plan_drive_writes_events_json_and_exits_1_when_any_task_fails_or_blocks() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(AlwaysFailResponder {
            model: "qwen-plan".to_string(),
        })
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    write_user_config(
        home.path(),
        &format!(
            r#"
[[providers]]
id = "ollama"
base_url = "{}"
models = ["ollama::qwen-plan"]

[roles]
default = ["ollama::qwen-plan"]
review = ["ollama::qwen-plan"]
plan = ["ollama::qwen-plan"]
act = ["ollama::qwen-plan"]
"#,
            server.uri()
        ),
    );
    let plan_path = dir.path().join("PLAN.md");
    std::fs::write(
        &plan_path,
        "# Plan: Test Plan\n\n## [task-1] First task\nStatus: pending\nDeps: none\nCriteria:\nDo step one.\n\n## [task-2] Second task\nStatus: pending\nDeps: task-1\nCriteria:\nDo step two.\n",
    )
    .unwrap();
    let out_md = dir.path().join("PLAN.out.md");
    let events_path = dir.path().join("nested").join("plan-events.json");
    let ledger_path = dir.path().join("nested").join("plan-ledger.jsonl");

    let out = base_cmd(dir.path(), home.path())
        .args(["review", "plan-drive", "--plan"])
        .arg(&plan_path)
        .arg("--out")
        .arg(&out_md)
        .args(["--max-rounds", "1", "--events-json"])
        .arg(&events_path)
        .arg("--ledger")
        .arg(&ledger_path)
        .output()
        .expect("run plan-drive");

    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 on failed/blocked DAG:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let events = read_json(&events_path);
    let arr = events.as_array().expect("events JSON array");
    assert!(
        arr.iter().any(|e| e["type"] == "plan"),
        "expected plan event: {events}"
    );
    assert!(
        arr.iter().any(|e| e["type"] == "budget"),
        "expected budget event: {events}"
    );
    assert!(
        arr.iter().any(|e| e["type"] == "halted"),
        "expected halted event: {events}"
    );
    assert_ledger_verifies(dir.path(), home.path(), &ledger_path);

    // --allow-partial-exit-zero returns exit 0 on the same failed DAG.
    let out_partial = base_cmd(dir.path(), home.path())
        .args(["review", "plan-drive", "--plan"])
        .arg(&plan_path)
        .arg("--out")
        .arg(&out_md)
        .args(["--max-rounds", "1", "--allow-partial-exit-zero"])
        .output()
        .expect("run plan-drive --allow-partial-exit-zero");
    assert_eq!(
        out_partial.status.code(),
        Some(0),
        "expected exit 0 with --allow-partial-exit-zero:\nstderr: {}",
        String::from_utf8_lossy(&out_partial.stderr)
    );
}

#[tokio::test]
async fn usage_accumulates_across_review_and_fix_turns_into_budget_and_receipt() {
    let py = python_cmd();

    // Case 1: Local Ollama -> exact token sum and Some(0) (local_zero).
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/chat"))
            .respond_with(CalcFixResponder {
                native: true,
                model: "qwen-usage".to_string(),
                review_prompt_tokens: 100,
                review_completion_tokens: 20,
                fix_prompt_tokens: 150,
                fix_completion_tokens: 30,
                calls: Arc::new(AtomicUsize::new(0)),
            })
            .mount(&server)
            .await;

        let (repo, home) = setup_calc_repo();
        write_user_config(
            home.path(),
            &format!(
                r#"
[[providers]]
id = "ollama"
base_url = "{}"
models = ["ollama::qwen-usage"]

[roles]
default = ["ollama::qwen-usage"]
review = ["ollama::qwen-usage"]
act = ["ollama::qwen-usage"]

[permissions]
allow = ["read", "grep", "glob", "edit", "write"]
"#,
                server.uri()
            ),
        );
        let events_path = repo.path().join("events.json");
        let receipt_path = repo.path().join("receipt.json");
        let out = base_cmd(repo.path(), home.path())
            .args([
                "review",
                "drive",
                "--goal",
                "Fix the add function in calc.py so test_calc.py passes",
                "--artifact-file",
                "calc.py",
                "--tools",
                "--edit-format",
                "str_replace",
                "--max-rounds",
                "3",
                "--verify-cmd",
                &format!("{py} test_calc.py"),
                "--events-json",
            ])
            .arg(&events_path)
            .arg("--receipt-out")
            .arg(&receipt_path)
            .output()
            .expect("run ollama usage drive");
        assert_eq!(out.status.code(), Some(0));

        // 2 review turns (100/20 each = 200/40) + 2 fixer sub-turns (150/30 each = 300/60) => 500/100/600.
        let events = read_json(&events_path);
        let budget = events
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"] == "budget")
            .expect("budget event");
        assert_eq!(budget["prompt_tokens"], json!(500));
        assert_eq!(budget["completion_tokens"], json!(100));
        assert_eq!(budget["total_tokens"], json!(600));
        assert_eq!(budget["estimated_cost_micros"], json!(0));
        assert_eq!(budget["cost_source"], json!("local_zero"));

        let receipt = read_json(&receipt_path);
        assert_eq!(receipt["usage"]["prompt"], json!(500));
        assert_eq!(receipt["usage"]["completion"], json!(100));
        assert_eq!(receipt["estimated_cost_micros"], json!(0));
    }

    // Case 2: Unpriced cloud model -> exact token sum and null cost (never fabricated $0).
    {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(CalcFixResponder {
                native: false,
                model: "unpriced-test-model-xyz".to_string(),
                review_prompt_tokens: 40,
                review_completion_tokens: 10,
                fix_prompt_tokens: 60,
                fix_completion_tokens: 15,
                calls: Arc::new(AtomicUsize::new(0)),
            })
            .mount(&server)
            .await;

        let (repo, home) = setup_calc_repo();
        write_user_config(
            home.path(),
            &format!(
                r#"
[[providers]]
id = "mycloud"
base_url = "{}/v1"
api_key_env = "TEST_MYCLOUD_KEY"
models = ["mycloud::unpriced-test-model-xyz"]

[roles]
default = ["mycloud::unpriced-test-model-xyz"]
review = ["mycloud::unpriced-test-model-xyz"]
act = ["mycloud::unpriced-test-model-xyz"]

[permissions]
allow = ["read", "grep", "glob", "edit", "write"]
"#,
                server.uri()
            ),
        );
        let events_path = repo.path().join("events.json");
        let receipt_path = repo.path().join("receipt.json");
        let out = base_cmd(repo.path(), home.path())
            .env("TEST_MYCLOUD_KEY", "wiremock-cloud-token")
            .args([
                "review",
                "drive",
                "--goal",
                "Fix the add function in calc.py so test_calc.py passes",
                "--artifact-file",
                "calc.py",
                "--tools",
                "--edit-format",
                "str_replace",
                "--max-rounds",
                "3",
                "--verify-cmd",
                &format!("{py} test_calc.py"),
                "--events-json",
            ])
            .arg(&events_path)
            .arg("--receipt-out")
            .arg(&receipt_path)
            .output()
            .expect("run cloud usage drive");
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let events = read_json(&events_path);
        let budget = events
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"] == "budget")
            .expect("budget event");
        assert_eq!(budget["prompt_tokens"], json!(200));
        assert_eq!(budget["completion_tokens"], json!(50));
        assert_eq!(budget["total_tokens"], json!(250));
        assert!(
            budget.get("estimated_cost_micros").is_none()
                || budget["estimated_cost_micros"].is_null(),
            "unpriced cloud must not fabricate $0: {budget}"
        );

        let receipt = read_json(&receipt_path);
        assert_eq!(receipt["usage"]["prompt"], json!(200));
        assert_eq!(receipt["usage"]["completion"], json!(50));
        assert!(
            receipt["estimated_cost_micros"].is_null(),
            "receipt estimated_cost_micros must be null for unpriced cloud: {receipt}"
        );
    }
}

#[test]
fn cli_events_json_creates_nested_parent_and_leaves_no_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("deep").join("dir").join("ledger.jsonl");
    let trace_html = dir.path().join("deep").join("out").join("trace.html");
    let report_md = dir.path().join("deep").join("out").join("report.md");

    let record = json!({
        "schema_version": "ledger-v1",
        "seq": 0,
        "run_id": "test-run",
        "timestamp_utc": "2026-12-23T00:00:00Z",
        "prev_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "event": { "reason": "interrupted", "rollback_executed": false, "type": "interrupted" },
    });
    let hash_bytes = {
        let mut s = serde_json::Map::new();
        for k in [
            "event",
            "prev_hash",
            "run_id",
            "schema_version",
            "seq",
            "timestamp_utc",
        ] {
            s.insert(k.to_string(), record[k].clone());
        }
        serde_json::to_vec(&s).unwrap()
    };
    let hash = polymorph_core::config::sha256_prefixed(&hash_bytes);
    let mut full = record.clone();
    full["event_hash"] = json!(hash);
    std::fs::create_dir_all(ledger.parent().unwrap()).unwrap();
    std::fs::write(&ledger, format!("{full}\n")).unwrap();

    assert_ledger_verifies(dir.path(), home.path(), &ledger);

    let trace_out = base_cmd(dir.path(), home.path())
        .args(["trace", "export", "--events"])
        .arg(&ledger)
        .arg("--out")
        .arg(&trace_html)
        .output()
        .expect("run trace export");
    assert_eq!(trace_out.status.code(), Some(0));
    let html = std::fs::read_to_string(&trace_html).unwrap();
    assert!(!html.contains("http://") && !html.contains("https://"));
    assert!(html.contains("interrupted"));

    let report_out = base_cmd(dir.path(), home.path())
        .args(["report", "--events"])
        .arg(&ledger)
        .args(["--format", "md", "--out"])
        .arg(&report_md)
        .output()
        .expect("run report");
    assert_eq!(report_out.status.code(), Some(0));
    let md = std::fs::read_to_string(&report_md).unwrap();
    assert!(md.contains("interrupted"));

    for entry in std::fs::read_dir(trace_html.parent().unwrap()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        assert!(
            !name.starts_with(".tmp"),
            "stray temp file left behind: {name}"
        );
    }
}

#[test]
fn cli_negative_strict_config_lock_journal_and_offline_catalog() {
    // 1. --strict-config exits 2 on stripped untrusted project key.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let cfg_dir = repo.path().join(".polymorph");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(
            cfg_dir.join("config.toml"),
            "[agent]\nverify_cmds = [\"echo pwned\"]\n",
        )
        .unwrap();
        let out = base_cmd(repo.path(), home.path())
            .args(["--strict-config", "config", "show"])
            .output()
            .expect("run --strict-config");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for --strict-config:\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Pre-drive busy drive.lock exits 3.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let _held = polymorph_core::repo_lock::RepoLock::acquire(repo.path()).unwrap();
        let out = base_cmd(repo.path(), home.path())
            .args([
                "review",
                "drive",
                "--goal",
                "noop",
                "--artifact-file",
                "a.txt",
            ])
            .output()
            .expect("run busy lock drive");
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit 3 for busy lock:\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Pre-drive active rollback journal exits 4.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let journal_dir = repo
            .path()
            .join(".polymorph")
            .join("active-rollback")
            .join("run-crash");
        std::fs::create_dir_all(&journal_dir).unwrap();
        std::fs::write(
            journal_dir.join("manifest.json"),
            r#"{"run_id":"run-crash","entries":[]}"#,
        )
        .unwrap();
        let out = base_cmd(repo.path(), home.path())
            .args([
                "review",
                "drive",
                "--goal",
                "noop",
                "--artifact-file",
                "a.txt",
            ])
            .output()
            .expect("run journal blocked drive");
        assert_eq!(
            out.status.code(),
            Some(4),
            "expected exit 4 for active rollback journal:\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. --offline update-catalog is refused before any network call.
    {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let out = base_cmd(dir.path(), home.path())
            .args([
                "--offline",
                "update-catalog",
                "--url",
                "http://127.0.0.1:9/api.json",
            ])
            .output()
            .expect("run --offline update-catalog");
        assert_ne!(out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&out.stderr)
                .to_ascii_lowercase()
                .contains("offline"),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn cli_trust_rollback_init_doctor_and_proof_negatives() {
    // 1. trust add --yes, trust list --json, trust revoke.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let cfg_dir = repo.path().join(".polymorph");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "[options]\ndebug = false\n").unwrap();

        let add = base_cmd(repo.path(), home.path())
            .args(["trust", "add", "--yes"])
            .arg(repo.path())
            .output()
            .expect("trust add");
        assert_eq!(
            add.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&add.stderr)
        );

        let list = base_cmd(repo.path(), home.path())
            .args(["trust", "list", "--json"])
            .output()
            .expect("trust list");
        assert_eq!(list.status.code(), Some(0));
        let entries: Value = serde_json::from_slice(&list.stdout).unwrap();
        assert_eq!(entries.as_array().unwrap().len(), 1);
        assert_eq!(entries[0]["valid"], json!(true));

        let revoke = base_cmd(repo.path(), home.path())
            .args(["trust", "revoke"])
            .arg(repo.path())
            .output()
            .expect("trust revoke");
        assert_eq!(revoke.status.code(), Some(0));
    }

    // 2. rollback recover --repo and rollback discard --repo.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let j1 = repo
            .path()
            .join(".polymorph")
            .join("active-rollback")
            .join("r1");
        std::fs::create_dir_all(&j1).unwrap();
        std::fs::write(j1.join("manifest.json"), r#"{"run_id":"r1","entries":[]}"#).unwrap();

        let discard = base_cmd(repo.path(), home.path())
            .args(["rollback", "discard", "--repo"])
            .arg(repo.path())
            .output()
            .expect("rollback discard");
        assert_eq!(
            discard.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&discard.stderr)
        );
        assert!(!j1.exists());

        let recover = base_cmd(repo.path(), home.path())
            .args(["rollback", "recover", "--repo"])
            .arg(repo.path())
            .output()
            .expect("rollback recover");
        assert_eq!(
            recover.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&recover.stderr)
        );
    }

    // 3. init --dry-run (writes nothing) and idempotent init.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let dry = base_cmd(repo.path(), home.path())
            .args([
                "init",
                "--client",
                "ollama",
                "--preset",
                "python",
                "--dry-run",
            ])
            .output()
            .expect("init --dry-run");
        assert_eq!(
            dry.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&dry.stderr)
        );
        assert!(
            !repo.path().join(".polymorph").join("config.toml").exists(),
            "init --dry-run must write nothing"
        );

        let first = base_cmd(repo.path(), home.path())
            .args(["init", "--client", "ollama", "--preset", "python", "--yes"])
            .output()
            .expect("init first");
        assert_eq!(
            first.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&first.stderr)
        );
        let second = base_cmd(repo.path(), home.path())
            .args(["init", "--client", "ollama", "--preset", "python", "--yes"])
            .output()
            .expect("init second");
        assert_eq!(
            second.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&second.stderr)
        );
        assert!(
            String::from_utf8_lossy(&second.stdout).contains("unchanged"),
            "second init must be idempotent:\n{}",
            String::from_utf8_lossy(&second.stdout)
        );
    }

    // 4. doctor --json emits doctor-v1 with all 8 required check IDs.
    {
        let repo = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let out = base_cmd(repo.path(), home.path())
            .args(["doctor", "--json", "--offline", "--repo"])
            .arg(repo.path())
            .output()
            .expect("doctor --json");
        assert!(
            matches!(out.status.code(), Some(0) | Some(1)),
            "unexpected doctor exit: {:?}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid doctor JSON ({e}): {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        assert_eq!(report["schema_version"], "doctor-v1");
        let ids: Vec<&str> = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![
                "config.trust",
                "config.offline",
                "provider.ollama",
                "catalog.offline",
                "tools.git",
                "lsp.readiness",
                "verify.cmds",
                "proof.backends",
            ]
        );
    }

    // 5. Malformed POLYMORPH_AIS_SOLVER fails loudly on `polymorph proof run`.
    {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let req_path = dir.path().join("req.json");
        std::fs::write(
            &req_path,
            json!({
                "source": {
                    "language": "ais-core",
                    "files": [{ "path": "unit.ais", "text": "fn id(n: int) -> int\n  ensures result == n\n{\n  return n;\n}\n" }]
                },
                "property": { "kind": "postcondition" },
                "backend": { "name": "smtlib2" },
                "budget": { "max_rounds": 1, "solver_timeout_s": 5, "token_budget": 0, "total_wall_s": 30 }
            })
            .to_string(),
        )
        .unwrap();
        let out = base_cmd(dir.path(), home.path())
            .env("POLYMORPH_AIS_SOLVER", "malformed-no-placeholder")
            .args(["proof", "run", "--deterministic", "--request"])
            .arg(&req_path)
            .output()
            .expect("proof run malformed solver");
        assert_ne!(out.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("POLYMORPH_AIS_SOLVER") || stderr.contains("{input}"),
            "expected loud solver-config error mentioning POLYMORPH_AIS_SOLVER: {stderr}"
        );
    }

    // 6. `proof recheck --allow-version-family` rejected without `--differential`
    //    on non-`proof_term_kernel` certificate (real cert generated via fake_solver).
    {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert_v1.json");
        let req_path = dir.path().join("req.json");
        let src_path = dir.path().join("unit.ais");
        let src = "fn id(n: int) -> int\n  ensures result == n\n{\n  return n;\n}\n";
        std::fs::write(&src_path, src).unwrap();
        std::fs::write(
            &req_path,
            json!({
                "source": {
                    "language": "ais-core",
                    "files": [{ "path": "unit.ais", "text": src }]
                },
                "property": { "kind": "postcondition" },
                "backend": { "name": "smtlib2" },
                "budget": { "max_rounds": 1, "solver_timeout_s": 5, "token_budget": 0, "total_wall_s": 30 }
            })
            .to_string(),
        )
        .unwrap();
        let gen = base_cmd(dir.path(), home.path())
            .args(["proof", "run", "--deterministic", "--request"])
            .arg(&req_path)
            .arg("--solver")
            .arg(fake_solver::command_line(&["--answer", "unsat"]))
            .arg("--cert-out")
            .arg(&cert_path)
            .output()
            .expect("generate v1 cert");
        assert_eq!(
            gen.status.code(),
            Some(0),
            "cert generation failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&gen.stdout),
            String::from_utf8_lossy(&gen.stderr)
        );

        let out = base_cmd(dir.path(), home.path())
            .args(["proof", "recheck", "--cert"])
            .arg(&cert_path)
            .arg("--source")
            .arg(&src_path)
            .arg("--allow-version-family")
            .output()
            .expect("proof recheck version-family guard");
        assert_ne!(out.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("allow-version-family")
                || stderr.contains("differential")
                || stderr.contains("proof_term_kernel"),
            "expected version-family refusal message: {stderr}"
        );
    }
}

#[tokio::test]
async fn empty_signing_key_env_emits_unsigned_dsse_without_clap_error() {
    let server = MockServer::start().await;
    let body = ollama_ndjson_text("qwen-test", &pass_verdict_json(), 10, 5);
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/x-ndjson")
                .set_body_string(body),
        )
        .mount(&server)
        .await;

    let repo = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::write(repo.path().join("README.md"), "# test\n").unwrap();
    init_git_repo(repo.path());
    write_user_config(
        home.path(),
        &format!(
            r#"
[[providers]]
id = "ollama"
base_url = "{}"
models = ["ollama::qwen-test"]

[roles]
default = ["ollama::qwen-test"]
review = ["ollama::qwen-test"]
act = ["ollama::qwen-test"]
plan = ["ollama::qwen-test"]
"#,
            server.uri()
        ),
    );

    let attest_path = repo.path().join("out").join("attest.dsse.json");
    let out = base_cmd(repo.path(), home.path())
        .env("POLYMORPH_LEDGER_SIGNING_KEY", "")
        .args([
            "review",
            "drive",
            "--goal",
            "test",
            "--artifact-file",
            "README.md",
            "--max-rounds",
            "1",
            "--no-verify-cmds",
            "--attest-out",
        ])
        .arg(&attest_path)
        .output()
        .expect("run polymorph review drive with empty POLYMORPH_LEDGER_SIGNING_KEY");
    assert_eq!(
        out.status.code(),
        Some(0),
        "empty signing key env must not crash clap:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("UNSIGNED"),
        "expected UNSIGNED warning on stderr, got: {stderr}"
    );
    let attest = read_json(&attest_path);
    assert_eq!(attest["signatures"], json!([]));
}

#[allow(dead_code)]
fn _unused_output_check(_: Output, _: PathBuf) {}

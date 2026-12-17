//! End-to-end flow over the real binary: init -> serve (with dashboard) ->
//! block path -> approve path -> verify path -> compile/load/activate.
//!
//! Runs against a temp working dir, temp HOME/USERPROFILE, and a temp SQLite
//! database so it never touches the developer's real install.

use serde_json::{Value as JsonValue, json};
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn cli(work: &Path, home: &Path, db_url: &str, args: &[&str], stdin: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chaperone"));
    cmd.args(args)
        .current_dir(work)
        .env("CHAPERONE_DATABASE_URL", db_url)
        .env("USERPROFILE", home)
        .env("HOME", home)
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .env_remove("GROQ_API_KEY")
        .env_remove("GEMINI_API_KEY");
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn chaperone");
    if let Some(input) = stdin {
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait chaperone")
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: status={:?}\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn post_json(agent: &ureq::Agent, url: &str, token: &str, body: &JsonValue) -> (u16, JsonValue) {
    match agent
        .post(url)
        .header("Authorization", &format!("Bearer {token}"))
        .send_json(body.clone())
    {
        Ok(mut r) => {
            let status = r.status().as_u16();
            let v = r.body_mut().read_json().unwrap_or(JsonValue::Null);
            (status, v)
        }
        Err(ureq::Error::StatusCode(code)) => (code, JsonValue::Null),
        Err(e) => panic!("POST {url} failed: {e}"),
    }
}

fn get_json(agent: &ureq::Agent, url: &str, token: &str) -> (u16, JsonValue) {
    match agent
        .get(url)
        .header("Authorization", &format!("Bearer {token}"))
        .call()
    {
        Ok(mut r) => {
            let status = r.status().as_u16();
            let v = r.body_mut().read_json().unwrap_or(JsonValue::Null);
            (status, v)
        }
        Err(ureq::Error::StatusCode(code)) => (code, JsonValue::Null),
        Err(e) => panic!("GET {url} failed: {e}"),
    }
}

fn decision(
    agent: &ureq::Agent,
    base: &str,
    request_id: &str,
    tool: &str,
    params: JsonValue,
    escalation_id: Option<&str>,
) -> JsonValue {
    let body = json!({
        "request_id": request_id,
        "agent_id": "support_agent",
        "tool": tool,
        "params": params,
        "context": {
            "session_id": null,
            "surface": "claude_code",
            "delegation_depth": 0,
            "request_time": "2026-08-25T14:00:00Z"
        },
        "escalation_id": escalation_id
    });
    let (status, v) = post_json(
        agent,
        &format!("{base}/v1/decisions"),
        "demo-agent-token",
        &body,
    );
    assert_eq!(status, 200, "decision HTTP status (body {v})");
    v
}

#[test]
fn core_flow_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work = tmp.path().join("work");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&work).expect("work dir");
    std::fs::create_dir_all(home.join(".claude")).expect("home/.claude");
    let db_path = work.join("chaperone.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. init: DB + genesis + starter pack + agents + tokens + hook wiring.
    let init = cli(&work, &home, &db_url, &["init", "--no-autostart"], None);
    assert_ok(&init, "init");
    assert!(
        home.join(".claude/settings.json").is_file(),
        "hook wiring written under temp HOME"
    );
    assert!(
        work.join(".cursor/hooks.json").is_file(),
        "cursor hooks written in temp cwd"
    );

    // 2. serve with a runtime dashboard directory.
    let dash = tmp.path().join("dashboard");
    std::fs::create_dir_all(dash.join("assets")).expect("dashboard assets dir");
    std::fs::write(
        dash.join("index.html"),
        "<html><body>chaperone-e2e-dashboard</body></html>",
    )
    .expect("index.html");
    std::fs::write(dash.join("assets/app.js"), "console.log('e2e');").expect("asset");
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let child = Command::new(env!("CARGO_BIN_EXE_chaperone"))
        .args([
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--dashboard-dir",
            dash.to_str().expect("dashboard path"),
        ])
        .current_dir(&work)
        .env("CHAPERONE_DATABASE_URL", &db_url)
        .env("USERPROFILE", &home)
        .env("HOME", &home)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn chaperone serve");
    let _guard = ServerGuard(child);

    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .new_agent();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(r) = agent.get(&format!("{base}/healthz")).call()
            && r.status().as_u16() == 200
        {
            break;
        }
        if Instant::now() >= deadline {
            panic!("server did not become healthy at {base}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // 3. Dashboard is served (root + SPA fallback), API stays intact.
    let mut root = agent
        .get(&format!("{base}/"))
        .call()
        .expect("dashboard root");
    assert_eq!(root.status().as_u16(), 200);
    let html = root.body_mut().read_to_string().expect("html body");
    assert!(html.contains("chaperone-e2e-dashboard"));
    let mut spa = agent
        .get(&format!("{base}/inbox/esc_123"))
        .call()
        .expect("spa fallback");
    assert_eq!(spa.status().as_u16(), 200);
    assert!(
        spa.body_mut()
            .read_to_string()
            .expect("spa body")
            .contains("chaperone-e2e-dashboard")
    );

    // 4. Block path: destructive shell command -> BLOCK with a rule id.
    let blocked = decision(
        &agent,
        &base,
        "req_block_1",
        "shell.exec",
        json!({"command": "rm -rf /"}),
        None,
    );
    assert_eq!(blocked["decision"], "BLOCK");
    assert_eq!(blocked["reason_code"], "RULE_MATCH");
    assert!(
        blocked["determining_rule_ids"]
            .as_array()
            .expect("rule ids array")
            .iter()
            .any(|r| r == "s-block-destructive")
    );

    // 5. Approve path: force push escalates -> human approves -> retry allows.
    let escalated = decision(
        &agent,
        &base,
        "req_escalate_1",
        "git.push",
        json!({"force": true}),
        None,
    );
    assert_eq!(escalated["decision"], "ESCALATE");
    let esc_id = escalated["escalation_id"]
        .as_str()
        .expect("escalation id")
        .to_string();
    assert!(esc_id.starts_with("esc_"));

    let (status, _) = post_json(
        &agent,
        &format!("{base}/v1/escalations/{esc_id}/resolve"),
        "dev-token",
        &json!({"resolution": "approve", "resolver": "e2e", "note": "ok"}),
    );
    assert_eq!(status, 200, "resolve escalation");

    let allowed = decision(
        &agent,
        &base,
        "req_retry_1",
        "git.push",
        json!({"force": true}),
        Some(&esc_id),
    );
    assert_eq!(allowed["decision"], "ALLOW");
    assert_eq!(allowed["reason_code"], "ESCALATION_APPROVED");

    // 6. Verify path: the chain includes the RESOLVED entry and verifies OK.
    let (status, entries) = get_json(
        &agent,
        &format!("{base}/v1/ledger/entries?after_seq=0&limit=100"),
        "dev-token",
    );
    assert_eq!(status, 200);
    let list = entries["entries"].as_array().expect("entries array");
    let resolved = list
        .iter()
        .find(|e| e["entry_type"] == "ESCALATION_RESOLVED" && e["escalation_id"] == esc_id.as_str())
        .expect("ESCALATION_RESOLVED ledger entry");
    assert_eq!(resolved["decision"], "APPROVED");
    assert_eq!(resolved["reason_code"], "ESCALATION_APPROVED");
    let (status, verify) = get_json(&agent, &format!("{base}/v1/ledger/verify"), "dev-token");
    assert_eq!(status, 200);
    assert_eq!(verify["status"], "ok");

    // 7. Compile (fixture, offline) -> draft -> activate via API -> immediate
    //    effect (cache invalidated, no TTL wait).
    let echo_before = decision(
        &agent,
        &base,
        "req_echo_before",
        "shell.exec",
        json!({"command": "echo hi"}),
        None,
    );
    assert_eq!(echo_before["decision"], "BLOCK");

    let sop_path = work.join("refund-sop.md");
    std::fs::write(
        &sop_path,
        "# Echo SOP\nAllow the agent to run `echo hi` for diagnostics.\n",
    )
    .expect("sop");
    let fixture_ir = json!({
        "ir_version": "1",
        "policy_id": "refund-sop",
        "version": 1,
        "description": "Allow echo hi for diagnostics",
        "rules": [{
            "rule_id": "allow-echo",
            "description": "allow echo hi",
            "effect": "allow",
            "target": {"tools": ["shell.exec"]},
            "condition": {
                "op": "eq",
                "left": {"param": "command"},
                "right": {"value": "echo hi"}
            }
        }]
    });
    std::fs::write(
        format!("{}.ir.json", sop_path.display()),
        serde_json::to_string_pretty(&fixture_ir).unwrap(),
    )
    .expect("fixture IR");
    let compile = cli(
        &work,
        &home,
        &db_url,
        &[
            "policy",
            "compile",
            sop_path.to_str().expect("sop path"),
            "--provider",
            "fixture",
        ],
        Some("approve\n"),
    );
    assert_ok(&compile, "policy compile");
    assert!(
        String::from_utf8_lossy(&compile.stdout).contains("draft saved"),
        "compile output: {}",
        String::from_utf8_lossy(&compile.stdout)
    );

    // Stored draft: version pinned in both the row and the IR + raw SOP text.
    let (status, draft) = get_json(
        &agent,
        &format!("{base}/v1/policies/refund-sop/versions/1"),
        "dev-token",
    );
    assert_eq!(status, 200);
    assert_eq!(draft["version"], 1);
    assert_eq!(draft["status"], "draft");
    assert!(
        draft["raw_sop_text"]
            .as_str()
            .expect("raw sop text")
            .contains("Echo SOP")
    );
    let stored_ir: JsonValue =
        serde_json::from_str(draft["ir_json"].as_str().expect("ir_json")).expect("IR JSON");
    assert_eq!(
        stored_ir["version"], 1,
        "stored IR carries assigned version"
    );

    let (status, _) = post_json(
        &agent,
        &format!("{base}/v1/policies/refund-sop/activate"),
        "dev-token",
        &json!({"version": 1}),
    );
    assert_eq!(status, 200, "activate");

    let echo_after = decision(
        &agent,
        &base,
        "req_echo_after",
        "shell.exec",
        json!({"command": "echo hi"}),
        None,
    );
    assert_eq!(echo_after["decision"], "ALLOW");
    assert_eq!(echo_after["policy_id"], "refund-sop");
    assert_eq!(echo_after["policy_version"], 1);

    // 8. Hand-authored IR load: validates + transpiles + pins version 1.
    let load_path = work.join("load-sop.ir.json");
    let load_ir = json!({
        "ir_version": "1",
        "policy_id": "load-sop",
        "version": 1,
        "description": "Hand-authored allow rule",
        "rules": [{
            "rule_id": "allow-web",
            "description": "allow web fetch",
            "effect": "allow",
            "target": {"tools": ["web.fetch"]}
        }]
    });
    std::fs::write(&load_path, serde_json::to_string_pretty(&load_ir).unwrap()).expect("load IR");
    let load = cli(
        &work,
        &home,
        &db_url,
        &["policy", "load", load_path.to_str().expect("load path")],
        None,
    );
    assert_ok(&load, "policy load");
    let (status, loaded) = get_json(
        &agent,
        &format!("{base}/v1/policies/load-sop/versions/1"),
        "dev-token",
    );
    assert_eq!(status, 200);
    assert_eq!(loaded["version"], 1);
    let loaded_ir: JsonValue =
        serde_json::from_str(loaded["ir_json"].as_str().expect("ir_json")).expect("IR JSON");
    assert_eq!(
        loaded_ir["version"], 1,
        "loaded IR carries assigned version"
    );

    // The chain is still valid after all of the above.
    let (status, verify) = get_json(&agent, &format!("{base}/v1/ledger/verify"), "dev-token");
    assert_eq!(status, 200);
    assert_eq!(verify["status"], "ok");
    assert!(verify["entries"].as_u64().unwrap() >= 4);
}

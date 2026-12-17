//! End-to-end hook flow over the real binary: serve + policy load ->
//! `chaperone hook` with real Claude Code / Cursor event shapes -> block,
//! allow, escalate (no-console / bounded prompt ticket), approve, retry allow,
//! ledger verify. Also asserts host-specific output envelopes.

use serde_json::{Value as JsonValue, json};
use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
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
        Err(e) => panic!("GET {url} failed: {e}"),
    }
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
        Err(e) => panic!("POST {url} failed: {e}"),
    }
}

/// Invoke `chaperone hook` with one event JSON on stdin. On Windows the child
/// is created without a console so the no-console path is deterministic; the
/// prompt bound is clamped to 1s as a fallback on console-attached hosts.
fn run_hook(work: &Path, home: &Path, base: &str, event: &JsonValue) -> (Option<i32>, JsonValue) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_chaperone"));
    cmd.args(["hook", "--prompt-bound-seconds", "1"])
        .current_dir(work)
        .env("CHAPERONE_URL", base)
        .env("CHAPERONE_API_TOKEN", "dev-token")
        .env("USERPROFILE", home)
        .env("HOME", home)
        .env_remove("CHAPERONE_AGENT_ID")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .env_remove("GROQ_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().expect("spawn chaperone hook");
    child
        .stdin
        .take()
        .expect("hook stdin")
        .write_all(event.to_string().as_bytes())
        .expect("write hook event");
    let out = child.wait_with_output().expect("wait hook");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: JsonValue = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "hook stdout is not JSON: {e}: {stdout:?}\nstderr={}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), v)
}

fn extract_esc_id(text: &str) -> String {
    let start = text.find("esc_").expect("escalation id in message");
    let rest = &text[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(rest.len());
    rest[..end].to_string()
}

fn pending_files(home: &Path) -> usize {
    let dir: PathBuf = home.join(".chaperone").join("hook-pending");
    std::fs::read_dir(dir)
        .map(|entries| entries.count())
        .unwrap_or(0)
}

/// Real Claude Code PreToolUse event shape (includes PascalCase
/// `hook_event_name`; Claude Code 2.1.220).
fn claude_event(tool_name: &str, tool_input: JsonValue, session: &str) -> JsonValue {
    json!({
        "session_id": session,
        "transcript_path": "/tmp/transcript.jsonl",
        "cwd": "/work",
        "permission_mode": "bypassPermissions",
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_use_id": "toolu_e2e"
    })
}

#[test]
fn hook_flow_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work = tmp.path().join("work");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&work).expect("work dir");
    std::fs::create_dir_all(home.join(".claude")).expect("home/.claude");
    let db_path = work.join("chaperone.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. init + an escalate rule for forced shell pushes (starter-safety
    //    already blocks rm -rf and allows git status).
    let init = cli(&work, &home, &db_url, &["init", "--no-autostart"], None);
    assert_ok(&init, "init");
    let ir_path = work.join("hook-escalate.ir.json");
    let ir = json!({
        "ir_version": "1",
        "policy_id": "hook-demo",
        "version": 1,
        "description": "escalate forced pushes issued through the shell",
        "rules": [{
            "rule_id": "escalate-push",
            "description": "force push requires approval",
            "effect": "escalate",
            "target": {"tools": ["shell.exec"]},
            "condition": {
                "op": "matches",
                "left": {"param": "command"},
                "pattern": "^git push*$"
            }
        }]
    });
    std::fs::write(&ir_path, serde_json::to_string_pretty(&ir).unwrap()).expect("IR file");
    let load = cli(
        &work,
        &home,
        &db_url,
        &["policy", "load", ir_path.to_str().expect("IR path")],
        None,
    );
    assert_ok(&load, "policy load");

    // 2. serve.
    let dash = tmp.path().join("dashboard");
    std::fs::create_dir_all(&dash).expect("dash dir");
    std::fs::write(dash.join("index.html"), "<html></html>").expect("index");
    let port = free_port();
    let base = format!("http://127.0.0.1:{port}");
    let _serve = ServerGuard(
        Command::new(env!("CARGO_BIN_EXE_chaperone"))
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
            .expect("spawn serve"),
    );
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

    // 3. Claude Code BLOCK: rm -rf / → nested hookSpecificOutput deny, exit 2.
    let block_event = claude_event("Bash", json!({"command": "rm -rf /"}), "s-block");
    let (code, v) = run_hook(&work, &home, &base, &block_event);
    assert_eq!(code, Some(2), "Claude Code deny exit code");
    assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PreToolUse");
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .expect("deny reason");
    assert!(
        reason.contains("Chaperone BLOCK:") && reason.contains("RULE_MATCH"),
        "got: {reason}"
    );

    // 4. Claude Code ALLOW: git status → nested allow, exit 0.
    let allow_event = claude_event("Bash", json!({"command": "git status"}), "s-allow");
    let (code, v) = run_hook(&work, &home, &base, &allow_event);
    assert_eq!(code, Some(0), "Claude Code allow exit code");
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "allow");

    // 5. Cursor BLOCK: beforeShellExecution → flat {permission: deny}, exit 2.
    let cursor_shell = json!({
        "conversation_id": "c-1",
        "generation_id": "g-1",
        "hook_event_name": "beforeShellExecution",
        "cursor_version": "1.7.2",
        "workspace_roots": ["/work"],
        "command": "rm -rf /",
        "cwd": "/work"
    });
    let (code, v) = run_hook(&work, &home, &base, &cursor_shell);
    assert_eq!(code, Some(2), "Cursor deny exit code");
    assert_eq!(v["permission"], "deny");
    assert!(
        v["user_message"]
            .as_str()
            .expect("user_message")
            .contains("Chaperone BLOCK:")
    );

    // 6. Cursor preToolUse: Shell → normalized shell.exec, flat deny envelope.
    let cursor_pre = json!({
        "conversation_id": "c-2",
        "hook_event_name": "preToolUse",
        "cursor_version": "1.7.2",
        "workspace_roots": ["/work"],
        "tool_name": "Shell",
        "tool_input": {"command": "rm -rf /"}
    });
    let (code, v) = run_hook(&work, &home, &base, &cursor_pre);
    assert_eq!(code, Some(2));
    assert_eq!(v["permission"], "deny");
    assert!(
        v.get("hookSpecificOutput").is_none(),
        "Cursor flat envelope"
    );

    // 7. Cursor ALLOW: git status → flat allow, exit 0.
    let cursor_allow = json!({
        "hook_event_name": "beforeShellExecution",
        "cursor_version": "1.7.2",
        "workspace_roots": ["/work"],
        "command": "git status",
        "cwd": "/work"
    });
    let (code, v) = run_hook(&work, &home, &base, &cursor_allow);
    assert_eq!(code, Some(0));
    assert_eq!(v["permission"], "allow");

    // 8. ESCALATE: forced push → deny with ticket (no console / bounded prompt)
    //    and the pending ticket is persisted for a late-approval retry.
    let escalate_event = claude_event(
        "Bash",
        json!({"command": "git push --force origin main"}),
        "s-escalate",
    );
    let (code, v) = run_hook(&work, &home, &base, &escalate_event);
    assert_eq!(code, Some(2), "escalate deny exit code: {v}");
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .expect("escalate reason");
    assert!(
        reason.contains("CHAPERONE_ESCALATED"),
        "expected escalated ticket in reason, got: {reason}"
    );
    let esc_id = extract_esc_id(reason);
    assert!(esc_id.starts_with("esc_"));
    assert_eq!(pending_files(&home), 1, "pending ticket persisted");

    let (status, rows) = get_json(&agent, &format!("{base}/v1/escalations"), "dev-token");
    assert_eq!(status, 200);
    let pending = rows.as_array().expect("escalations array");
    assert_eq!(pending.len(), 1, "one pending escalation: {rows}");
    assert_eq!(pending[0]["escalation_id"], esc_id.as_str());

    // 9. Retry BEFORE approval: remembered ticket sent → ESCALATION_DENIED
    //    (pending = silence = deny), ticket stays remembered.
    let (code, v) = run_hook(&work, &home, &base, &escalate_event);
    assert_eq!(code, Some(2));
    let reason = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .expect("pending retry reason");
    assert!(reason.contains("ESCALATION_DENIED"), "got: {reason}");
    assert_eq!(pending_files(&home), 1, "ticket kept while pending");

    // 10. Approve via inbox; identical retry → ALLOW, ticket cleared.
    let (status, _) = post_json(
        &agent,
        &format!("{base}/v1/escalations/{esc_id}/resolve"),
        "dev-token",
        &json!({"resolution": "approve", "resolver": "e2e-hook", "note": "ok"}),
    );
    assert_eq!(status, 200, "resolve escalation");

    let (code, v) = run_hook(&work, &home, &base, &escalate_event);
    assert_eq!(code, Some(0), "approved retry allow: {v}");
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "allow");
    assert_eq!(pending_files(&home), 0, "ticket cleared after ALLOW");

    // 11. Ledger: chain verifies and contains the full escalation story plus
    //     the block/allow decisions from both hosts.
    let (status, verify) = get_json(&agent, &format!("{base}/v1/ledger/verify"), "dev-token");
    assert_eq!(status, 200);
    assert_eq!(verify["status"], "ok");
    let (status, entries) = get_json(
        &agent,
        &format!("{base}/v1/ledger/entries?after_seq=0&limit=200"),
        "dev-token",
    );
    assert_eq!(status, 200);
    let list = entries["entries"].as_array().expect("entries array");
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "BLOCK"
            && e["tool"] == "shell.exec"
            && e["reason_code"] == "RULE_MATCH"),
        "block decision ledgered"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "ALLOW"
            && e["tool"] == "shell.exec"
            && e["reason_code"] == "RULE_MATCH"),
        "allow decision ledgered"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "ESCALATE"
            && e["escalation_id"] == esc_id.as_str()
            && e["tool"] == "shell.exec"),
        "ESCALATE entry linked to ticket"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "ESCALATION_RESOLVED"
            && e["decision"] == "APPROVED"
            && e["escalation_id"] == esc_id.as_str()),
        "ESCALATION_RESOLVED(APPROVED)"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "ALLOW"
            && e["reason_code"] == "ESCALATION_APPROVED"
            && e["escalation_id"] == esc_id.as_str()),
        "approved retry ALLOW linked to ticket"
    );
}

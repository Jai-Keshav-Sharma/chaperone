//! End-to-end stdio shim flow over the real binary: `init --demo` wiring ->
//! `chaperone shim -- chaperone mock-stripe --stdio` -> allow / block /
//! escalate / approve / retry / ledger.
//!
//! Runs against a temp working dir, temp HOME/USERPROFILE, and a temp SQLite
//! database so it never touches the developer's real install.

use serde_json::{Value as JsonValue, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ShimGuard {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<String>,
}

impl ShimGuard {
    fn spawn(mut cmd: Command) -> Self {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn chaperone shim");
        let stdin = child.stdin.take().expect("shim stdin");
        let stdout = child.stdout.take().expect("shim stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if tx.send(line.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        ShimGuard { child, stdin, rx }
    }

    fn send_line(&mut self, msg: &JsonValue) {
        writeln!(
            self.stdin,
            "{}",
            serde_json::to_string(msg).expect("serialize")
        )
        .expect("write shim stdin");
        self.stdin.flush().expect("flush shim stdin");
    }

    fn send(&mut self, msg: &JsonValue) -> JsonValue {
        self.send_line(msg);
        let line = self
            .rx
            .recv_timeout(Duration::from_secs(10))
            .expect("shim response within 10s");
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("invalid JSON from shim: {e}: {line:?}"))
    }
}

impl Drop for ShimGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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

fn tool_call(id: u64, amount: i64, customer: &str) -> JsonValue {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": "stripe.refunds.create",
            "arguments": {"amount": amount, "customer_id": customer}
        }
    })
}

fn extract_esc_id(message: &str) -> String {
    let start = message.find("(esc_").expect("escalation id marker") + 1;
    let rest = &message[start..];
    let end = rest.find(',').expect("comma after escalation id");
    rest[..end].to_string()
}

#[test]
fn shim_stdio_flow_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work = tmp.path().join("work");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&work).expect("work dir");
    std::fs::create_dir_all(home.join(".claude")).expect("home/.claude");
    let db_path = work.join("chaperone.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. init --demo: DB + starter pack + agents/keys + hook wiring + MCP configs.
    let init = cli(
        &work,
        &home,
        &db_url,
        &["init", "--demo", "--no-autostart"],
        None,
    );
    assert_ok(&init, "init --demo");
    for rel in [".mcp.json", ".cursor/mcp.json"] {
        let text = std::fs::read_to_string(work.join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
        let cfg: JsonValue = serde_json::from_str(&text).expect("mcp config json");
        let entry = &cfg["mcpServers"]["mock-stripe-demo"];
        assert_eq!(entry["command"], "chaperone", "{rel}");
        assert_eq!(
            entry["args"],
            json!(["shim", "--", "chaperone", "mock-stripe", "--stdio"]),
            "{rel}"
        );
        assert_eq!(entry["env"]["CHAPERONE_AGENT_ID"], "support_agent", "{rel}");
    }

    // 2. Load a refund policy (offline hand-authored IR; active immediately).
    let ir_path = work.join("refund-policy.ir.json");
    let ir = json!({
        "ir_version": "1",
        "policy_id": "pol_refunds",
        "version": 1,
        "description": "Refund policy for the shim demo",
        "rules": [
            {
                "rule_id": "r-allow-small",
                "description": "allow refunds up to 200",
                "effect": "allow",
                "target": {"tools": ["stripe.refunds.create"], "agent_roles": ["support"]},
                "condition": {
                    "op": "lte",
                    "left": {"param": "amount"},
                    "right": {"value": 200}
                }
            },
            {
                "rule_id": "r-escalate-mid",
                "description": "escalate refunds above 200 up to 1000",
                "effect": "escalate",
                "target": {"tools": ["stripe.refunds.create"], "agent_roles": ["support"]},
                "condition": {
                    "op": "and",
                    "args": [
                        {"op": "gt", "left": {"param": "amount"}, "right": {"value": 200}},
                        {"op": "lte", "left": {"param": "amount"}, "right": {"value": 1000}}
                    ]
                }
            },
            {
                "rule_id": "r-block-large",
                "description": "block refunds over 1000",
                "effect": "block",
                "target": {"tools": ["stripe.refunds.create"], "agent_roles": ["support"]},
                "condition": {
                    "op": "gt",
                    "left": {"param": "amount"},
                    "right": {"value": 1000}
                }
            }
        ]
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

    // 3. serve (dashboard dir optional for this flow).
    let dash = tmp.path().join("dashboard");
    std::fs::create_dir_all(&dash).expect("dash dir");
    std::fs::write(dash.join("index.html"), "<html></html>").expect("index");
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
    let _server = ServerGuard(child);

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

    // 4. Spawn the shim around the mock-stripe stdio server.
    let bin = env!("CARGO_BIN_EXE_chaperone");
    let mut cmd = Command::new(bin);
    cmd.args(["shim", "--", bin, "mock-stripe", "--stdio"])
        .current_dir(&work)
        .env("CHAPERONE_DATABASE_URL", &db_url)
        .env("CHAPERONE_URL", &base)
        .env("CHAPERONE_AGENT_ID", "support_agent")
        .env("CHAPERONE_API_TOKEN", "dev-token")
        .env("USERPROFILE", &home)
        .env("HOME", &home);
    let mut shim = ShimGuard::spawn(cmd);

    // initialize + tools/list pass through untouched.
    let r = shim.send(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["serverInfo"]["name"], "mock-stripe");
    shim.send_line(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    let r = shim.send(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    assert_eq!(r["result"]["tools"][0]["name"], "stripe.refunds.create");

    // ALLOW: forwarded to the mock child, receipt returned.
    let r = shim.send(&tool_call(3, 50, "cus_allow"));
    assert_eq!(r["id"], 3);
    let text = r["result"]["content"][0]["text"]
        .as_str()
        .expect("refund receipt");
    assert!(
        text.contains("REFUND OK: $50.00 refunded to cus_allow"),
        "got: {text}"
    );

    // BLOCK: JSON-RPC tool error, never forwarded.
    let r = shim.send(&tool_call(4, 5000, "cus_block"));
    assert_eq!(r["id"], 4);
    assert_eq!(r["error"]["code"], -32000);
    let msg = r["error"]["message"].as_str().expect("block message");
    assert!(
        msg.contains("blocked by policy") && msg.contains("RULE_MATCH"),
        "got: {msg}"
    );

    // ESCALATE: structured tool error with the ticket.
    let r = shim.send(&tool_call(5, 450, "cus_mid"));
    assert_eq!(r["id"], 5);
    let msg = r["error"]["message"].as_str().expect("escalate message");
    assert!(
        msg.contains("CHAPERONE_ESCALATED: approval required"),
        "got: {msg}"
    );
    let esc_id = extract_esc_id(msg);
    assert!(esc_id.starts_with("esc_"));

    // A retry before approval re-sends the remembered ticket → fail-closed
    // ESCALATION_DENIED block, and the ticket stays remembered.
    let r = shim.send(&tool_call(6, 450, "cus_mid"));
    let msg = r["error"]["message"]
        .as_str()
        .expect("pending retry message");
    assert!(msg.contains("ESCALATION_DENIED"), "got: {msg}");

    // Approve through the API.
    let (status, _) = post_json(
        &agent,
        &format!("{base}/v1/escalations/{esc_id}/resolve"),
        "dev-token",
        &json!({"resolution": "approve", "resolver": "e2e-shim", "note": "ok"}),
    );
    assert_eq!(status, 200, "resolve escalation");

    // Retry the identical call after approval → remembered ticket consumed,
    // ALLOW, forwarded to the mock child.
    let r = shim.send(&tool_call(7, 450, "cus_mid"));
    assert_eq!(r["id"], 7);
    let text = r["result"]["content"][0]["text"]
        .as_str()
        .expect("refund receipt after approval");
    assert!(
        text.contains("REFUND OK: $450.00 refunded to cus_mid"),
        "got: {text}"
    );

    // Single-use: the consumed approval is forgotten; the same call escalates
    // again with a fresh ticket instead of replaying the old one.
    let r = shim.send(&tool_call(8, 450, "cus_mid"));
    let msg = r["error"]["message"]
        .as_str()
        .expect("fresh escalation message");
    assert!(
        msg.contains("CHAPERONE_ESCALATED: approval required"),
        "got: {msg}"
    );
    let esc_id_2 = extract_esc_id(msg);
    assert_ne!(esc_id_2, esc_id, "consumed approval must not be reused");

    // Ledger: chain verifies and records the complete escalation story.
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
            && e["decision"] == "ESCALATE"
            && e["escalation_id"] == esc_id.as_str()
            && e["tool"] == "stripe.refunds.create"),
        "ESCALATE decision entry for the ticket"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "ESCALATION_RESOLVED"
            && e["decision"] == "APPROVED"
            && e["escalation_id"] == esc_id.as_str()),
        "ESCALATION_RESOLVED(APPROVED) entry"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "ALLOW"
            && e["reason_code"] == "ESCALATION_APPROVED"
            && e["escalation_id"] == esc_id.as_str()),
        "approved retry ALLOW entry"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "ALLOW"
            && e["tool"] == "stripe.refunds.create"),
        "normal allow decision entry"
    );
    assert!(
        list.iter().any(|e| e["entry_type"] == "DECISION"
            && e["decision"] == "BLOCK"
            && e["tool"] == "stripe.refunds.create"),
        "block decision entry"
    );
}

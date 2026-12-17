//! End-to-end MCP gateway flow over real processes: init + policy load ->
//! serve (inbox) + mock-stripe (HTTP upstream) + `chaperone gateway` ->
//! initialize/tools-list passthrough, allow, block, MRTR escalate/approve/
//! retry (modern client), legacy poll-and-hold escalate/approve, ledger verify.

use serde_json::{Value as JsonValue, json};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

struct ProcGuard(Child);

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn wait_tcp(port: u16, what: &str) {
    let addr = format!("127.0.0.1:{port}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_millis(200)).is_ok() {
            return;
        }
        if Instant::now() >= deadline {
            panic!("{what} did not listen on {addr}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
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

/// POST a JSON-RPC message to the MCP endpoint. Modern calls carry the
/// mirrored `Mcp-Method`/`Mcp-Name`/`MCP-Protocol-Version` headers; legacy
/// calls carry none (gateway must classify from the body).
fn mcp_call(
    agent: &ureq::Agent,
    url: &str,
    body: &JsonValue,
    modern: bool,
    authorized: bool,
) -> (u16, JsonValue) {
    let mut req = agent.post(url).header("content-type", "application/json");
    if authorized {
        req = req.header("authorization", "Bearer demo-agent-token");
    }
    if modern {
        req = req
            .header("mcp-method", body["method"].as_str().unwrap_or(""))
            .header("mcp-protocol-version", "2026-07-28");
        if let Some(name) = body["params"]["name"].as_str() {
            req = req.header("mcp-name", name);
        }
    }
    match req.send_json(body.clone()) {
        Ok(mut r) => {
            let status = r.status().as_u16();
            let v = r.body_mut().read_json().unwrap_or(JsonValue::Null);
            (status, v)
        }
        Err(e) => panic!("MCP POST {url} failed: {e}"),
    }
}

fn tool_call_body(id: u64, amount: i64, customer: &str, modern: bool) -> JsonValue {
    let mut params = json!({
        "name": "stripe.refunds.create",
        "arguments": {"amount": amount, "customer_id": customer}
    });
    if modern {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "e2e-client", "version": "1.0.0"},
            "io.modelcontextprotocol/clientCapabilities": {}
        });
    }
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params})
}

/// Poll the serve inbox until a pending escalation appears, approve it, and
/// return its id. Runs on a thread so a held legacy request can complete.
fn spawn_approver(serve_base: String) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(5)))
            .build()
            .new_agent();
        for _ in 0..400 {
            let (status, rows) =
                get_json(&agent, &format!("{serve_base}/v1/escalations"), "dev-token");
            if status == 200
                && let Some(row) = rows.as_array().and_then(|a| a.first())
            {
                let id = row["escalation_id"]
                    .as_str()
                    .expect("escalation id")
                    .to_string();
                let (status, _) = post_json(
                    &agent,
                    &format!("{serve_base}/v1/escalations/{id}/resolve"),
                    "dev-token",
                    &json!({"resolution": "approve", "resolver": "e2e-gateway", "note": "ok"}),
                );
                if status == 200 {
                    return id;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("gateway e2e: no pending escalation appeared to approve");
    })
}

#[test]
fn gateway_mcp_flow_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work = tmp.path().join("work");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&work).expect("work dir");
    std::fs::create_dir_all(home.join(".claude")).expect("home/.claude");
    let db_path = work.join("chaperone.db");
    let db_url = format!("sqlite://{}", db_path.display());

    // 1. init + refund policy (active; any agent, so demo-agent-token's bound
    //    support_agent identity is authorized).
    let init = cli(&work, &home, &db_url, &["init", "--no-autostart"], None);
    assert_ok(&init, "init");
    let ir_path = work.join("refund-policy.ir.json");
    let ir = json!({
        "ir_version": "1",
        "policy_id": "pol_refunds",
        "version": 1,
        "description": "Refund policy for the gateway demo",
        "rules": [
            {
                "rule_id": "r-allow-small",
                "description": "allow refunds up to 200",
                "effect": "allow",
                "target": {"tools": ["stripe.refunds.create"]},
                "condition": {"op": "lte", "left": {"param": "amount"}, "right": {"value": 200}}
            },
            {
                "rule_id": "r-escalate-mid",
                "description": "escalate refunds above 200 up to 1000",
                "effect": "escalate",
                "target": {"tools": ["stripe.refunds.create"]},
                "condition": {"op": "and", "args": [
                    {"op": "gt", "left": {"param": "amount"}, "right": {"value": 200}},
                    {"op": "lte", "left": {"param": "amount"}, "right": {"value": 1000}}
                ]}
            },
            {
                "rule_id": "r-block-large",
                "description": "block refunds over 1000",
                "effect": "block",
                "target": {"tools": ["stripe.refunds.create"]},
                "condition": {"op": "gt", "left": {"param": "amount"}, "right": {"value": 1000}}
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

    // 2. serve (inbox API for approvals) + mock-stripe HTTP upstream + gateway.
    let dash = tmp.path().join("dashboard");
    std::fs::create_dir_all(&dash).expect("dash dir");
    std::fs::write(dash.join("index.html"), "<html></html>").expect("index");
    let serve_port = free_port();
    let serve_base = format!("http://127.0.0.1:{serve_port}");
    let _serve = ProcGuard(
        Command::new(env!("CARGO_BIN_EXE_chaperone"))
            .args([
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                &serve_port.to_string(),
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

    let mock_port = free_port();
    let _mock = ProcGuard(
        Command::new(env!("CARGO_BIN_EXE_chaperone"))
            .args(["mock-stripe", "--port", &mock_port.to_string()])
            .current_dir(&work)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mock-stripe"),
    );
    wait_tcp(mock_port, "mock-stripe");

    let gateway_port = free_port();
    let gateway_base = format!("http://127.0.0.1:{gateway_port}");
    let _gateway = ProcGuard(
        Command::new(env!("CARGO_BIN_EXE_chaperone"))
            .args([
                "gateway",
                "--upstream",
                &format!("http://127.0.0.1:{mock_port}"),
                "--port",
                &gateway_port.to_string(),
                "--secret",
                "test-secret",
            ])
            .current_dir(&work)
            .env("CHAPERONE_DATABASE_URL", &db_url)
            .env("USERPROFILE", &home)
            .env("HOME", &home)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gateway"),
    );
    wait_tcp(serve_port, "serve");
    wait_tcp(gateway_port, "gateway");

    // 30s timeout (legacy poll-and-hold) and status-as-value for 400 bodies.
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .http_status_as_error(false)
        .build()
        .new_agent();

    // 3. Non-tools/call methods pass through to the upstream.
    let (status, init_resp) = mcp_call(
        &agent,
        &gateway_base,
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        true,
        false,
    );
    assert_eq!(status, 200, "initialize via gateway: {init_resp}");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "mock-stripe");
    let (status, list_resp) = mcp_call(
        &agent,
        &gateway_base,
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        true,
        false,
    );
    assert_eq!(status, 200);
    assert_eq!(
        list_resp["result"]["tools"][0]["name"],
        "stripe.refunds.create"
    );

    // 4. ALLOW: forwarded to the mock upstream, receipt returned.
    let (status, allowed) = mcp_call(
        &agent,
        &gateway_base,
        &tool_call_body(3, 50, "cus_allow", true),
        true,
        true,
    );
    assert_eq!(status, 200);
    let text = allowed["result"]["content"][0]["text"]
        .as_str()
        .expect("refund receipt");
    assert!(
        text.contains("REFUND OK: $50.00 refunded to cus_allow"),
        "got: {text}"
    );

    // 5. BLOCK: JSON-RPC error -32050 with policy ref.
    let (status, blocked) = mcp_call(
        &agent,
        &gateway_base,
        &tool_call_body(4, 5000, "cus_block", true),
        true,
        true,
    );
    assert_eq!(status, 200);
    assert_eq!(blocked["error"]["code"], -32050);
    assert_eq!(blocked["error"]["data"]["policy_id"], "pol_refunds");
    assert!(
        blocked["error"]["data"]["rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "r-block-large")
    );

    // 6. Header/body mismatch is rejected 400 HeaderMismatch (-32020).
    let mismatch = {
        let body = tool_call_body(5, 50, "cus_mismatch", true);
        let resp = agent
            .post(&gateway_base)
            .header("authorization", "Bearer demo-agent-token")
            .header("content-type", "application/json")
            .header("mcp-method", "tools/call")
            .header("mcp-name", "evil.tool")
            .header("mcp-protocol-version", "2026-07-28")
            .send_json(body)
            .expect("send mismatch");
        let status = resp.status().as_u16();
        let mut resp = resp;
        let v = resp.body_mut().read_json().unwrap_or(JsonValue::Null);
        (status, v)
    };
    assert_eq!(mismatch.0, 400, "HeaderMismatch status");
    assert_eq!(mismatch.1["error"]["code"], -32020);

    // 7. Modern client MRTR: ESCALATE -> input_required + opaque requestState;
    //    approve via inbox; retry echoed requestState -> ALLOW + forwarded.
    let (status, escalated) = mcp_call(
        &agent,
        &gateway_base,
        &tool_call_body(6, 450, "cus_mid", true),
        true,
        true,
    );
    assert_eq!(status, 200);
    assert_eq!(escalated["result"]["resultType"], "input_required");
    let request_state = escalated["result"]["requestState"]
        .as_str()
        .expect("requestState is an opaque string")
        .to_string();

    let (status, rows) = get_json(&agent, &format!("{serve_base}/v1/escalations"), "dev-token");
    assert_eq!(status, 200);
    let pending = rows.as_array().expect("escalations array");
    assert_eq!(pending.len(), 1, "one pending escalation: {rows}");
    let esc_id = pending[0]["escalation_id"]
        .as_str()
        .expect("escalation id")
        .to_string();
    let (status, _) = post_json(
        &agent,
        &format!("{serve_base}/v1/escalations/{esc_id}/resolve"),
        "dev-token",
        &json!({"resolution": "approve", "resolver": "e2e-gateway", "note": "ok"}),
    );
    assert_eq!(status, 200, "resolve escalation");

    let mut retry_body = tool_call_body(7, 450, "cus_mid", true);
    retry_body["params"]["requestState"] = json!(request_state);
    let (status, retried) = mcp_call(&agent, &gateway_base, &retry_body, true, true);
    assert_eq!(status, 200);
    let text = retried["result"]["content"][0]["text"]
        .as_str()
        .expect("refund receipt after approval");
    assert!(
        text.contains("REFUND OK: $450.00 refunded to cus_mid"),
        "got: {text}"
    );

    // 8. Legacy client poll-and-hold: no Mcp-* headers / protocol version;
    //    gateway holds the call while polling until the approver approves.
    let approver = spawn_approver(serve_base.clone());
    let (status, legacy_allowed) = mcp_call(
        &agent,
        &gateway_base,
        &tool_call_body(8, 600, "cus_legacy", false),
        false,
        true,
    );
    let legacy_esc_id = approver.join().expect("approver thread");
    assert_eq!(
        status, 200,
        "legacy poll-and-hold response: {legacy_allowed}"
    );
    let text = legacy_allowed["result"]["content"][0]["text"]
        .as_str()
        .expect("legacy refund receipt");
    assert!(
        text.contains("REFUND OK: $600.00 refunded to cus_legacy"),
        "got: {text}"
    );

    // 9. Ledger: chain verifies and records both escalation stories.
    let (status, verify) = get_json(
        &agent,
        &format!("{serve_base}/v1/ledger/verify"),
        "dev-token",
    );
    assert_eq!(status, 200);
    assert_eq!(verify["status"], "ok");
    let (status, entries) = get_json(
        &agent,
        &format!("{serve_base}/v1/ledger/entries?after_seq=0&limit=200"),
        "dev-token",
    );
    assert_eq!(status, 200);
    let list = entries["entries"].as_array().expect("entries array");
    for ticket in [esc_id.as_str(), legacy_esc_id.as_str()] {
        assert!(
            list.iter().any(|e| e["entry_type"] == "DECISION"
                && e["decision"] == "ESCALATE"
                && e["escalation_id"] == ticket
                && e["tool"] == "stripe.refunds.create"),
            "ESCALATE entry linked to {ticket}"
        );
        assert!(
            list.iter().any(|e| e["entry_type"] == "ESCALATION_RESOLVED"
                && e["decision"] == "APPROVED"
                && e["escalation_id"] == ticket),
            "ESCALATION_RESOLVED(APPROVED) for {ticket}"
        );
        assert!(
            list.iter().any(|e| e["entry_type"] == "DECISION"
                && e["decision"] == "ALLOW"
                && e["reason_code"] == "ESCALATION_APPROVED"
                && e["escalation_id"] == ticket),
            "approved retry ALLOW linked to {ticket}"
        );
    }
}

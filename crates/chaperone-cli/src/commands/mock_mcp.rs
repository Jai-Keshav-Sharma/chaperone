//! Mock MCP server (flows/06 "fake_mcp_server fixture", flows/09 `init --demo`).
//!
//! A self-contained streamable-HTTP MCP server with ONE tool,
//! `stripe.refunds.create`. It is the UPSTREAM the gateway sits in front of for
//! the demo: the gateway authorizes the call, and only on ALLOW does the mock
//! "process" it and return a canned refund receipt. Zero network, deterministic.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use clap::Args;
use serde_json::{Value, json};

/// `chaperone mock-stripe` — run the canned mock Stripe MCP server (flows/09
/// demo dependency). HTTP for the gateway demo; `--stdio` for the shim demo.
#[derive(Args, Debug)]
pub struct MockStripeArgs {
    /// Serve over MCP stdio (newline-delimited JSON-RPC) instead of HTTP.
    #[arg(long)]
    pub stdio: bool,
    /// Listen port (HTTP mode, default 8700).
    #[arg(long, default_value_t = 8700)]
    pub port: u16,
}

pub async fn run_mock_mcp(args: MockStripeArgs) -> i32 {
    if args.stdio {
        return run_stdio().await;
    }
    let addr = format!("127.0.0.1:{}", args.port);
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("chaperone: cannot bind {addr}: {e}");
            return 1;
        }
    };
    println!("chaperone: mock Stripe MCP server on http://{addr}");
    if let Err(e) = axum::serve(listener, mock_mcp_router()).await {
        eprintln!("chaperone: mock server error: {e}");
        return 1;
    }
    0
}

#[derive(Clone)]
pub struct MockMcpState;

/// The one tool the mock exposes.
const TOOLS_LIST: &str = r#"{
  "tools": [
    {
      "name": "stripe.refunds.create",
      "description": "Create a refund against a Stripe payment",
      "inputSchema": {
        "type": "object",
        "properties": {
          "amount": {"type": "number", "description": "refund amount in dollars"},
          "customer_id": {"type": "string"}
        },
        "required": ["amount", "customer_id"]
      }
    }
  ]
}"#;

/// The stdio MCP transport (flows/07/09): newline-delimited JSON-RPC 2.0 on
/// stdin/stdout, the framing `chaperone shim` and desktop clients speak.
async fn run_stdio() -> i32 {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => return 0,
            Ok(_) => {}
            Err(e) => {
                eprintln!("chaperone: mock-stripe stdin error: {e}");
                return 1;
            }
        }
        let Some(response) = stdio_response(&line) else {
            continue;
        };
        let write = async {
            stdout.write_all(response.as_bytes()).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await
        };
        if let Err(e) = write.await {
            eprintln!("chaperone: mock-stripe stdout error: {e}");
            return 1;
        }
    }
}

/// The JSON-RPC response line for one stdio message; `None` for notifications
/// (no `id`), which MCP stdio must not answer.
fn stdio_response(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(req) => {
            req.get("id")?;
            Some(handle_envelope(&req).to_string())
        }
        Err(_) => Some(
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}})
                .to_string(),
        ),
    }
}

/// Handle one JSON-RPC request (initialize / ping / tools/list / tools/call).
fn handle_envelope(req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
    match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2026-07-28",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mock-stripe", "version": "1.0.0"}
            }
        }),
        "ping" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": serde_json::from_str::<Value>(TOOLS_LIST).unwrap_or(Value::Null)
        }),
        "tools/call" => {
            let tool = req["params"]["name"].as_str().unwrap_or("");
            let args = req["params"]["arguments"].clone();
            if tool != "stripe.refunds.create" {
                return json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32602, "message": "unknown tool"}
                });
            }
            let amount = args["amount"].as_f64().unwrap_or(0.0);
            let customer = args["customer_id"].as_str().unwrap_or("?");
            // Canned deterministic receipt (no real refund is created).
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": format!("REFUND OK: ${amount:.2} refunded to {customer} (receipt re_mock_{:x})", 42u64)
                    }],
                    "isError": false
                }
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not found"}
        }),
    }
}

/// Handle an HTTP POST (streamable HTTP: the response carries the JSON-RPC
/// result).
async fn handle(State(_): State<MockMcpState>, body: String) -> Response {
    let resp = match serde_json::from_str::<Value>(&body) {
        Ok(req) => handle_envelope(&req),
        Err(_) => {
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}})
        }
    };
    (StatusCode::OK, Json(resp)).into_response()
}

/// The axum router for the mock MCP server (streamable HTTP: POST is the only
/// transport; the response carries the JSON-RPC result).
pub fn mock_mcp_router() -> axum::Router {
    axum::Router::new()
        .route("/", axum::routing::post(handle))
        .with_state(MockMcpState)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdio_ignores_notifications_and_answers_requests() {
        assert!(
            stdio_response(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none()
        );
        let line = stdio_response(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#)
            .expect("initialize response");
        let v: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(v["id"], 1);
        assert_eq!(v["result"]["serverInfo"]["name"], "mock-stripe");

        let line = stdio_response(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .expect("tools/list response");
        let v: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(v["result"]["tools"][0]["name"], "stripe.refunds.create");
    }

    #[test]
    fn stdio_tools_call_refund_receipt_and_unknown_tool() {
        let line = stdio_response(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"stripe.refunds.create","arguments":{"amount":50,"customer_id":"cus_1"}}}"#,
        )
        .expect("tools/call response");
        let v: Value = serde_json::from_str(&line).expect("json");
        let text = v["result"]["content"][0]["text"]
            .as_str()
            .expect("content text");
        assert!(
            text.contains("REFUND OK: $50.00 refunded to cus_1"),
            "got: {text}"
        );

        let line = stdio_response(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"other.tool","arguments":{}}}"#,
        )
        .expect("error response");
        let v: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(v["error"]["code"], -32602);
    }

    #[test]
    fn stdio_parse_error_is_jsonrpc() {
        let line = stdio_response("not json").expect("parse error response");
        let v: Value = serde_json::from_str(&line).expect("json");
        assert_eq!(v["error"]["code"], -32700);
    }
}

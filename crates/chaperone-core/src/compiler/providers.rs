//! Compiler providers (flows/01): the LLM client trait + the offline fixture.
//!
//! `anthropic | openai-compat | ollama | fixture` — the fixture provider
//! returns recorded responses (zero network; the offline CI path). The HTTP
//! providers are thin, local-first adapters: they send the schema-constrained
//! prompt and return raw IR text; validation/retry/trust live in the pipeline,
//! never in the client (Law 2: LLM output without human approval is inert).

use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};

/// Which provider kind is in use (config: `compiler.provider`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    Anthropic,
    OpenaiCompat,
    Ollama,
    Fixture,
}

impl ProviderKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "anthropic" => Some(ProviderKind::Anthropic),
            "openai-compat" | "openai" => Some(ProviderKind::OpenaiCompat),
            "ollama" => Some(ProviderKind::Ollama),
            "fixture" => Some(ProviderKind::Fixture),
            _ => None,
        }
    }
}

/// The compiled output of one provider call: the raw policy IR text.
/// The provider NEVER activates anything — it returns bytes for the
/// pipeline to validate (Law 2: LLM output without human approval is inert).
pub struct ProviderOutput {
    /// Raw IR JSON text (schema-constrained by the prompt).
    pub ir_text: String,
    /// The model id used (provenance — policy_versions.compiler_model).
    pub model: String,
}

/// Feedback for the one allowed retry after a validation failure (wall 1).
/// Carries both the rejected output and the validation error so the model can
/// correct the specific mistake instead of regenerating blindly.
pub struct RetryFeedback<'a> {
    pub previous_output: &'a str,
    pub error_hint: &'a str,
}

/// The LLM client seam. Implementations are thin: send the prompt, return
/// the text. Validation/retry/trust live in the pipeline, not the client.
pub trait CompilerProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;

    /// Whether this provider sends the Policy IR JSON schema with the request
    /// (structured outputs). Default false = prompt-only strict-parse path.
    fn supports_json_schema(&self) -> bool {
        false
    }

    /// Compile an SOP (or a re-prompt after a validation failure) into raw
    /// policy IR text. `retry` is Some only on the single retry (wall 1).
    fn compile(
        &self,
        sop: &str,
        retry: Option<&RetryFeedback<'_>>,
    ) -> Result<ProviderOutput, String>;
}

/// The prompt for this call: the compile prompt, or the retry prompt with the
/// previous rejected output and validation error.
fn prompt_for(sop: &str, retry: Option<&RetryFeedback<'_>>) -> String {
    match retry {
        Some(r) => crate::compiler::prompts::retry_prompt(sop, r.previous_output, r.error_hint),
        None => crate::compiler::prompts::compile_prompt(sop),
    }
}

/// The offline fixture provider: returns recorded IR for a known SOP.
/// Zero network — the CI/test path (build-plan: fixture_provider_offline).
pub struct FixtureProvider {
    /// Recorded IR text keyed by an exact SOP fragment match.
    fixture: String,
    model: String,
}

impl FixtureProvider {
    pub fn new(fixture_ir: impl Into<String>) -> Self {
        FixtureProvider {
            fixture: fixture_ir.into(),
            model: "fixture".to_string(),
        }
    }
}

impl CompilerProvider for FixtureProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Fixture
    }

    fn compile(
        &self,
        _sop: &str,
        _retry: Option<&RetryFeedback<'_>>,
    ) -> Result<ProviderOutput, String> {
        Ok(ProviderOutput {
            ir_text: self.fixture.clone(),
            model: self.model.clone(),
        })
    }
}

/// Shared HTTP plumbing for the cloud/local providers. One blocking `ureq`
/// agent (the compile path is offline-batch, not the decision hot path).
fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(120)))
        .build()
        .new_agent()
}

/// Extract the JSON object from a model reply. Local models often wrap the IR
/// in ```json ... ``` fences or a sentence of prose, despite instructions not
/// to. This is a defensive normalizer, NOT a correctness backdoor: the
/// pipeline still strict-parses + validates whatever it extracts (Law 2 — the
/// LLM's raw output is inert until it passes the validation wall).
fn extract_json(reply: &str) -> String {
    let trimmed = reply.trim();
    // Fenced block: ```json ... ``` or ``` ... ```
    if let Some(inner) = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
    {
        let inner = inner.trim_start();
        if let Some(end) = inner.find("```") {
            return inner[..end].trim().to_string();
        }
        return inner.trim().to_string();
    }
    // No fence: find the first '{' and the matching final '}' (a JSON object).
    if let Some(start) = trimmed.find('{')
        && let Some(end) = trimmed.rfind('}')
        && end > start
    {
        return trimmed[start..=end].to_string();
    }
    trimmed.to_string()
}

/// Anthropic native Messages API with structured outputs
/// (`output_config.format`). If the endpoint/model rejects the schema (HTTP
/// 400), the call falls back once to the prompt-only path and remembers that
/// the schema is unsupported for this provider instance.
pub struct AnthropicProvider {
    endpoint: String,
    model: String,
    api_key: String,
    schema_ok: AtomicBool,
}

impl AnthropicProvider {
    /// `api_key` = `x-api-key`; `model` = e.g. `claude-sonnet-4-5`.
    pub fn new(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        AnthropicProvider {
            endpoint: std::env::var("ANTHROPIC_BASE_URL")
                .unwrap_or_else(|_| "https://api.anthropic.com".to_string()),
            model: model.into(),
            api_key: api_key.into(),
            schema_ok: AtomicBool::new(true),
        }
    }

    fn request_body(&self, prompt: &str, use_schema: bool) -> Value {
        let mut body = json!({
            "model": self.model,
            "max_tokens": 4096,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}],
        });
        if use_schema {
            body["output_config"] = json!({
                "format": {
                    "type": "json_schema",
                    "schema": crate::compiler::schema::policy_json_schema(),
                }
            });
        }
        body
    }

    fn send(&self, body: Value) -> Result<Value, ureq::Error> {
        let resp = http_agent()
            .post(&format!("{}/v1/messages", self.endpoint))
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2026-10-21")
            .send_json(body)?;
        resp.into_body().read_json()
    }
}

impl CompilerProvider for AnthropicProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Anthropic
    }

    fn supports_json_schema(&self) -> bool {
        true
    }

    fn compile(
        &self,
        sop: &str,
        retry: Option<&RetryFeedback<'_>>,
    ) -> Result<ProviderOutput, String> {
        let prompt = prompt_for(sop, retry);
        let use_schema = self.supports_json_schema() && self.schema_ok.load(Ordering::Relaxed);
        let json = match self.send(self.request_body(&prompt, use_schema)) {
            Ok(json) => json,
            Err(ureq::Error::StatusCode(400)) if use_schema => {
                match self.send(self.request_body(&prompt, false)) {
                    Ok(json) => {
                        self.schema_ok.store(false, Ordering::Relaxed);
                        json
                    }
                    Err(e) => return Err(format!("anthropic request failed: {e}")),
                }
            }
            Err(e) => return Err(format!("anthropic request failed: {e}")),
        };
        let text = json["content"]
            .as_array()
            .and_then(|a| a.iter().find_map(|b| b["text"].as_str()))
            .ok_or_else(|| format!("anthropic: no content text: {json}"))?;
        Ok(ProviderOutput {
            ir_text: extract_json(text),
            model: self.model.clone(),
        })
    }
}

/// OpenAI-compatible chat/completions API with strict structured outputs
/// (`response_format: {type: "json_schema", json_schema: {strict: true}}`).
/// Covers OpenAI, Gemini, Mistral, Groq, DeepSeek, vLLM, LM Studio, llama.cpp
/// server (flows/01 adapter table). Compat servers without schema support get
/// the prompt-only fallback on HTTP 400 (remembered for this instance).
pub struct OpenaiCompatProvider {
    endpoint: String,
    model: String,
    api_key: Option<String>,
    schema_ok: AtomicBool,
}

impl OpenaiCompatProvider {
    /// `endpoint` = the base URL (e.g. `https://api.openai.com/v1`); `model` =
    /// the model id; `api_key` optional (local servers need none).
    pub fn new(
        endpoint: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<impl Into<String>>,
    ) -> Self {
        OpenaiCompatProvider {
            endpoint: endpoint.into(),
            model: model.into(),
            api_key: api_key.map(|k| k.into()),
            schema_ok: AtomicBool::new(true),
        }
    }

    fn request_body(&self, prompt: &str, use_schema: bool) -> Value {
        let mut body = json!({
            "model": self.model,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}],
        });
        if use_schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "policy_ir",
                    "strict": true,
                    "schema": crate::compiler::schema::policy_json_schema(),
                }
            });
        }
        body
    }

    fn send(&self, body: Value) -> Result<Value, ureq::Error> {
        let mut req = http_agent().post(&format!("{}/chat/completions", self.endpoint));
        if let Some(k) = &self.api_key {
            req = req.header("authorization", &format!("Bearer {k}"));
        }
        let resp = req.send_json(body)?;
        resp.into_body().read_json()
    }
}

impl CompilerProvider for OpenaiCompatProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::OpenaiCompat
    }

    fn supports_json_schema(&self) -> bool {
        true
    }

    fn compile(
        &self,
        sop: &str,
        retry: Option<&RetryFeedback<'_>>,
    ) -> Result<ProviderOutput, String> {
        let prompt = prompt_for(sop, retry);
        let use_schema = self.supports_json_schema() && self.schema_ok.load(Ordering::Relaxed);
        let json = match self.send(self.request_body(&prompt, use_schema)) {
            Ok(json) => json,
            Err(ureq::Error::StatusCode(400)) if use_schema => {
                match self.send(self.request_body(&prompt, false)) {
                    Ok(json) => {
                        self.schema_ok.store(false, Ordering::Relaxed);
                        json
                    }
                    Err(e) => return Err(format!("openai-compat request failed: {e}")),
                }
            }
            Err(e) => return Err(format!("openai-compat request failed: {e}")),
        };
        let text = json["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| format!("openai-compat: no message content: {json}"))?;
        Ok(ProviderOutput {
            ir_text: extract_json(text),
            model: self.model.clone(),
        })
    }
}

/// Build a provider from the environment (the single construction path shared
/// by the CLI `policy compile` and the server `/v1/policies/compile` route).
/// Precedence for `OpenaiCompat`: Groq → Gemini → OpenAI, resolved from
/// `GROQ_API_KEY` / `GEMINI_API_KEY` / `OPENAI_API_KEY` (+ base URLs and
/// `CHAPERONE_*_MODEL` model ids). Ollama is local-first (default
/// `http://127.0.0.1:11434`, model `qwen2.5-coder:7b`). The fixture provider is
/// rejected here — it needs a recorded sibling response and is CLI/CI-only.
pub fn build_provider(kind: ProviderKind) -> Result<Box<dyn CompilerProvider>, String> {
    match kind {
        ProviderKind::Anthropic => {
            let key = env_required("ANTHROPIC_API_KEY")?;
            let model = env_or("CHAPERONE_ANTHROPIC_MODEL", "claude-sonnet-4-6");
            Ok(Box::new(AnthropicProvider::new(key, model)))
        }
        ProviderKind::OpenaiCompat => {
            if let Some(key) = env_opt("GROQ_API_KEY") {
                let endpoint = env_or("GROQ_BASE_URL", "https://api.groq.com/openai/v1");
                let model = env_or("CHAPERONE_GROQ_MODEL", "llama-3.3-70b-versatile");
                return Ok(Box::new(OpenaiCompatProvider::new(
                    endpoint,
                    model,
                    Some(key),
                )));
            }
            if let Some(key) = env_opt("GEMINI_API_KEY") {
                let endpoint = env_or(
                    "GEMINI_BASE_URL",
                    "https://generativelanguage.googleapis.com/v1beta/openai",
                );
                let model = env_or("CHAPERONE_GEMINI_MODEL", "gemini-2.0-flash");
                return Ok(Box::new(OpenaiCompatProvider::new(
                    endpoint,
                    model,
                    Some(key),
                )));
            }
            let endpoint = env_or("OPENAI_BASE_URL", "https://api.openai.com/v1");
            let model = env_or("CHAPERONE_OPENAI_MODEL", "gpt-4.1");
            let key = env_opt("OPENAI_API_KEY");
            Ok(Box::new(OpenaiCompatProvider::new(endpoint, model, key)))
        }
        ProviderKind::Ollama => {
            let endpoint = env_or("OLLAMA_BASE_URL", "http://127.0.0.1:11434");
            let model = env_or("CHAPERONE_OLLAMA_MODEL", "qwen2.5-coder:7b");
            Ok(Box::new(OllamaProvider::new(model, endpoint)))
        }
        ProviderKind::Fixture => {
            Err("fixture provider needs a recorded response and is not available here".to_string())
        }
    }
}

fn env_required(key: &str) -> Result<String, String> {
    std::env::var(key)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{key} is required"))
}

fn env_opt(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

fn env_or(key: &str, default: &str) -> String {
    env_opt(key).unwrap_or_else(|| default.to_string())
}

/// Ollama native /api/chat (local models — the privacy path, flows/01). Sends
/// the IR JSON schema via `format`; falls back to the prompt-only path on HTTP
/// 400 (older servers/models), remembered for this instance.
pub struct OllamaProvider {
    endpoint: String,
    model: String,
    schema_ok: AtomicBool,
}

impl OllamaProvider {
    /// `endpoint` defaults to `http://127.0.0.1:11434`.
    pub fn new(model: impl Into<String>, endpoint: impl Into<String>) -> Self {
        OllamaProvider {
            endpoint: endpoint.into(),
            model: model.into(),
            schema_ok: AtomicBool::new(true),
        }
    }

    fn request_body(&self, prompt: &str, use_schema: bool) -> Value {
        let mut body = json!({
            "model": self.model,
            "stream": false,
            "messages": [{"role": "user", "content": prompt}],
        });
        if use_schema {
            body["format"] = crate::compiler::schema::policy_json_schema();
        }
        body
    }

    fn send(&self, body: Value) -> Result<Value, ureq::Error> {
        let resp = http_agent()
            .post(&format!("{}/api/chat", self.endpoint))
            .send_json(body)?;
        resp.into_body().read_json()
    }
}

impl CompilerProvider for OllamaProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Ollama
    }

    fn supports_json_schema(&self) -> bool {
        true
    }

    fn compile(
        &self,
        sop: &str,
        retry: Option<&RetryFeedback<'_>>,
    ) -> Result<ProviderOutput, String> {
        let prompt = prompt_for(sop, retry);
        let use_schema = self.supports_json_schema() && self.schema_ok.load(Ordering::Relaxed);
        let json = match self.send(self.request_body(&prompt, use_schema)) {
            Ok(json) => json,
            Err(ureq::Error::StatusCode(400)) if use_schema => {
                match self.send(self.request_body(&prompt, false)) {
                    Ok(json) => {
                        self.schema_ok.store(false, Ordering::Relaxed);
                        json
                    }
                    Err(e) => return Err(format!("ollama request failed: {e}")),
                }
            }
            Err(e) => return Err(format!("ollama request failed: {e}")),
        };
        let text = json["message"]["content"]
            .as_str()
            .ok_or_else(|| format!("ollama: no message content: {json}"))?;
        Ok(ProviderOutput {
            ir_text: extract_json(text),
            model: self.model.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn fixture_provider_offline() {
        let p = FixtureProvider::new(r#"{"ir_version":"1"}"#);
        assert_eq!(p.kind(), ProviderKind::Fixture);
        assert!(!p.supports_json_schema());
        let out = p.compile("some sop", None).expect("offline");
        assert_eq!(out.ir_text, r#"{"ir_version":"1"}"#);
        assert_eq!(out.model, "fixture");
    }

    #[test]
    fn provider_kind_parse() {
        assert_eq!(
            ProviderKind::parse("anthropic"),
            Some(ProviderKind::Anthropic)
        );
        assert_eq!(
            ProviderKind::parse("openai-compat"),
            Some(ProviderKind::OpenaiCompat)
        );
        assert_eq!(ProviderKind::parse("ollama"), Some(ProviderKind::Ollama));
        assert_eq!(ProviderKind::parse("fixture"), Some(ProviderKind::Fixture));
        assert_eq!(ProviderKind::parse("bogus"), None);
    }

    #[test]
    fn extract_json_handles_fences_and_prose() {
        // Fenced.
        assert_eq!(extract_json("```json\n{\"a\":1}\n```"), "{\"a\":1}");
        assert_eq!(extract_json("```\n{\"a\":1}\n```"), "{\"a\":1}");
        // Leading prose.
        assert_eq!(extract_json("Here it is: {\"a\":1} done"), "{\"a\":1}");
        // Plain object passes through.
        assert_eq!(extract_json("{\"a\":1}"), "{\"a\":1}");
        // Nested braces survive.
        assert_eq!(extract_json("{\"a\":{\"b\":2}}"), "{\"a\":{\"b\":2}}");
    }

    /// A tiny single-threaded HTTP mock: replies with `responses` in order and
    /// records every request body it receives.
    struct MockServer {
        base: String,
        bodies: Arc<Mutex<Vec<Value>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockServer {
        fn start(responses: Vec<(u16, Value)>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = listener.local_addr().expect("addr");
            let bodies = Arc::new(Mutex::new(Vec::new()));
            let bodies_thread = bodies.clone();
            let handle = std::thread::spawn(move || {
                for (status, response) in responses {
                    let (mut stream, _) = listener.accept().expect("accept");
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = stream.read(&mut chunk).expect("read");
                        assert!(n > 0, "client closed before request headers");
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let content_len = headers
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        let n = stream.read(&mut chunk).expect("read body");
                        assert!(n > 0, "client closed before request body");
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body: Value =
                        serde_json::from_slice(&buf[header_end..header_end + content_len])
                            .expect("json body");
                    bodies_thread.lock().unwrap().push(body);
                    let text = response.to_string();
                    let reply = format!(
                        "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                        text.len()
                    );
                    stream.write_all(reply.as_bytes()).expect("write");
                    stream.flush().ok();
                }
            });
            MockServer {
                base: format!("http://{addr}"),
                bodies,
                handle: Some(handle),
            }
        }

        fn bodies(&self) -> Vec<Value> {
            self.bodies.lock().unwrap().clone()
        }

        fn join(&mut self) {
            if let Some(h) = self.handle.take() {
                h.join().expect("mock server thread");
            }
        }
    }

    const IR: &str =
        r#"{"ir_version":"1","policy_id":"p","version":1,"description":"d","rules":[]}"#;

    #[test]
    fn anthropic_sends_output_config_schema_and_falls_back_on_400() {
        let ok_reply = json!({"content": [{"type": "text", "text": IR}]});
        let mut server = MockServer::start(vec![
            (400, json!({"error": "schema unsupported"})),
            (200, ok_reply.clone()),
            (200, ok_reply),
        ]);
        // AnthropicProvider reads ANTHROPIC_BASE_URL in new(); override the
        // private endpoint to point at the mock server.
        let mut provider = AnthropicProvider::new("test-key", "test-model");
        provider.endpoint = server.base.clone();
        assert!(provider.supports_json_schema());

        let first = provider.compile("SOP", None).expect("fallback compile");
        assert_eq!(first.ir_text, IR);
        let bodies = server.bodies();
        assert!(bodies[0]["output_config"]["format"]["type"] == "json_schema");
        let schema = &bodies[0]["output_config"]["format"]["schema"];
        assert!(schema.is_object());
        assert!(
            schema["$defs"].get("ConditionNode0").is_some(),
            "Anthropic rejects recursive schemas: must get the unrolled one"
        );
        assert!(schema["$defs"].get("ConditionNode").is_none());
        assert!(bodies[1].get("output_config").is_none(), "plain fallback");

        // Second call remembers the schema was unsupported: one request only.
        let second = provider.compile("SOP", None).expect("plain compile");
        assert_eq!(second.ir_text, IR);
        assert_eq!(server.bodies().len(), 3);
        assert!(server.bodies()[2].get("output_config").is_none());
        server.join();
    }

    #[test]
    fn openai_compat_sends_strict_json_schema() {
        let reply = json!({"choices": [{"message": {"content": IR}}]});
        let mut server = MockServer::start(vec![(200, reply)]);
        let provider = OpenaiCompatProvider::new(server.base.clone(), "test-model", Some("k"));
        assert!(provider.supports_json_schema());
        let out = provider.compile("SOP", None).expect("compile");
        assert_eq!(out.ir_text, IR);
        let bodies = server.bodies();
        let rf = &bodies[0]["response_format"];
        assert_eq!(rf["type"], "json_schema");
        assert_eq!(rf["json_schema"]["strict"], true);
        let schema = &rf["json_schema"]["schema"];
        assert!(schema.is_object());
        assert!(
            schema["$defs"].get("ConditionNode0").is_some(),
            "openai-compat gets the acyclic unrolled schema"
        );
        assert!(schema["$defs"].get("ConditionNode").is_none());
        server.join();
    }

    #[test]
    fn openai_compat_falls_back_on_400() {
        let reply = json!({"choices": [{"message": {"content": IR}}]});
        let mut server = MockServer::start(vec![(400, json!({"error": "no"})), (200, reply)]);
        let provider =
            OpenaiCompatProvider::new(server.base.clone(), "test-model", Option::<String>::None);
        let out = provider.compile("SOP", None).expect("fallback");
        assert_eq!(out.ir_text, IR);
        let bodies = server.bodies();
        assert!(bodies[0].get("response_format").is_some());
        assert!(bodies[1].get("response_format").is_none());
        server.join();
    }

    #[test]
    fn ollama_sends_format_schema() {
        let reply = json!({"message": {"content": IR}});
        let mut server = MockServer::start(vec![(200, reply)]);
        let provider = OllamaProvider::new("test-model", server.base.clone());
        assert!(provider.supports_json_schema());
        let out = provider.compile("SOP", None).expect("compile");
        assert_eq!(out.ir_text, IR);
        let bodies = server.bodies();
        assert_eq!(bodies[0]["format"]["type"], "object");
        assert!(bodies[0]["format"]["properties"].is_object());
        assert!(
            bodies[0]["format"]["$defs"].get("ConditionNode0").is_some(),
            "Ollama format schema stays acyclic"
        );
        assert!(bodies[0]["format"]["$defs"].get("ConditionNode").is_none());
        server.join();
    }

    #[test]
    fn retry_prompt_includes_previous_output_and_error() {
        let p = FixtureProvider::new(IR);
        let provider = p;
        // compile() ignores retry; the prompt builder is what carries context.
        let prompt = prompt_for(
            "my sop",
            Some(&RetryFeedback {
                previous_output: r#"{"bad":true}"#,
                error_hint: "parse: missing field rules",
            }),
        );
        assert!(prompt.contains(r#"{"bad":true}"#));
        assert!(prompt.contains("parse: missing field rules"));
        assert!(prompt.contains("my sop"));
        let _ = provider;
    }
}

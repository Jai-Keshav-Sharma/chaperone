//! `chaperone policy compile|lint|activate` — policy lifecycle (flows/01).
//! compile runs the offline NL→IR pipeline with the HUMAN APPROVAL GATE:
//! nothing is written until a human approves (Law 2).

use clap::{Args, Subcommand};

#[derive(Args, Debug)]
pub struct PolicyArgs {
    #[command(subcommand)]
    pub command: PolicyCommand,
}

#[derive(Subcommand, Debug)]
pub enum PolicyCommand {
    /// Compile an SOP into validated IR via the configured provider (auto from
    /// env; fixture for recorded offline IR). Never auto-activates.
    Compile {
        /// Path to the SOP text file.
        sop: String,
        /// Provider: auto (default: anthropic/openai-compat/ollama from env) |
        /// anthropic | openai-compat | ollama | fixture.
        #[arg(long)]
        provider: Option<String>,
        /// Non-interactive: write the compiled IR to this path instead of
        /// prompting (still never activates).
        #[arg(long)]
        out: Option<String>,
    },
    /// Lint an IR policy file (static analysis; ERROR/WARN findings).
    Lint {
        /// Path to the policy IR JSON file.
        path: String,
    },
    /// Load a compiled IR file into the DB as an ACTIVE policy version
    /// (hand-written IR authoring path, flows/01). Validates + transpiles
    /// before inserting, then activates.
    Load {
        /// Path to the policy IR JSON file (as written by `policy compile --out`).
        path: String,
    },
    /// Activate a policy version (admin).
    Activate {
        /// Policy id.
        id: String,
        /// Version to activate.
        version: i64,
    },
}

pub async fn run_policy(args: PolicyArgs) -> i32 {
    match args.command {
        PolicyCommand::Compile { sop, provider, out } => {
            compile(&sop, provider.as_deref(), out.as_deref()).await
        }
        PolicyCommand::Lint { path } => lint(&path),
        PolicyCommand::Load { path } => load(&path).await,
        PolicyCommand::Activate { id, version } => activate(&id, version).await,
    }
}

/// The trust loop: compile → show the IR + conflict report → HUMAN APPROVE
/// → only then write the policy version as a DRAFT (never active).
async fn compile(sop_path: &str, provider: Option<&str>, out: Option<&str>) -> i32 {
    // Ingest the document via the DocumentParser (md/txt/pdf/docx/html), not a
    // raw text read — the SOP source is a real document (flows/01 ingestion).
    let bytes = match std::fs::read(sop_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("chaperone: cannot read {sop_path}: {e}");
            return 1;
        }
    };
    let parser = chaperone_core::compiler::document::ExtensionParser::for_path(sop_path);
    let sop = match parser.parse(&bytes) {
        Ok(doc) => doc.text,
        Err(e) => {
            eprintln!("chaperone: cannot parse {sop_path}: {e}");
            return 1;
        }
    };
    let kind = match provider {
        None | Some("auto") => detect_provider(),
        Some(name) => match chaperone_core::compiler::providers::ProviderKind::parse(name) {
            Some(k) => k,
            None => {
                eprintln!(
                    "chaperone: unknown provider {name:?} (auto|fixture|anthropic|openai-compat|ollama)"
                );
                return 1;
            }
        },
    };
    // The fixture provider needs a recorded sibling response (offline CI path);
    // everything else is built from the environment.
    let provider_obj: Box<dyn chaperone_core::compiler::CompilerProvider> = if kind
        == chaperone_core::compiler::providers::ProviderKind::Fixture
    {
        match std::fs::read_to_string(format!("{sop_path}.ir.json")) {
            Ok(ir) => Box::new(chaperone_core::compiler::providers::FixtureProvider::new(
                ir,
            )),
            Err(_) => {
                eprintln!(
                    "chaperone: fixture provider needs a recorded response at {sop_path}.ir.json"
                );
                return 1;
            }
        }
    } else {
        match chaperone_core::compiler::build_provider(kind) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("chaperone: {e}");
                return 1;
            }
        }
    };

    let result = match chaperone_core::compiler::compile_sop(provider_obj.as_ref(), &sop) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("chaperone: compile failed: {e}");
            if kind == chaperone_core::compiler::providers::ProviderKind::Ollama {
                eprintln!(
                    "chaperone: no provider configured by default uses local Ollama at http://127.0.0.1:11434; start Ollama or pass --provider anthropic|openai-compat with an API key (or --provider fixture for recorded IR)"
                );
            }
            return 1;
        }
    };

    // Show the compiled IR + conflict report for human review.
    println!("--- compiled IR (model: {}) ---", result.model);
    println!(
        "{}",
        serde_json::to_string_pretty(&result.policy).unwrap_or_default()
    );
    println!("--- conflict report ---");
    println!("{}", result.conflict_report);

    // Non-interactive: write the IR to a file (still inert — never active).
    if let Some(path) = out {
        if let Err(e) = std::fs::write(
            path,
            serde_json::to_string_pretty(&result.policy).unwrap_or_default(),
        ) {
            eprintln!("chaperone: cannot write {path}: {e}");
            return 1;
        }
        println!("chaperone: compiled IR written to {path} (draft — activate separately)");
        return 0;
    }

    // Human gate: explicit approval required (Law 2 trust loop).
    println!("Review the IR above. Type 'approve' to save as a DRAFT, anything else to abort.");
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() || line.trim() != "approve" {
        eprintln!("chaperone: compile aborted — nothing was written");
        return 1;
    }
    match write_draft(&result, &sop).await {
        Ok(()) => {
            println!(
                "chaperone: draft saved (policy {} — NOT active; run 'policy activate')",
                result.policy.policy_id
            );
            0
        }
        Err(e) => {
            eprintln!("chaperone: draft write failed: {e}");
            1
        }
    }
}

/// Pick the provider from the environment when `--provider` is omitted:
/// Anthropic key -> anthropic; Groq/Gemini/OpenAI key -> openai-compat;
/// otherwise local Ollama (the local-first default).
fn detect_provider() -> chaperone_core::compiler::providers::ProviderKind {
    use chaperone_core::compiler::providers::ProviderKind;
    let has = |key: &str| std::env::var(key).map(|v| !v.is_empty()).unwrap_or(false);
    if has("ANTHROPIC_API_KEY") {
        ProviderKind::Anthropic
    } else if has("GROQ_API_KEY") || has("GEMINI_API_KEY") || has("OPENAI_API_KEY") {
        ProviderKind::OpenaiCompat
    } else {
        ProviderKind::Ollama
    }
}

/// Write the compiled policy as a DRAFT version (never active — activation is
/// a separate explicit step).
async fn write_draft(
    result: &chaperone_core::compiler::CompileResult,
    sop: &str,
) -> Result<(), String> {
    let store = super::open_store().await?;
    let policy_id = result.policy.policy_id.clone();
    let version = store
        .list_policy_versions(&policy_id)
        .await
        .map(|rows| rows.iter().map(|r| r.version).max().unwrap_or(0) + 1)
        .unwrap_or(1);
    // Pin the assigned version in the stored IR BEFORE hashing so the row
    // version, IR version, and policy_hash all agree.
    let mut policy = result.policy.clone();
    policy.version = version as u32;
    let ir_json = serde_json::to_string(&policy).map_err(|e| e.to_string())?;
    let policy_hash =
        chaperone_core::canonical::sha256_hex(&chaperone_core::canonical::canonical_dumps(
            &serde_json::from_str::<serde_json::Value>(&ir_json).map_err(|e| e.to_string())?,
        ));
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    store
        .upsert_policy(&policy_id, &policy.description, None)
        .await
        .map_err(|e| e.to_string())?;
    store
        .insert_policy_version(&chaperone_core::storage::store::PolicyVersionRow {
            policy_id,
            version,
            status: "draft".into(),
            raw_sop_text: Some(sop.to_string()),
            ir_json,
            cedar_text: result.cedar_text.clone(),
            policy_hash,
            conflict_report: Some(result.conflict_report.clone()),
            test_report: None,
            compiler_model: Some(result.model.clone()),
            created_by: Some("chaperone compile".into()),
            approved_by: None, // activation requires approval
            created_at: now,
            activated_at: None,
        })
        .await
        .map_err(|e| e.to_string())
}

fn lint(path: &str) -> i32 {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("chaperone: cannot read {path}: {e}");
            return 1;
        }
    };
    let policies: Vec<chaperone_core::models::ir::Policy> = match serde_json::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("chaperone: invalid policy IR: {e}");
            return 1;
        }
    };
    // Validation is a precondition of lint (wall 1).
    for p in &policies {
        if let Err(errs) = chaperone_core::ir::validate::validate(p) {
            for e in errs {
                eprintln!(
                    "chaperone: validation error [{:?}] rule {}: {}",
                    e.code,
                    e.rule_id.as_deref().unwrap_or("-"),
                    e.message
                );
            }
            return 1;
        }
    }
    let findings = chaperone_core::ir::lint::lint(&policies, &[]);
    if findings.is_empty() {
        println!("chaperone: lint clean ({} policies)", policies.len());
        return 0;
    }
    let mut bad = false;
    for f in findings {
        let level = match f.severity {
            chaperone_core::ir::lint::Severity::Error => {
                bad = true;
                "ERROR"
            }
            chaperone_core::ir::lint::Severity::Warn => "WARN",
        };
        println!("{level} [{:?}] {}", f.code, f.message);
    }
    if bad {
        eprintln!("chaperone: lint failed with errors");
        1
    } else {
        0
    }
}

async fn activate(id: &str, version: i64) -> i32 {
    let store = match super::open_store().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("chaperone: cannot open store: {e}");
            return 1;
        }
    };
    match store.activate_policy_version(id, version).await {
        Ok(()) => {
            println!("chaperone: policy {id} v{version} activated");
            0
        }
        Err(e) => {
            eprintln!("chaperone: activation failed: {e}");
            1
        }
    }
}

/// Load a compiled IR file into the DB as an ACTIVE policy version. This is the
/// hand-written IR authoring path (flows/01): validate → transpile → hash →
/// insert → activate, in one human-initiated step. The IR is already
/// human-approved (it was shown by `compile`); activation is the explicit gate.
async fn load(path: &str) -> i32 {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("chaperone: cannot read {path}: {e}");
            return 1;
        }
    };
    let mut policy: chaperone_core::models::ir::Policy = match serde_json::from_str(&text) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("chaperone: invalid policy IR: {e}");
            return 1;
        }
    };
    if let Err(errs) = chaperone_core::ir::validate::validate(&policy) {
        for e in errs {
            eprintln!(
                "chaperone: validation error [{:?}] rule {}: {}",
                e.code,
                e.rule_id.as_deref().unwrap_or("-"),
                e.message
            );
        }
        return 1;
    }
    let cedar_text = match chaperone_core::engine::cedar_compile::to_cedar(&policy) {
        Ok(cedars) => cedars
            .into_iter()
            .map(|c| c.text)
            .collect::<Vec<_>>()
            .join("\n"),
        Err(e) => {
            eprintln!("chaperone: transpile failed: {e}");
            return 1;
        }
    };
    let store = match super::open_store().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("chaperone: cannot open store: {e}");
            return 1;
        }
    };
    let policy_id = policy.policy_id.clone();
    // Next version = current max + 1; pin it in the IR before hashing.
    let version = store
        .list_policy_versions(&policy_id)
        .await
        .map(|rows| rows.iter().map(|r| r.version).max().unwrap_or(0) + 1)
        .unwrap_or(1);
    policy.version = version as u32;
    if let Err(e) =
        chaperone_core::engine::cedar_engine::CedarEngine::compile(std::slice::from_ref(&policy))
    {
        eprintln!("chaperone: Cedar policy compile failed: {e}");
        return 1;
    }
    let ir_json = serde_json::to_string(&policy)
        .map_err(|e| e.to_string())
        .unwrap_or_default();
    let policy_hash =
        chaperone_core::canonical::sha256_hex(&chaperone_core::canonical::canonical_dumps(
            &serde_json::from_str::<serde_json::Value>(&ir_json).unwrap_or(serde_json::Value::Null),
        ));
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // Upsert the shell + insert the version + activate.
    if let Err(e) = store
        .upsert_policy(&policy_id, &policy.description, None)
        .await
    {
        eprintln!("chaperone: upsert policy failed: {e}");
        return 1;
    }
    if let Err(e) = store
        .insert_policy_version(&chaperone_core::storage::store::PolicyVersionRow {
            policy_id: policy_id.clone(),
            version,
            status: "active".into(),
            raw_sop_text: None,
            ir_json,
            cedar_text,
            policy_hash,
            conflict_report: None,
            test_report: None,
            compiler_model: None,
            created_by: Some("chaperone policy load".into()),
            approved_by: Some("chaperone policy load".into()),
            created_at: now,
            activated_at: None,
        })
        .await
    {
        eprintln!("chaperone: insert version failed: {e}");
        return 1;
    }
    if let Err(e) = store.activate_policy_version(&policy_id, version).await {
        eprintln!("chaperone: activation failed: {e}");
        return 1;
    }
    println!("chaperone: policy {policy_id} v{version} loaded + activated");
    0
}

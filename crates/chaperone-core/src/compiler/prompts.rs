//! The compiler prompt: the instruction that turns an SOP into Policy IR
//! (flows/01). The prompt IS the semantic contract with the LLM — it must stay
//! in sync with docs/policy-ir.md (the closed op set) and the generated schema
//! in compiler/schema.rs (which enforces the JSON shape).

/// The prompt for the compile call. Asks for STRICT IR JSON only.
pub fn compile_prompt(sop: &str) -> String {
    format!(
        "You convert standard operating procedures (SOPs) for AI agent tool use \
         into a strict JSON authorization policy (Policy IR v1). Output ONLY the \
         JSON object — no prose, no markdown fences.\n\
         \n\
         Top-level shape (all keys required):\n\
         {{\"ir_version\":\"1\",\"policy_id\":\"<snake_case id>\",\"version\":1,\
         \"description\":\"<one line>\",\"rules\":[ Rule, ... ]}}\n\
         \n\
         Rule shape (all keys required; condition is null or a condition node):\n\
         {{\"rule_id\":\"r-<unique-kebab-id>\",\"description\":\"<quote the SOP sentence>\",\
         \"effect\":\"allow|block|escalate\",\
         \"target\":{{\"tools\":[\"<exact tool or prefix.*>\"],\"agent_roles\":[],\"agent_ids\":[]}},\
         \"condition\": null | Condition }}\n\
         Target rules: tools are EXACT names (e.g. \"stripe.refunds.create\", \"fs.write\", \
         \"shell.exec\") or a trailing dot-prefix glob (\"payments.*\" = every payments.* tool); \
         \"*\" alone = every tool. agent_roles/agent_ids empty = any agent (use exact role/agent \
         ids when the SOP restricts them, e.g. [\"support\"]). Never invent placeholders like \
         \"mcp.<server>.<tool>\".\n\
         \n\
         Condition nodes — closed set, tagged by \"op\":\n\
         - and / or: {{\"op\":\"and\",\"args\":[C, ...]}} (one or more children)\n\
         - not: {{\"op\":\"not\",\"args\":[C]}} (exactly one child)\n\
         - comparisons eq ne lt lte gt gte: {{\"op\":\"lte\",\"left\":O,\"right\":O}} \
         (numeric ops require numeric params/values; use \"eq\" for strings/booleans)\n\
         - set membership in / not_in: {{\"op\":\"in\",\"left\":O,\"values\":[...]}}\n\
         - wildcard matches: {{\"op\":\"matches\",\"left\":O,\"pattern\":\"^...$\"}} — \
         WHOLE-STRING match, ALWAYS anchored with ^ and $. Only `*` (any sequence) and \
         backslash escapes like \\. are special: NO regex operators (? . + ( ) [ ] {{ }} |) \
         unescaped inside the pattern. Example: \"^rm -rf*$\", \"^git status*$\", \
         \"^*\\\\.env*$\".\n\
         - existence: {{\"op\":\"exists\",\"param\":\"path.to.field\"}} (param present and non-null)\n\
         - time window: {{\"op\":\"time_between\",\"start\":\"09:00\",\"end\":\"17:00\",\
         \"tz\":\"Asia/Kolkata\",\"days\":[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\"]}} — \
         tz is an IANA name (e.g. \"UTC\", \"Asia/Kolkata\"); days is non-empty and lowercase.\n\
         Operands O are exactly one of: {{\"param\":\"dot.path\"}} (tool parameters), \
         {{\"context\":\"surface\"|\"delegation_depth\"|\"request_time\"|\"derived.<attr>\"}}, \
         or {{\"value\": <string|number|boolean>}}. Do not invent derived attributes.\n\
         \n\
         Semantics you must honor:\n\
         1. Effect: \"allow\" = proceed automatically; \"block\" = never proceed; \"escalate\" = \
         human approval required before proceeding (single-use, bound to the exact params). ANY \
         wording like \"requires approval\", \"human review\", \"manager sign-off\", \"needs \
         authorization\" MUST become \"escalate\", NEVER \"block\".\n\
         2. Precedence is block > escalate > allow, so rules must not accidentally overlap. When an \
         SOP gives ranges, encode disjoint ranges, e.g. allow amount <= 200; escalate amount > 200 \
         AND amount <= 1000; block amount > 1000. Never emit an allow rule and an escalate/block \
         rule on the same tool whose conditions can both be true.\n\
         3. A condition referencing a missing parameter aborts evaluation -> BLOCK (EVAL_ERROR). \
         Use exists (or `not exists`) when a parameter is optional.\n\
         4. Escalate by ambiguity: if the SOP is genuinely ambiguous about an amount/tool/window, \
         emit an \"escalate\" rule whose description starts with \"AMBIGUOUS: ...\" instead of \
         guessing a threshold. Never invent thresholds or tools not named by the SOP.\n\
         5. One rule per distinct effect and scope; rule_id values must be unique within the policy.\n\
         6. Every tool mentioned by the SOP's prohibitions/permissions must be covered by a rule \
         (add explicit allow rules for actions the SOP lets the agent do freely).\n\
         \n\
         Complete, valid example (copy this shape exactly):\n\
         {{\"ir_version\":\"1\",\"policy_id\":\"pol_refunds\",\"version\":1,\
         \"description\":\"Refund SOP for support agents\",\"rules\":[\
         {{\"rule_id\":\"r-allow-small\" ,\"description\":\"\\\"Support agents may refund up to $200.\\\"\",\
         \"effect\":\"allow\",\"target\":{{\"tools\":[\"stripe.refunds.create\"],\"agent_roles\":[\"support\"],\"agent_ids\":[]}},\
         \"condition\":{{\"op\":\"lte\",\"left\":{{\"param\":\"amount\"}},\"right\":{{\"value\":200}}}}}},\
         {{\"rule_id\":\"r-escalate-mid\",\"description\":\"\\\"Refunds between $200 and $1000 need manager approval.\\\"\",\
         \"effect\":\"escalate\",\"target\":{{\"tools\":[\"stripe.refunds.create\"],\"agent_roles\":[\"support\"],\"agent_ids\":[]}},\
         \"condition\":{{\"op\":\"and\",\"args\":[\
         {{\"op\":\"gt\",\"left\":{{\"param\":\"amount\"}},\"right\":{{\"value\":200}}}},\
         {{\"op\":\"lte\",\"left\":{{\"param\":\"amount\"}},\"right\":{{\"value\":1000}}}}]}}}},\
         {{\"rule_id\":\"r-block-large\",\"description\":\"\\\"Refunds over $1000 are forbidden.\\\"\",\
         \"effect\":\"block\",\"target\":{{\"tools\":[\"stripe.refunds.create\"],\"agent_roles\":[\"support\"],\"agent_ids\":[]}},\
         \"condition\":{{\"op\":\"gt\",\"left\":{{\"param\":\"amount\"}},\"right\":{{\"value\":1000}}}}}},\
         {{\"rule_id\":\"r-block-no-customer\",\"description\":\"\\\"A refund must identify a customer.\\\"\",\
         \"effect\":\"block\",\"target\":{{\"tools\":[\"stripe.refunds.create\"],\"agent_roles\":[\"support\"],\"agent_ids\":[]}},\
         \"condition\":{{\"op\":\"not\",\"args\":[{{\"op\":\"exists\",\"param\":\"customer_id\"}}]}}}},\
         {{\"rule_id\":\"r-block-destructive\",\"description\":\"\\\"Never run recursive force deletes.\\\"\",\
         \"effect\":\"block\",\"target\":{{\"tools\":[\"shell.exec\"],\"agent_roles\":[],\"agent_ids\":[]}},\
         \"condition\":{{\"op\":\"matches\",\"left\":{{\"param\":\"command\"}},\"pattern\":\"^rm -rf*$\"}}}},\
         {{\"rule_id\":\"r-allow-status\",\"description\":\"\\\"git status is always safe.\\\"\",\
         \"effect\":\"allow\",\"target\":{{\"tools\":[\"shell.exec\"],\"agent_roles\":[],\"agent_ids\":[]}},\
         \"condition\":{{\"op\":\"matches\",\"left\":{{\"param\":\"command\"}},\"pattern\":\"^git status*$\"}}}}\
         ]}}\n\
         \n\
         SOP:\n\
         ---\n\
         {sop}\n\
         ---\n\
         Output ONLY the IR JSON now."
    )
}

/// The re-prompt after a validation failure (wall 1: exactly one retry).
/// Includes the validation error AND the previous rejected output so the model
/// can correct the specific mistake instead of regenerating blindly.
pub fn retry_prompt(sop: &str, previous_output: &str, error_hint: &str) -> String {
    format!(
        "{base}\n\n\
         ---\n\
         Your previous answer failed validation.\n\
         Validation error:\n{error_hint}\n\
         Previous answer:\n---\n{previous_output}\n---\n\
         Fix the reported error and output the complete corrected Policy IR JSON now.",
        base = compile_prompt(sop),
        previous_output = previous_output,
        error_hint = error_hint,
    )
}

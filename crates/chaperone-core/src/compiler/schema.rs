//! The machine-readable Policy IR JSON Schema sent to structured-output
//! providers (flows/01: schema-constrained compile).
//!
//! Generated from the Rust IR types via `schemars` (single source of truth —
//! the same types the engine parses), then normalized to the subset of JSON
//! Schema that the provider APIs accept:
//!   - `oneOf` → `anyOf` (Anthropic rejects `oneOf`; OpenAI lists `anyOf`);
//!   - every object lists ALL properties in `required` and sets
//!     `additionalProperties: false` (OpenAI strict mode requirement);
//!   - unsupported constraints/formats removed (`minimum`, `maximum`,
//!     `default`, integer `format: "uint32"`, `$schema`, `const`→`enum`);
//!   - `ConditionNode` variants that differ only in their `op` enum are merged
//!     into one branch (`and`/`or`/`not`, the six comparisons, `in`/`not_in`).
//!     Structured-output APIs compile each `anyOf` branch into grammar states;
//!     fewer branches keeps the schema inside provider state budgets (Gemini)
//!     while describing the exact same JSON;
//!   - logical `args` arrays carry `minItems: 1` (IR validation requires at
//!     least one argument; `not`'s exactly-one upper bound stays with IR
//!     validation because Anthropic rejects `maxItems`);
//!   - the recursive `ConditionNode` definition is unrolled to a bounded depth
//!     with a leaf-only union at the bottom, so the schema is acyclic
//!     (Anthropic rejects recursive schemas).

use serde_json::{Value, json};

/// Bounded logical nesting depth (condition at the top + 4 nested logical
/// levels; deeper nesting is still accepted by IR validation and can be
/// produced on the prompt-only path).
const CONDITION_LEVELS: usize = 4;

/// The sanitized Policy IR schema. Deterministic for a given build (built
/// once per process; the schema is static data).
pub fn policy_json_schema() -> Value {
    static SCHEMA: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let mut schema = serde_json::to_value(schemars::schema_for!(crate::models::ir::Policy))
                .expect("Policy JSON schema serializes");
            sanitize(&mut schema);
            // An arbitrary JSON literal (`{"value": ...}`) is not expressible
            // as an unconstrained schema under strict OpenAI/Anthropic rules;
            // guide the model to the scalar/array forms the policy language
            // uses in practice. IR validation + the strict serde parse still
            // enforce the full contract.
            normalize_value_operand(&mut schema);
            merge_condition_variants(&mut schema);
            require_logical_args(&mut schema);
            unroll_condition(&mut schema, CONDITION_LEVELS);
            schema
        })
        .clone()
}

/// Recursively normalize the generated schema into the provider-supported
/// subset (see module docs).
fn sanitize(node: &mut Value) {
    match node {
        Value::Object(map) => {
            if let Some(one_of) = map.remove("oneOf") {
                map.insert("anyOf".to_string(), one_of);
            }
            if let Some(c) = map.remove("const") {
                map.insert("enum".to_string(), Value::Array(vec![c]));
            }
            for key in [
                "$schema",
                "default",
                "minimum",
                "maximum",
                "exclusiveMinimum",
                "exclusiveMaximum",
                "multipleOf",
                "minLength",
                "maxLength",
                "minItems",
                "maxItems",
                "minProperties",
                "maxProperties",
            ] {
                map.remove(key);
            }
            if let Some(fmt) = map.get("format").and_then(|f| f.as_str()) {
                let allowed = matches!(
                    fmt,
                    "date-time"
                        | "time"
                        | "date"
                        | "duration"
                        | "email"
                        | "hostname"
                        | "uri"
                        | "ipv4"
                        | "ipv6"
                        | "uuid"
                );
                if !allowed {
                    map.remove("format");
                }
            }
            if map.get("type").and_then(|t| t.as_str()) == Some("object") {
                map.insert("additionalProperties".to_string(), Value::Bool(false));
                if let Some(props) = map.get("properties").and_then(|p| p.as_object()) {
                    let required: Vec<Value> =
                        props.keys().map(|k| Value::String(k.clone())).collect();
                    map.insert("required".to_string(), Value::Array(required));
                }
            }
            for value in map.values_mut() {
                sanitize(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize(item);
            }
        }
        _ => {}
    }
}

/// Replace the unconstrained `{"value": true}` operand schema with explicit
/// scalar/array variants (strict providers reject boolean `true` schemas).
fn normalize_value_operand(schema: &mut Value) {
    let Some(defs) = schema.get_mut("$defs").and_then(|d| d.as_object_mut()) else {
        return;
    };
    let Some(operand) = defs.get_mut("Operand").and_then(|o| o.as_object_mut()) else {
        return;
    };
    let Some(variants) = operand.get_mut("anyOf").and_then(|a| a.as_array_mut()) else {
        return;
    };
    for variant in variants {
        if let Some(props) = variant
            .get_mut("properties")
            .and_then(|p| p.as_object_mut())
            && props.contains_key("value")
        {
            props.insert(
                "value".to_string(),
                json!({
                    "anyOf": [
                        {"type": "string"},
                        {"type": "number"},
                        {"type": "boolean"},
                        {
                            "type": "array",
                            "items": {
                                "anyOf": [
                                    {"type": "string"},
                                    {"type": "number"},
                                    {"type": "boolean"}
                                ]
                            }
                        }
                    ]
                }),
            );
        }
    }
}

/// Collapse `ConditionNode` `anyOf` variants that are structurally identical
/// except for their `op` enum into a single branch (the six comparison ops,
/// `and`/`or`/`not`, `in`/`not_in`). Exact: a value matching any original
/// variant matches the merged branch and vice versa.
fn merge_condition_variants(schema: &mut Value) {
    let Some(variants) = schema
        .pointer_mut("/$defs/ConditionNode/anyOf")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    // `None` key = variant without an op enum (not expected for ConditionNode):
    // keep it standalone rather than merging by accident.
    let mut merged: Vec<(Option<Value>, Value)> = Vec::new();
    for variant in variants.drain(..) {
        let mut key = variant.clone();
        let key_is_grouped = if let Some(ops) = key
            .pointer_mut("/properties/op/enum")
            .and_then(Value::as_array_mut)
        {
            ops.clear();
            // Variant-level annotations can differ between otherwise identical
            // branches (e.g. `not` carries an arity note); they are not part of
            // the structural shape and cannot describe a merged branch, so
            // they are ignored by the key and dropped on merge below.
            if let Some(obj) = key.as_object_mut() {
                obj.remove("description");
                obj.remove("title");
            }
            true
        } else {
            false
        };
        if key_is_grouped
            && let Some((_, existing)) = merged
                .iter_mut()
                .find(|(k, _)| k.as_ref().is_some_and(|existing_key| *existing_key == key))
        {
            let ops = variant
                .pointer("/properties/op/enum")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let existing_ops = existing
                .pointer_mut("/properties/op/enum")
                .and_then(Value::as_array_mut)
                .expect("merged variant has an op enum");
            for op in ops {
                if !existing_ops.contains(&op) {
                    existing_ops.push(op);
                }
            }
            // Keep an annotation only when it applies to every merged branch.
            for annotation in ["description", "title"] {
                if existing.get(annotation) != variant.get(annotation)
                    && let Some(obj) = existing.as_object_mut()
                {
                    obj.remove(annotation);
                }
            }
            continue;
        }
        let group_key = if key_is_grouped { Some(key) } else { None };
        merged.push((group_key, variant));
    }
    *variants = merged.into_iter().map(|(_, variant)| variant).collect();
}

/// IR validation requires `and`/`or` to have at least one argument and `not`
/// exactly one. The schema constrains the lower bound (`minItems: 1`), which
/// every provider supports (Anthropic supports minItems 0/1; OpenAI and Gemini
/// support it); the `not` upper bound stays with IR validation because
/// Anthropic rejects `maxItems`.
fn require_logical_args(schema: &mut Value) {
    let Some(variants) = schema
        .pointer_mut("/$defs/ConditionNode/anyOf")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    for variant in variants {
        if let Some(args) = variant.pointer_mut("/properties/args") {
            args["minItems"] = json!(1);
        }
    }
}

/// Unroll the recursive `ConditionNode` definition into `CONDITION_LEVELS`
/// bounded definitions plus a leaf-only union at the bottom. No `$ref` cycles
/// remain, so strict structured-output APIs (Anthropic: no recursive schemas)
/// accept the schema.
fn unroll_condition(schema: &mut Value, levels: usize) {
    let Some(defs) = schema.get_mut("$defs").and_then(|d| d.as_object_mut()) else {
        return;
    };
    let Some(base) = defs.remove("ConditionNode") else {
        return;
    };
    let description = base.get("description").cloned();
    let variants = base
        .get("anyOf")
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default();

    let is_logical = |variant: &Value| -> bool {
        variant
            .get("properties")
            .and_then(|p| p.get("op"))
            .and_then(|op| op.get("enum"))
            .and_then(|e| e.as_array())
            .is_some_and(|enums| {
                enums
                    .iter()
                    .filter_map(|e| e.as_str())
                    .any(|op| matches!(op, "and" | "or" | "not"))
            })
    };
    let leaf_variants: Vec<Value> = variants
        .iter()
        .filter(|v| !is_logical(v))
        .cloned()
        .collect();
    let mut leaves_def = json!({"anyOf": leaf_variants});
    if let Some(desc) = &description {
        leaves_def["description"] = desc.clone();
    }
    defs.insert("ConditionLeaves".to_string(), leaves_def);

    for level in 0..levels {
        let mut level_variants = variants.clone();
        let next_ref = if level + 1 < levels {
            format!("#/$defs/ConditionNode{}", level + 1)
        } else {
            "#/$defs/ConditionLeaves".to_string()
        };
        for variant in &mut level_variants {
            replace_condition_items(variant, &next_ref);
        }
        let mut def = json!({"anyOf": level_variants});
        if let Some(desc) = &description {
            def["description"] = desc.clone();
        }
        defs.insert(format!("ConditionNode{level}"), def);
    }

    // Remaining `$ref: #/$defs/ConditionNode` (Rule.condition) points at level 0.
    replace_ref_exact(schema, "#/$defs/ConditionNode", "#/$defs/ConditionNode0");
}

/// Inside a ConditionNode variant, the `args.items` schema recurses; point it
/// at the next bounded level (or the leaf-only union at the bottom).
fn replace_condition_items(node: &mut Value, next_ref: &str) {
    match node {
        Value::Object(map) => {
            if let Some(args) = map.get_mut("args").and_then(|a| a.as_object_mut()) {
                args.insert("items".to_string(), json!({"$ref": next_ref}));
            }
            for value in map.values_mut() {
                replace_condition_items(value, next_ref);
            }
        }
        Value::Array(items) => {
            for item in items {
                replace_condition_items(item, next_ref);
            }
        }
        _ => {}
    }
}

fn replace_ref_exact(node: &mut Value, from: &str, to: &str) {
    match node {
        Value::Object(map) => {
            if map.get("$ref").and_then(|r| r.as_str()) == Some(from) {
                map.insert("$ref".to_string(), Value::String(to.to_string()));
            }
            for value in map.values_mut() {
                replace_ref_exact(value, from, to);
            }
        }
        Value::Array(items) => {
            for item in items {
                replace_ref_exact(item, from, to);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(node: &Value, f: &mut impl FnMut(&serde_json::Map<String, Value>)) {
        match node {
            Value::Object(map) => {
                f(map);
                for v in map.values() {
                    walk(v, f);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, f);
                }
            }
            _ => {}
        }
    }

    fn assert_strict_and_compatible(schema: &Value) {
        assert_eq!(schema["type"], "object");
        assert!(!schema.as_object().unwrap().contains_key("$schema"));
        walk(schema, &mut |map| {
            assert!(
                !map.contains_key("oneOf"),
                "oneOf must be converted to anyOf"
            );
            assert!(
                !map.contains_key("const"),
                "const must be converted to enum"
            );
            assert!(
                !map.contains_key("minimum"),
                "unsupported constraint remains"
            );
            assert!(!map.contains_key("default"), "default must be stripped");
            assert!(!map.contains_key("$schema"), "$schema must be stripped");
            if map.get("type").and_then(|t| t.as_str()) == Some("object") {
                assert_eq!(
                    map.get("additionalProperties"),
                    Some(&Value::Bool(false)),
                    "every object schema needs additionalProperties:false"
                );
                if let Some(props) = map.get("properties").and_then(|p| p.as_object()) {
                    let required = map
                        .get("required")
                        .and_then(|r| r.as_array())
                        .expect("object has required");
                    for key in props.keys() {
                        assert!(
                            required.contains(&Value::String(key.clone())),
                            "property {key} missing from required"
                        );
                    }
                }
            }
            if let Some(fmt) = map.get("format").and_then(|f| f.as_str()) {
                assert_ne!(fmt, "uint32", "non-string format must be stripped");
            }
        });
    }

    fn condition_variants(schema: &Value) -> &Vec<Value> {
        let defs = schema["$defs"].as_object().expect("$defs");
        let def = defs
            .get("ConditionNode")
            .or_else(|| defs.get("ConditionNode0"))
            .expect("condition definition");
        def["anyOf"].as_array().expect("condition anyOf")
    }

    fn op_enum(variant: &Value) -> Vec<String> {
        variant["properties"]["op"]["enum"]
            .as_array()
            .expect("op enum")
            .iter()
            .map(|op| op.as_str().expect("string op").to_string())
            .collect()
    }

    #[test]
    fn schema_is_strict_and_provider_compatible() {
        let schema = policy_json_schema();
        assert_strict_and_compatible(&schema);
    }

    /// Same-shape condition variants are merged into one anyOf branch: lower
    /// branching keeps the schema inside provider grammar state limits
    /// (Gemini) while describing the exact same JSON.
    #[test]
    fn condition_variants_merge_by_shape() {
        let schema = policy_json_schema();
        let variants = condition_variants(&schema);
        let all_ops: Vec<String> = variants.iter().flat_map(op_enum).collect();
        let mut sorted = all_ops.clone();
        sorted.sort();
        let mut expected = vec![
            "and",
            "or",
            "not",
            "eq",
            "ne",
            "lt",
            "lte",
            "gt",
            "gte",
            "in",
            "not_in",
            "matches",
            "exists",
            "time_between",
        ];
        expected.sort();
        assert_eq!(sorted, expected, "every op must appear exactly once");
        assert_eq!(variants.len(), 6, "variants merged into 6 shapes");

        let op_sets: Vec<Vec<String>> = variants.iter().map(op_enum).collect();
        assert!(
            op_sets.iter().any(|ops| ops == &["and", "or", "not"]),
            "logical ops share one branch"
        );
        assert!(
            op_sets
                .iter()
                .any(|ops| ops == &["eq", "ne", "lt", "lte", "gt", "gte"]),
            "comparison ops share one branch"
        );
        assert!(
            op_sets.iter().any(|ops| ops == &["in", "not_in"]),
            "in/not_in share one branch"
        );
    }

    /// IR validation requires logical `args` to be non-empty; the schema
    /// expresses the lower bound for every unrolled condition level.
    #[test]
    fn logical_args_require_at_least_one() {
        let schema = policy_json_schema();
        let defs = schema["$defs"].as_object().expect("$defs");
        let mut logical_levels = 0;
        for level in 0..CONDITION_LEVELS {
            let def = &defs[&format!("ConditionNode{level}")];
            let variants = def["anyOf"].as_array().expect("anyOf");
            if let Some(logical) = variants
                .iter()
                .find(|v| v["properties"]["args"].is_object())
            {
                logical_levels += 1;
                assert_eq!(
                    logical["properties"]["args"]["minItems"], 1,
                    "logical args at level {level} must be non-empty"
                );
                assert!(
                    logical["properties"]["args"].get("maxItems").is_none(),
                    "Anthropic rejects maxItems; `not` arity stays with IR validation"
                );
                let op_enum = op_enum(logical);
                assert_eq!(op_enum, vec!["and", "or", "not"]);
            }
        }
        assert_eq!(logical_levels, CONDITION_LEVELS);
    }

    #[test]
    fn schema_has_no_recursive_refs() {
        let schema = policy_json_schema();
        let defs = schema["$defs"].as_object().expect("$defs");
        assert!(defs.contains_key("ConditionNode0"));
        assert!(!defs.contains_key("ConditionNode"));
        assert!(defs.contains_key("ConditionLeaves"));
        // Every ConditionNodeN may only reference a strictly higher level (or
        // the leaf union) — no cycle back to itself or an earlier level.
        for level in 0..CONDITION_LEVELS {
            let def = &defs[&format!("ConditionNode{level}")];
            let mut refs = Vec::new();
            walk(def, &mut |map| {
                if let Some(r) = map.get("$ref").and_then(|r| r.as_str()) {
                    refs.push(r.to_string());
                }
            });
            for r in refs {
                if let Some(rest) = r.strip_prefix("#/$defs/ConditionNode") {
                    let target: usize = rest.parse().expect("numeric level ref");
                    assert!(
                        target > level,
                        "ConditionNode{level} must not reference {r}"
                    );
                }
                assert_ne!(r, "#/$defs/ConditionNode", "old recursive ref remains");
            }
        }
    }

    #[test]
    fn rule_condition_is_required_and_nullable() {
        let schema = policy_json_schema();
        let rule = &schema["$defs"]["Rule"];
        let required = rule["required"].as_array().expect("required");
        assert!(required.contains(&json!("condition")));
        let cond = &rule["properties"]["condition"];
        let any_of = cond["anyOf"].as_array().expect("anyOf");
        assert!(any_of.iter().any(|v| v["$ref"] == "#/$defs/ConditionNode0"));
        assert!(any_of.iter().any(|v| v["type"] == "null"));
    }
}

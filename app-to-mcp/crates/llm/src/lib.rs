//! LLM pass (#72): better names, descriptions and risk tiers for tools.
//!
//! The model on the other end of MCP picks a tool from its name and
//! description, so those matter. This crate takes the compiler's draft tools
//! and improves the wording. It never lowers a risk tier: the heuristic tier
//! the compiler set is a floor, and the LLM may only raise it.
//!
//! Only redacted material reaches the model: the endpoint, the templated input
//! schema, and UI labels seen near the click. No header values, no cookies, no
//! body values -- the recorder already stripped those, and this crate reads
//! only the spec, never the raw trace.
//!
//! A `Namer` is provider-agnostic. `HeuristicNamer` runs offline (and in CI,
//! with no key); a real provider talks to Anthropic or any OpenAI-compatible
//! endpoint. Results are cached per trace hash so recompiling a trace is free.

use std::collections::HashMap;

use app_to_mcp_spec::{AppSpec, Risk, Tool};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("naming provider failed: {0}")]
    Provider(String),
}

/// What the compiler hands to the namer for one tool. Redacted already.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolContext {
    /// `GET https://host/api/users/{id}` -- method, origin, templated path.
    pub endpoint: String,
    /// The tool's input JSON Schema (property names and types only).
    pub input_schema: serde_json::Value,
    /// UI labels near the click that triggered this request, if the recorder saw any.
    #[serde(default)]
    pub ui_labels: Vec<String>,
    /// Risk tier the compiler's heuristics assigned. The namer may only raise it.
    pub heuristic_risk: Risk,
}

/// What a namer returns for one tool.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Naming {
    /// `noun.verb`, e.g. `invoice.send`.
    pub name: String,
    /// One line, imperative: "Send the open invoice to the customer."
    pub description: String,
    /// Field name -> one-line description. Keys match the input schema.
    #[serde(default)]
    pub field_descriptions: HashMap<String, String>,
    /// Suggested tier. Clamped to `>= heuristic_risk` by `apply`.
    pub risk: Risk,
}

/// A naming provider. `HeuristicNamer` is the offline default; a network
/// provider implements the same trait against Anthropic / an OpenAI endpoint.
pub trait Namer {
    fn name_tool(&self, ctx: &ToolContext) -> Result<Naming, Error>;
}

/// Risk is ordered read < write < destructive. The LLM may raise, never lower.
fn risk_rank(r: Risk) -> u8 {
    match r {
        Risk::Read => 0,
        Risk::Write => 1,
        Risk::Destructive => 2,
    }
}

/// Clamp `suggested` so it is never weaker than `floor` (the heuristic tier).
pub fn clamp_risk(floor: Risk, suggested: Risk) -> Risk {
    if risk_rank(suggested) >= risk_rank(floor) {
        suggested
    } else {
        floor
    }
}

/// Build the redacted prompt for one tool. Public so a real provider reuses it
/// and so a test can assert no secret-shaped text leaks in.
pub fn build_prompt(ctx: &ToolContext) -> String {
    let labels = if ctx.ui_labels.is_empty() {
        "(none recorded)".to_string()
    } else {
        ctx.ui_labels.join(", ")
    };
    let schema =
        serde_json::to_string_pretty(&ctx.input_schema).unwrap_or_else(|_| "{}".to_string());
    format!(
        "You name one API tool for an MCP server. Reply with JSON only: \
{{\"name\",\"description\",\"field_descriptions\",\"risk\"}}.\n\
- name: noun.verb, lowercase, e.g. invoice.send\n\
- description: one imperative line\n\
- field_descriptions: one line per input field\n\
- risk: read | write | destructive. You may RAISE the tier below, never lower it.\n\n\
Endpoint: {endpoint}\n\
UI labels near the click: {labels}\n\
Heuristic risk (floor): {floor:?}\n\
Input schema:\n{schema}\n",
        endpoint = ctx.endpoint,
        labels = labels,
        floor = ctx.heuristic_risk,
        schema = schema,
    )
}

/// Offline namer. Turns `get_api_users` into `users.get`, writes a plain
/// description, and keeps the heuristic risk. Deterministic: used in tests and
/// whenever no API key is configured, so the compiler always produces output.
#[derive(Debug, Default, Clone)]
pub struct HeuristicNamer;

impl HeuristicNamer {
    /// `get_api_users_id` -> `users.get`; `post_1_indexes_item_query` -> `item.query`.
    fn noun_verb(method: &str, path: &str) -> String {
        let method_lc = method.to_ascii_lowercase();
        let verb = match method_lc.as_str() {
            "get" | "head" => "get",
            "post" => "create",
            "put" | "patch" => "update",
            "delete" => "delete",
            other => other,
        }
        .to_string();
        // Last meaningful path segment that is not a template or a version number.
        let noun = path
            .split('/')
            .rfind(|s| {
                !s.is_empty()
                    && !s.starts_with('{')
                    && !s.chars().all(|c| c.is_ascii_digit())
                    && !matches!(*s, "api" | "v1" | "v2" | "v3")
            })
            .unwrap_or("resource")
            .to_ascii_lowercase();
        let noun: String = noun
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        format!("{noun}.{verb}")
    }
}

impl Namer for HeuristicNamer {
    fn name_tool(&self, ctx: &ToolContext) -> Result<Naming, Error> {
        // ctx.endpoint looks like "GET https://host/api/users/{id}".
        let mut parts = ctx.endpoint.splitn(2, ' ');
        let method = parts.next().unwrap_or("GET");
        let url = parts.next().unwrap_or("");
        let path = url.split_once("://").map_or(url, |(_, rest)| {
            rest.split_once('/').map_or("/", |(_, p)| p)
        });
        let name = Self::noun_verb(method, path);

        let mut field_descriptions = HashMap::new();
        if let Some(props) = ctx
            .input_schema
            .get("properties")
            .and_then(|p| p.as_object())
        {
            for key in props.keys() {
                field_descriptions.insert(key.clone(), format!("The {key} value."));
            }
        }

        Ok(Naming {
            name,
            description: format!("{method} {path}."),
            field_descriptions,
            // Heuristic namer never raises on its own.
            risk: ctx.heuristic_risk,
        })
    }
}

/// Cache keyed by trace hash, so recompiling an unchanged trace is free and no
/// provider call repeats. The key is the caller's trace hash plus the tool name.
#[derive(Debug, Default)]
pub struct NamingCache {
    entries: HashMap<String, Naming>,
}

impl NamingCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn key(trace_hash: &str, tool_name: &str) -> String {
        format!("{trace_hash}:{tool_name}")
    }

    pub fn get(&self, trace_hash: &str, tool_name: &str) -> Option<&Naming> {
        self.entries.get(&Self::key(trace_hash, tool_name))
    }

    pub fn put(&mut self, trace_hash: &str, tool_name: &str, naming: Naming) {
        self.entries
            .insert(Self::key(trace_hash, tool_name), naming);
    }
}

/// Rewrite one tool's name, description, field descriptions and risk in place.
/// Risk is clamped so the namer can only raise the compiler's tier.
pub fn apply_to_tool(tool: &mut Tool, naming: Naming) {
    let floor = tool.risk;
    tool.name = naming.name;
    tool.description = naming.description;
    tool.risk = clamp_risk(floor, naming.risk);
    // Fold field descriptions into the input schema, if the schema has them.
    if let Some(props) = tool
        .input
        .get_mut("properties")
        .and_then(|p| p.as_object_mut())
    {
        for (field, desc) in naming.field_descriptions {
            if let Some(serde_json::Value::Object(prop)) = props.get_mut(&field) {
                prop.insert("description".to_string(), serde_json::Value::String(desc));
            }
        }
    }
}

/// Run the namer over every tool in the spec, caching per trace hash.
pub fn name_spec<N: Namer>(
    spec: &mut AppSpec,
    namer: &N,
    cache: &mut NamingCache,
    trace_hash: &str,
) -> Result<(), Error> {
    for tool in &mut spec.tools {
        let ctx = ToolContext {
            endpoint: format!(
                "{} {}{}",
                http_method_of(tool),
                spec.app.origin,
                path_of(tool)
            ),
            input_schema: tool.input.clone(),
            ui_labels: Vec::new(),
            heuristic_risk: tool.risk,
        };
        let naming = if let Some(hit) = cache.get(trace_hash, &tool.name) {
            hit.clone()
        } else {
            let fresh = namer.name_tool(&ctx)?;
            cache.put(trace_hash, &tool.name, fresh.clone());
            fresh
        };
        apply_to_tool(tool, naming);
    }
    Ok(())
}

fn http_method_of(tool: &Tool) -> &'static str {
    use app_to_mcp_spec::{Call, HttpMethod};
    match &tool.call {
        Call::Http { http } => match http.method {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Head => "HEAD",
        },
        _ => "GET",
    }
}

fn path_of(tool: &Tool) -> String {
    use app_to_mcp_spec::Call;
    match &tool.call {
        Call::Http { http } => http.path.clone(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_to_mcp_spec::{Call, HttpCall, HttpMethod};
    use serde_json::json;

    fn tool(name: &str, method: HttpMethod, path: &str, risk: Risk) -> Tool {
        Tool {
            name: name.to_string(),
            description: "draft".to_string(),
            risk,
            input: json!({"type":"object","properties":{"query":{"type":"string"}}}),
            call: Call::Http {
                http: HttpCall {
                    method,
                    path: path.to_string(),
                    query: None,
                    json: None,
                    form: None,
                },
            },
            output: None,
            fallback: None,
            test: None,
        }
    }

    #[test]
    fn llm_can_raise_risk_but_not_lower() {
        assert_eq!(
            clamp_risk(Risk::Write, Risk::Destructive),
            Risk::Destructive
        );
        assert_eq!(clamp_risk(Risk::Write, Risk::Read), Risk::Write);
        assert_eq!(clamp_risk(Risk::Read, Risk::Read), Risk::Read);
    }

    #[test]
    fn heuristic_builds_noun_verb_name() {
        let n = HeuristicNamer;
        let ctx = ToolContext {
            endpoint: "GET https://host/api/users/{id}".to_string(),
            input_schema: json!({"type":"object"}),
            ui_labels: vec![],
            heuristic_risk: Risk::Read,
        };
        let out = n.name_tool(&ctx).unwrap();
        assert_eq!(out.name, "users.get");
        assert_eq!(out.risk, Risk::Read);
    }

    #[test]
    fn apply_folds_field_descriptions_and_clamps_risk() {
        let mut t = tool(
            "get_api_items",
            HttpMethod::Post,
            "/api/items/search",
            Risk::Write,
        );
        let mut fields = HashMap::new();
        fields.insert("query".to_string(), "Search text.".to_string());
        let naming = Naming {
            name: "items.search".to_string(),
            description: "Search items.".to_string(),
            field_descriptions: fields,
            // Try to lower Write -> Read; must stay Write.
            risk: Risk::Read,
        };
        apply_to_tool(&mut t, naming);
        assert_eq!(t.name, "items.search");
        assert_eq!(t.risk, Risk::Write);
        let desc = t.input["properties"]["query"]["description"]
            .as_str()
            .unwrap();
        assert_eq!(desc, "Search text.");
    }

    #[test]
    fn cache_hits_skip_the_provider() {
        let mut cache = NamingCache::new();
        let naming = Naming {
            name: "a.b".to_string(),
            description: "d".to_string(),
            field_descriptions: HashMap::new(),
            risk: Risk::Read,
        };
        cache.put("hash1", "tool1", naming.clone());
        assert_eq!(cache.get("hash1", "tool1"), Some(&naming));
        assert_eq!(cache.get("hash1", "other"), None);
        assert_eq!(cache.get("hash2", "tool1"), None);
    }

    #[test]
    fn prompt_carries_endpoint_labels_and_floor_only() {
        let ctx = ToolContext {
            endpoint: "POST https://host/api/invoices/send".to_string(),
            input_schema: json!({"type":"object","properties":{"id":{"type":"string"}}}),
            ui_labels: vec!["Send invoice".to_string()],
            heuristic_risk: Risk::Destructive,
        };
        let p = build_prompt(&ctx);
        assert!(p.contains("POST https://host/api/invoices/send"));
        assert!(p.contains("Send invoice"));
        assert!(p.contains("Destructive"));
        // No raw value fields -- only schema types and the redacted endpoint.
        assert!(!p.contains("Authorization"));
        assert!(!p.contains("Bearer"));
    }

    #[test]
    fn name_spec_rewrites_every_tool() {
        use app_to_mcp_spec::{App, Auth, AuthKind, SpecVersion};
        let mut spec = AppSpec {
            spec: SpecVersion::V0,
            app: App {
                id: "x".to_string(),
                name: "x".to_string(),
                origin: "https://host".to_string(),
                version: 1,
                status: Default::default(),
            },
            auth: Some(Auth {
                kind: AuthKind::None,
                login_url: None,
                csrf: None,
                secret_ref: None,
                refresh: None,
            }),
            tools: vec![tool(
                "get_api_users",
                HttpMethod::Get,
                "/api/users",
                Risk::Read,
            )],
        };
        let mut cache = NamingCache::new();
        name_spec(&mut spec, &HeuristicNamer, &mut cache, "hash1").unwrap();
        assert_eq!(spec.tools[0].name, "users.get");
        assert!(cache.get("hash1", "get_api_users").is_some());
    }
}

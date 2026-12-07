//! Trace → app-to-mcp/v0 spec.
//!
//! Clustering and heuristics stay here. The document they produce is the shared
//! [`app_to_mcp_spec::AppSpec`], so `app-to-mcp lint` and (later) the runtime
//! read the same format.

use app_to_mcp_spec::TemplateValue;
use app_to_mcp_spec::{
    App, AppSpec, Auth, AuthKind, Call, Csrf, HttpCall, HttpMethod, Output, Risk, SpecVersion, Tool,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use url::Url;

#[derive(Debug, Deserialize, Clone)]
pub struct CapturedResponse {
    // status/mime_type/headers vin din trace prin serde; le va folosi runtime-ul (#73).
    #[allow(dead_code)]
    pub status: i64,
    #[allow(dead_code)]
    pub mime_type: String,
    #[allow(dead_code)]
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TraceEntry {
    // request_id/headers vin din trace prin serde; le va folosi runtime-ul (#73).
    #[allow(dead_code)]
    pub request_id: String,
    pub method: String,
    pub url: String,
    #[allow(dead_code)]
    pub headers: HashMap<String, String>,
    pub post_data: Option<String>,
    pub response: Option<CapturedResponse>,
    // Tipul de auth, pus de recorder. Vechile trace-uri nu il au -> default "none".
    #[serde(default)]
    pub auth_kind: String,
    // Perechea CSRF (nume_cookie, nume_header), pusa de recorder.
    #[serde(default)]
    pub csrf: Option<(String, String)>,
}

fn infer_json_type(val: &Value) -> &'static str {
    match val {
        Value::String(_) => "string",
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                "integer"
            } else {
                "number"
            }
        }
        Value::Bool(_) => "boolean",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::Null => "string",
    }
}

fn is_dynamic_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    if seg.len() >= 16 && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return true;
    }
    false
}

fn normalize_path(path: &str) -> String {
    let segments: Vec<String> = path
        .split('/')
        .enumerate()
        .map(|(idx, seg)| {
            // Primul segment dupa '/' (idx == 1) este adesea versiunea API-ului (ex. /1/indexes/...)
            if idx > 1 && is_dynamic_segment(seg) {
                "{id}".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect();
    segments.join("/")
}

fn build_tool_name(method: &str, normalized_path: &str) -> String {
    let clean_path: String = normalized_path
        .trim_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();

    let collapsed: Vec<&str> = clean_path.split('_').filter(|s| !s.is_empty()).collect();
    format!("{}_{}", method.to_lowercase(), collapsed.join("_"))
}

/// Fields seen in list responses → a single JSONPath for `output.pick`.
fn infer_output_pick(entries: &[TraceEntry]) -> Option<String> {
    let priority = [
        "objectID",
        "id",
        "title",
        "name",
        "url",
        "author",
        "points",
        "created_at",
    ];

    for entry in entries {
        let Some(resp) = &entry.response else {
            continue;
        };
        let Some(body_str) = &resp.body else { continue };
        let Ok(json_val) = serde_json::from_str::<Value>(body_str) else {
            continue;
        };

        if let Some(obj) = json_val.as_object() {
            for (k, v) in obj {
                if let Some(Value::Object(first_item)) = v.as_array().and_then(|arr| arr.first()) {
                    let mut pick: Vec<String> = priority
                        .iter()
                        .filter(|&&pk| first_item.contains_key(pk))
                        .map(|&pk| pk.to_string())
                        .collect();

                    for key in first_item.keys() {
                        if pick.len() >= 6 {
                            break;
                        }
                        if !key.starts_with('_') && !pick.contains(key) {
                            pick.push(key.clone());
                        }
                    }

                    if pick.is_empty() {
                        return Some(format!("$.{k}[*]"));
                    }
                    return Some(format!("$.{k}[*].{{{}}}", pick.join(", ")));
                }
            }
        }
    }

    None
}

// Clasifica riscul unui tool DOAR pe euristici (fara LLM).
// Porneste de la metoda HTTP, apoi ridica daca path-ul contine cuvinte periculoase.
// Nu coboara niciodata sub nivelul dat de metoda.
fn classify_risk(method: &str, path: &str) -> Risk {
    let path_l = path.to_lowercase();

    // Cuvinte care fac o actiune distructiva/ireversibila sau cu efect extern.
    let destructive_words = [
        "delete", "remove", "destroy", "send", "pay", "publish", "cancel", "transfer", "charge",
    ];
    if destructive_words.iter().any(|w| path_l.contains(w)) {
        return Risk::Destructive;
    }

    // Nivel de baza dupa metoda HTTP.
    match method.to_uppercase().as_str() {
        "DELETE" => Risk::Destructive,
        "POST" | "PUT" | "PATCH" => {
            // POST pe cai de citire (search/query) ramane "read" (ex. Algolia).
            let read_words = ["search", "query", "list", "find", "lookup"];
            if read_words.iter().any(|w| path_l.contains(w)) {
                Risk::Read
            } else {
                Risk::Write
            }
        }
        _ => Risk::Read, // GET, HEAD si restul
    }
}

/// Recorder labels (`cookie`, `api_key`, …) → v0 auth kinds from issue 67.
fn map_auth_kind(raw: &str) -> AuthKind {
    match raw {
        "cookie" => AuthKind::CookieSession,
        "bearer" | "basic" | "authorization" | "api_key" => AuthKind::Bearer,
        "oauth-pkce" | "oauth_pkce" => AuthKind::OauthPkce,
        _ => AuthKind::None,
    }
}

fn parse_http_method(method: &str) -> Result<HttpMethod, String> {
    match method.to_uppercase().as_str() {
        "GET" => Ok(HttpMethod::Get),
        "POST" => Ok(HttpMethod::Post),
        "PUT" => Ok(HttpMethod::Put),
        "PATCH" => Ok(HttpMethod::Patch),
        "DELETE" => Ok(HttpMethod::Delete),
        "HEAD" => Ok(HttpMethod::Head),
        other => Err(format!("unsupported HTTP method `{other}`")),
    }
}

fn placeholder(name: &str) -> TemplateValue {
    TemplateValue::String(format!("{{{{{name}}}}}"))
}

fn json_to_template(value: &Value) -> TemplateValue {
    serde_json::from_value(value.clone()).unwrap_or(TemplateValue::Null)
}

fn property_schema(type_name: &str) -> Value {
    json!({ "type": type_name })
}

// Aduna tipurile de auth vazute in trace si alege unul dominant.
// Intoarce None daca niciun request nu avea auth.
fn detect_auth(entries: &[TraceEntry], app_id: &str) -> Option<Auth> {
    // Numaram fiecare tip de auth intalnit (ignoram "none" si gol).
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries {
        if e.auth_kind.is_empty() || e.auth_kind == "none" {
            continue;
        }
        *counts.entry(e.auth_kind.clone()).or_default() += 1;
    }

    // Primul CSRF intalnit in trace (toate request-urile folosesc aceeasi pereche).
    let csrf = entries.iter().find_map(|e| {
        e.csrf.as_ref().map(|(cookie, header)| Csrf {
            from: format!("cookie:{cookie}"),
            to: format!("header:{header}"),
        })
    });

    // Tipul cel mai frecvent. Daca nu exista auth dar exista CSRF, marcam cookie
    // (CSRF insoteste de regula o sesiune pe cookie), ca sa nu pierdem perechea.
    let raw_kind = match counts.into_iter().max_by_key(|(_, n)| *n).map(|(k, _)| k) {
        Some(k) => k,
        None if csrf.is_some() => "cookie".to_string(),
        None => return None,
    };

    let kind = map_auth_kind(&raw_kind);
    let secret_ref = if kind.needs_secret() {
        Some(format!("keychain://app-to-mcp/{app_id}"))
    } else {
        None
    };

    Some(Auth {
        kind,
        login_url: None,
        csrf,
        secret_ref,
    })
}

pub fn compile_trace_to_yaml(
    trace_path: &str,
    out_path: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(trace_path)?;
    let entries: Vec<TraceEntry> = serde_json::from_str(&raw)?;

    if entries.is_empty() {
        return Err("trace.json este gol!".into());
    }

    // Detectam auth INAINTE ca bucla de clustering sa consume `entries`.
    let app_id = "recorded-web-app";
    let auth = detect_auth(&entries, app_id);

    let mut clusters: BTreeMap<(String, String, String), Vec<TraceEntry>> = BTreeMap::new();
    let mut primary_origin = String::new();

    for entry in entries {
        let Ok(parsed) = Url::parse(&entry.url) else {
            continue;
        };
        let origin = format!(
            "{}://{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or("localhost")
        );
        if primary_origin.is_empty() {
            primary_origin = origin.clone();
        }
        let norm_path = normalize_path(parsed.path());
        clusters
            .entry((entry.method.clone(), origin, norm_path))
            .or_default()
            .push(entry);
    }

    let mut tools = Vec::new();

    for ((method, _origin, norm_path), group) in clusters {
        let total = group.len();

        let mut query_observations: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut body_observations: BTreeMap<String, Vec<Value>> = BTreeMap::new();

        for item in &group {
            if let Ok(parsed) = Url::parse(&item.url) {
                for (k, v) in parsed.query_pairs() {
                    query_observations
                        .entry(k.into_owned())
                        .or_default()
                        .push(v.into_owned());
                }
            }

            if let Some(post_str) = &item.post_data
                && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(post_str)
            {
                for (k, v) in map {
                    body_observations.entry(k).or_default().push(v);
                }
            }
        }

        let mut input_properties = Map::new();
        let mut required = Vec::new();
        let mut query: BTreeMap<String, TemplateValue> = BTreeMap::new();
        let mut json_body: BTreeMap<String, TemplateValue> = BTreeMap::new();

        for (k, vals) in query_observations {
            let unique_vals: HashSet<&String> = vals.iter().collect();
            if total > 1 && unique_vals.len() == 1 {
                // Constant across samples → keep the literal in the call.
                query.insert(k, TemplateValue::String(vals[0].clone()));
            } else {
                if vals.len() == total {
                    required.push(Value::String(k.clone()));
                }
                input_properties.insert(k.clone(), property_schema("string"));
                query.insert(k.clone(), placeholder(&k));
            }
        }

        for (k, vals) in body_observations {
            let serialized_set: HashSet<String> = vals.iter().map(|v| v.to_string()).collect();
            if total > 1 && serialized_set.len() == 1 {
                json_body.insert(k, json_to_template(&vals[0]));
            } else {
                if vals.len() == total {
                    required.push(Value::String(k.clone()));
                }
                let sample = vals.last().unwrap().clone();
                input_properties.insert(k.clone(), property_schema(infer_json_type(&sample)));
                // Whole-value placeholder: runtime keeps the argument's JSON type.
                json_body.insert(k.clone(), placeholder(&k));
            }
        }

        let mut input = json!({
            "type": "object",
            "properties": input_properties,
        });
        if !required.is_empty() {
            input
                .as_object_mut()
                .expect("input object")
                .insert("required".to_string(), Value::Array(required));
        }

        let http = HttpCall {
            method: parse_http_method(&method)?,
            path: norm_path.clone(),
            query: if query.is_empty() { None } else { Some(query) },
            json: if json_body.is_empty() {
                None
            } else {
                Some(TemplateValue::Object(json_body))
            },
            form: None,
        };

        tools.push(Tool {
            name: build_tool_name(&method, &norm_path),
            description: format!("{method} {norm_path} (inferred from {total} trace samples)"),
            risk: classify_risk(&method, &norm_path),
            input,
            call: Call::Http { http },
            output: infer_output_pick(&group).map(|pick| Output { pick }),
            fallback: None,
            test: None,
        });
    }

    let spec = AppSpec {
        spec: SpecVersion::V0,
        app: App {
            id: app_id.to_string(),
            name: app_id.to_string(),
            origin: primary_origin,
            version: 1,
        },
        auth,
        tools,
    };

    let yaml_out = spec.to_yaml()?;
    std::fs::write(out_path, yaml_out)?;
    println!(
        "Compilat cu succes {} tool-uri in {}!",
        spec.tools.len(),
        out_path
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_to_mcp_spec::lint_yaml;

    #[test]
    fn risk_get_is_read() {
        assert_eq!(classify_risk("GET", "/api/users"), Risk::Read);
    }

    #[test]
    fn risk_post_search_stays_read() {
        // Un POST de cautare nu modifica nimic -> read (ex. Algolia).
        assert_eq!(
            classify_risk("POST", "/1/indexes/Item_dev/query"),
            Risk::Read
        );
        assert_eq!(classify_risk("POST", "/api/search"), Risk::Read);
    }

    #[test]
    fn risk_post_create_is_write() {
        assert_eq!(classify_risk("POST", "/api/v2/invoices"), Risk::Write);
        assert_eq!(classify_risk("PUT", "/api/users/42"), Risk::Write);
    }

    #[test]
    fn risk_delete_is_destructive() {
        assert_eq!(classify_risk("DELETE", "/api/users/42"), Risk::Destructive);
    }

    #[test]
    fn risk_dangerous_words_raise_to_destructive() {
        // Cuvintele periculoase in path ridica nivelul chiar si pe POST.
        assert_eq!(
            classify_risk("POST", "/api/invoices/send"),
            Risk::Destructive
        );
        assert_eq!(
            classify_risk("POST", "/api/payments/pay"),
            Risk::Destructive
        );
        assert_eq!(
            classify_risk("POST", "/api/posts/publish"),
            Risk::Destructive
        );
    }

    #[test]
    fn path_version_segment_not_treated_as_id() {
        // /1/indexes/... -> versiunea API ramane, nu devine {id}
        assert_eq!(
            normalize_path("/1/indexes/Item_dev/query"),
            "/1/indexes/Item_dev/query"
        );
    }

    #[test]
    fn path_numeric_id_is_normalized() {
        assert_eq!(normalize_path("/api/users/12345"), "/api/users/{id}");
    }

    #[test]
    fn recorder_auth_labels_map_to_v0_kinds() {
        assert_eq!(map_auth_kind("cookie"), AuthKind::CookieSession);
        assert_eq!(map_auth_kind("bearer"), AuthKind::Bearer);
        assert_eq!(map_auth_kind("api_key"), AuthKind::Bearer);
        assert_eq!(map_auth_kind("none"), AuthKind::None);
    }

    #[test]
    fn compiled_trace_round_trips_through_the_shared_spec() {
        let dir = std::env::temp_dir().join("app-to-mcp-compile-align");
        let _ = std::fs::create_dir_all(&dir);
        let trace_path = dir.join("trace.json");
        let spec_path = dir.join("app-spec.yaml");

        let trace = json!([
            {
                "request_id": "1",
                "method": "GET",
                "url": "https://crm.example/api/v2/customers?q=acme&size=20",
                "headers": {},
                "post_data": null,
                "response": {
                    "status": 200,
                    "mime_type": "application/json",
                    "headers": {},
                    "body": "{\"items\":[{\"id\":\"1\",\"name\":\"Acme\",\"email\":\"a@x\"}]}"
                },
                "auth_kind": "cookie",
                "csrf": ["XSRF-TOKEN", "X-XSRF-TOKEN"]
            },
            {
                "request_id": "2",
                "method": "GET",
                "url": "https://crm.example/api/v2/customers?q=beta&size=20",
                "headers": {},
                "post_data": null,
                "response": {
                    "status": 200,
                    "mime_type": "application/json",
                    "headers": {},
                    "body": "{\"items\":[{\"id\":\"2\",\"name\":\"Beta\",\"email\":\"b@x\"}]}"
                },
                "auth_kind": "cookie",
                "csrf": ["XSRF-TOKEN", "X-XSRF-TOKEN"]
            },
            {
                "request_id": "3",
                "method": "POST",
                "url": "https://crm.example/api/v2/invoices",
                "headers": {},
                "post_data": "{\"customerId\":\"1\",\"total\":10.5,\"currency\":\"EUR\",\"status\":\"draft\"}",
                "response": {
                    "status": 201,
                    "mime_type": "application/json",
                    "headers": {},
                    "body": "{\"id\":\"inv-1\"}"
                },
                "auth_kind": "cookie",
                "csrf": ["XSRF-TOKEN", "X-XSRF-TOKEN"]
            }
        ]);
        std::fs::write(&trace_path, serde_json::to_string_pretty(&trace).unwrap()).unwrap();

        compile_trace_to_yaml(trace_path.to_str().unwrap(), spec_path.to_str().unwrap())
            .expect("compile");

        let yaml = std::fs::read_to_string(&spec_path).unwrap();
        let spec = AppSpec::from_yaml(&yaml).expect("parser accepts compiler output");
        assert_eq!(spec.spec, SpecVersion::V0);
        assert_eq!(spec.app.origin, "https://crm.example");
        assert_eq!(spec.app.version, 1);
        assert_eq!(
            spec.auth.as_ref().map(|auth| auth.kind),
            Some(AuthKind::CookieSession)
        );
        assert!(
            lint_yaml(&yaml).expect("yaml").is_empty(),
            "compiler output must lint clean:\n{yaml}"
        );

        // size is constant across samples → literal; q varies → {{q}}
        let search = spec
            .tools
            .iter()
            .find(|tool| tool.name.contains("customers"))
            .expect("customers tool");
        match &search.call {
            Call::Http { http } => {
                let query = http.query.as_ref().expect("query");
                assert_eq!(query.get("q"), Some(&TemplateValue::String("{{q}}".into())));
                assert_eq!(query.get("size"), Some(&TemplateValue::String("20".into())));
            }
            other => panic!("expected http call, got {other:?}"),
        }
        assert_eq!(
            search.output.as_ref().map(|output| output.pick.as_str()),
            Some("$.items[*].{id, name, email}")
        );
    }
}

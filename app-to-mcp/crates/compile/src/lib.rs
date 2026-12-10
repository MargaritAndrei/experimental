//! Compiler (#70, #71, #72): turns a recorded trace into a `spec::AppSpec`.
//!
//! It clusters requests by (method, origin, templated path), infers which body
//! and query fields vary (tool inputs) versus stay constant (baked into the
//! call), classifies risk by heuristics, detects auth and CSRF, and reads the
//! response to pick the main result array. The output is the shared spec model,
//! so the runtime (#73) serves exactly what this emits.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use app_to_mcp_record::TraceEntry;
use app_to_mcp_spec::{
    App, AppSpec, Auth, AuthKind, Call, Csrf, HttpCall, HttpMethod, Output, Refresh, Replay, Risk,
    SpecVersion, TemplateValue, Tool,
};
use serde_json::{Value, json};
use url::Url;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("trace is empty")]
    EmptyTrace,
    #[error("failed to read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to write {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid trace JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("fixture count ({fixtures}) does not match tool count ({tools})")]
    FixtureCountMismatch { fixtures: usize, tools: usize },
}

/// Spec plus one representative trace entry per tool (same order as `spec.tools`).
#[derive(Debug)]
pub struct CompileResult {
    pub spec: AppSpec,
    pub fixtures: Vec<TraceEntry>,
}

/// Compile a trace file on disk into an `AppSpec` and per-tool fixtures.
pub fn compile_path(trace_path: &str) -> Result<CompileResult, Error> {
    let raw = std::fs::read_to_string(trace_path).map_err(|source| Error::Read {
        path: trace_path.to_string(),
        source,
    })?;
    let entries: Vec<TraceEntry> = serde_json::from_str(&raw)?;
    compile(entries)
}

/// Compile recorded entries into an `AppSpec` and per-tool fixtures.
pub fn compile(entries: Vec<TraceEntry>) -> Result<CompileResult, Error> {
    if entries.is_empty() {
        return Err(Error::EmptyTrace);
    }

    let app_id = "recorded-web-app";
    let auth = detect_auth(&entries, app_id);

    // Cluster by (method, origin, normalized path).
    let mut clusters: BTreeMap<(String, String, String), Vec<TraceEntry>> = BTreeMap::new();
    let mut origin = String::new();

    for entry in entries {
        let Ok(parsed) = Url::parse(&entry.url) else {
            continue;
        };
        let this_origin = format!(
            "{}://{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or("localhost")
        );
        if origin.is_empty() {
            origin = this_origin.clone();
        }
        let norm_path = normalize_path(parsed.path());
        clusters
            .entry((entry.method.clone(), this_origin, norm_path))
            .or_default()
            .push(entry);
    }

    let mut tools = Vec::new();
    let mut fixtures = Vec::new();

    for ((method, _origin, norm_path), group) in clusters {
        let total = group.len();
        let sample = pick_sample(&group);

        // Observed values per query key and per JSON body field.
        let mut query_obs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut body_obs: BTreeMap<String, Vec<Value>> = BTreeMap::new();

        for item in &group {
            if let Ok(parsed) = Url::parse(&item.url) {
                for (k, v) in parsed.query_pairs() {
                    query_obs
                        .entry(k.into_owned())
                        .or_default()
                        .push(v.into_owned());
                }
            }
            if let Some(post_str) = &item.post_data
                && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(post_str)
            {
                for (k, v) in map {
                    body_obs.entry(k).or_default().push(v);
                }
            }
        }

        // input JSON Schema properties + required, plus call query/json templates.
        let mut props = serde_json::Map::new();
        let mut required: Vec<String> = Vec::new();
        let mut query_tmpl: BTreeMap<String, TemplateValue> = BTreeMap::new();
        let mut json_tmpl: BTreeMap<String, TemplateValue> = BTreeMap::new();

        // Query params: constant -> baked literal; varying -> {{var}} + input prop.
        for (k, vals) in query_obs {
            let unique: HashSet<&String> = vals.iter().collect();
            if total > 1 && unique.len() == 1 {
                query_tmpl.insert(k, TemplateValue::String(vals[0].clone()));
            } else {
                if vals.len() == total {
                    required.push(k.clone());
                }
                props.insert(k.clone(), json!({"type": "string"}));
                query_tmpl.insert(k.clone(), TemplateValue::String(format!("{{{{{k}}}}}")));
            }
        }

        // Body fields: constant -> baked literal; varying -> {{var}} + typed input prop.
        for (k, vals) in body_obs {
            let serialized: HashSet<String> = vals.iter().map(|v| v.to_string()).collect();
            if total > 1 && serialized.len() == 1 {
                json_tmpl.insert(k, value_to_template(&vals[0]));
            } else {
                if vals.len() == total {
                    required.push(k.clone());
                }
                let sample_val = vals.last().unwrap();
                props.insert(k.clone(), json!({"type": infer_json_type(sample_val)}));
                json_tmpl.insert(k.clone(), TemplateValue::String(format!("{{{{{k}}}}}")));
            }
        }

        let input = build_input_schema(props, &required);
        let http = HttpCall {
            method: http_method(&method),
            path: norm_path.clone(),
            query: if query_tmpl.is_empty() {
                None
            } else {
                Some(query_tmpl)
            },
            json: if json_tmpl.is_empty() {
                None
            } else {
                Some(TemplateValue::Object(json_tmpl))
            },
            form: None,
        };

        let name = build_tool_name(&method, &norm_path);
        tools.push(Tool {
            name: name.clone(),
            description: format!("{method} {norm_path} (inferred from {total} trace samples)"),
            risk: classify_risk(&method, &norm_path),
            input,
            call: Call::Http { http },
            output: infer_output(&group),
            fallback: None,
            // Final path is filled by [`attach_replay_fixtures`] after naming.
            test: Some(Replay {
                replay: format!("traces/{name}.0.json"),
            }),
        });
        fixtures.push(sample);
    }

    Ok(CompileResult {
        spec: AppSpec {
            spec: SpecVersion::V0,
            app: App {
                id: app_id.to_string(),
                name: app_id.to_string(),
                origin,
                version: 1,
                status: Default::default(),
            },
            auth,
            tools,
        },
        fixtures,
    })
}

/// Prefer the last sample that captured a response body; otherwise the last sample.
fn pick_sample(group: &[TraceEntry]) -> TraceEntry {
    group
        .iter()
        .rev()
        .find(|entry| {
            entry
                .response
                .as_ref()
                .and_then(|resp| resp.body.as_ref())
                .is_some()
        })
        .or_else(|| group.last())
        .cloned()
        .expect("cluster group is non-empty")
}

/// Write `traces/<tool>.0.json` next to the spec and refresh each tool's `test.replay`.
///
/// Call this after LLM naming so fixture file names match the final tool names.
pub fn attach_replay_fixtures(
    spec: &mut AppSpec,
    fixtures: &[TraceEntry],
    out_dir: &Path,
) -> Result<(), Error> {
    if fixtures.len() != spec.tools.len() {
        return Err(Error::FixtureCountMismatch {
            fixtures: fixtures.len(),
            tools: spec.tools.len(),
        });
    }

    let traces_dir = out_dir.join("traces");
    std::fs::create_dir_all(&traces_dir).map_err(|source| Error::Write {
        path: traces_dir.display().to_string(),
        source,
    })?;

    for (tool, fixture) in spec.tools.iter_mut().zip(fixtures.iter()) {
        let relative = format!("traces/{}.0.json", tool.name);
        let absolute = out_dir.join(&relative);
        let json = serde_json::to_string_pretty(fixture)?;
        std::fs::write(&absolute, json).map_err(|source| Error::Write {
            path: absolute.display().to_string(),
            source,
        })?;
        tool.test = Some(Replay { replay: relative });
    }
    Ok(())
}

fn build_input_schema(props: serde_json::Map<String, Value>, required: &[String]) -> Value {
    let mut schema = serde_json::Map::new();
    schema.insert("type".to_string(), json!("object"));
    schema.insert("properties".to_string(), Value::Object(props));
    if !required.is_empty() {
        let mut req = required.to_vec();
        req.sort();
        req.dedup();
        schema.insert("required".to_string(), json!(req));
    }
    Value::Object(schema)
}

fn value_to_template(v: &Value) -> TemplateValue {
    match v {
        Value::Null => TemplateValue::Null,
        Value::Bool(b) => TemplateValue::Bool(*b),
        Value::Number(n) => TemplateValue::Number(n.clone()),
        Value::String(s) => TemplateValue::String(s.clone()),
        Value::Array(a) => TemplateValue::Array(a.iter().map(value_to_template).collect()),
        Value::Object(o) => TemplateValue::Object(
            o.iter()
                .map(|(k, v)| (k.clone(), value_to_template(v)))
                .collect(),
        ),
    }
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

fn http_method(method: &str) -> HttpMethod {
    match method.to_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "PUT" => HttpMethod::Put,
        "PATCH" => HttpMethod::Patch,
        "DELETE" => HttpMethod::Delete,
        "HEAD" => HttpMethod::Head,
        _ => HttpMethod::Post,
    }
}

// Risc pe euristici: metoda HTTP, apoi ridicat de cuvinte periculoase in path.
fn classify_risk(method: &str, path: &str) -> Risk {
    let path_l = path.to_lowercase();
    let destructive = [
        "delete", "remove", "destroy", "send", "pay", "publish", "cancel", "transfer", "charge",
    ];
    if destructive.iter().any(|w| path_l.contains(w)) {
        return Risk::Destructive;
    }
    match method.to_uppercase().as_str() {
        "DELETE" => Risk::Destructive,
        "POST" | "PUT" | "PATCH" => {
            let read_words = ["search", "query", "list", "find", "lookup"];
            if read_words.iter().any(|w| path_l.contains(w)) {
                Risk::Read
            } else {
                Risk::Write
            }
        }
        _ => Risk::Read,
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

fn infer_output(entries: &[TraceEntry]) -> Option<Output> {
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
                if v.as_array().and_then(|arr| arr.first()).is_some() {
                    return Some(Output {
                        pick: format!("$.{k}[*]"),
                    });
                }
            }
        }
    }
    None
}

// Mapeaza eticheta de auth din trace la AuthKind-ul din spec.
// Modelul spec n-are inca `api_key`; pana il adauga Radu, api_key -> None.
fn map_auth_kind(label: &str) -> AuthKind {
    match label {
        "bearer" => AuthKind::Bearer,
        "cookie" => AuthKind::CookieSession,
        // TODO(radu): adauga AuthKind::ApiKey in crates/spec; pana atunci api_key -> None.
        _ => AuthKind::None,
    }
}

fn detect_auth(entries: &[TraceEntry], app_id: &str) -> Option<Auth> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries {
        if e.auth_kind.is_empty() || e.auth_kind == "none" {
            continue;
        }
        *counts.entry(e.auth_kind.clone()).or_default() += 1;
    }

    let csrf = entries.iter().find_map(|e| {
        e.csrf.as_ref().map(|(cookie, header)| Csrf {
            from: format!("cookie:{cookie}"),
            to: format!("header:{header}"),
        })
    });

    let label = match counts.into_iter().max_by_key(|(_, n)| *n).map(|(k, _)| k) {
        Some(k) => k,
        None if csrf.is_some() => "cookie".to_string(),
        None => return None,
    };

    let kind = map_auth_kind(&label);
    Some(Auth {
        kind,
        login_url: None,
        csrf,
        secret_ref: if kind.needs_secret() {
            Some(format!("keychain://app-to-mcp/{app_id}"))
        } else {
            None
        },
        refresh: detect_refresh(entries),
    })
}

// Detecteaza call-ul de refresh (#71): daca o cerere a primit 401, cautam un
// call care REINNOIESTE tokenul -- un path care contine refresh/token/renew pe
// un endpoint de auth. Salvam doar metoda + path, niciodata tokenul intors.
fn detect_refresh(entries: &[TraceEntry]) -> Option<Refresh> {
    // A existat un 401 in trace? Fara el nu avem semnal de expirare.
    let saw_401 = entries.iter().any(|e| {
        e.response
            .as_ref()
            .map(|r| r.status == 401)
            .unwrap_or(false)
    });
    if !saw_401 {
        return None;
    }

    // Cautam un call al carui path arata ca o reinnoire de credential.
    let refresh_words = ["refresh", "renew", "token", "oauth", "session"];
    for e in entries {
        let Ok(parsed) = Url::parse(&e.url) else {
            continue;
        };
        let path = parsed.path().to_lowercase();
        let is_refreshy = refresh_words.iter().any(|w| path.contains(w));
        // Reinnoirea e un POST/PUT pe un endpoint de auth, nu un GET de date.
        let is_write = matches!(e.method.to_uppercase().as_str(), "POST" | "PUT");
        if is_refreshy && is_write {
            return Some(Refresh {
                method: http_method(&e.method),
                path: parsed.path().to_string(),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risk_get_is_read() {
        assert_eq!(classify_risk("GET", "/api/users"), Risk::Read);
    }

    #[test]
    fn risk_post_search_stays_read() {
        assert_eq!(
            classify_risk("POST", "/1/indexes/Item_dev/query"),
            Risk::Read
        );
    }

    #[test]
    fn risk_post_create_is_write() {
        assert_eq!(classify_risk("POST", "/api/v2/invoices"), Risk::Write);
    }

    #[test]
    fn risk_delete_is_destructive() {
        assert_eq!(classify_risk("DELETE", "/api/users/42"), Risk::Destructive);
    }

    #[test]
    fn risk_send_word_is_destructive() {
        assert_eq!(
            classify_risk("POST", "/api/invoices/send"),
            Risk::Destructive
        );
    }

    #[test]
    fn version_segment_not_normalized() {
        assert_eq!(
            normalize_path("/1/indexes/Item_dev/query"),
            "/1/indexes/Item_dev/query"
        );
    }

    #[test]
    fn numeric_id_normalized() {
        assert_eq!(normalize_path("/api/users/12345"), "/api/users/{id}");
    }

    #[test]
    fn api_key_maps_to_none_for_now() {
        assert_eq!(map_auth_kind("api_key"), AuthKind::None);
        assert_eq!(map_auth_kind("bearer"), AuthKind::Bearer);
        assert_eq!(map_auth_kind("cookie"), AuthKind::CookieSession);
    }

    fn entry(method: &str, url: &str, status: Option<i64>) -> TraceEntry {
        TraceEntry {
            request_id: url.to_string(),
            method: method.to_string(),
            url: url.to_string(),
            headers: std::collections::HashMap::new(),
            post_data: None,
            response: status.map(|s| app_to_mcp_record::CapturedResponse {
                status: s,
                mime_type: "application/json".to_string(),
                headers: std::collections::HashMap::new(),
                body: None,
            }),
            auth_kind: "none".to_string(),
            csrf: None,
        }
    }

    #[test]
    fn refresh_detected_after_401() {
        let entries = vec![
            entry("GET", "https://api.example/data", Some(401)),
            entry("POST", "https://api.example/auth/refresh", Some(200)),
        ];
        let r = detect_refresh(&entries).expect("refresh call found");
        assert_eq!(r.method, HttpMethod::Post);
        assert_eq!(r.path, "/auth/refresh");
    }

    #[test]
    fn no_refresh_without_a_401() {
        let entries = vec![
            entry("GET", "https://api.example/data", Some(200)),
            entry("POST", "https://api.example/auth/refresh", Some(200)),
        ];
        assert!(detect_refresh(&entries).is_none());
    }

    #[test]
    fn get_is_not_a_refresh_call() {
        // A GET to a token endpoint is reading, not renewing.
        let entries = vec![
            entry("GET", "https://api.example/data", Some(401)),
            entry("GET", "https://api.example/token/info", Some(200)),
        ];
        assert!(detect_refresh(&entries).is_none());
    }

    #[test]
    fn compile_sets_provisional_replay_and_writes_fixtures() {
        let mut with_body = entry("GET", "https://api.example/api/users?q=a", Some(200));
        with_body.response.as_mut().unwrap().body = Some(r#"{"items":[{"id":"1"}]}"#.to_string());
        let result = compile(vec![with_body]).unwrap();
        assert_eq!(result.spec.tools.len(), 1);
        assert_eq!(result.fixtures.len(), 1);
        let tool = &result.spec.tools[0];
        assert!(
            tool.test.as_ref().unwrap().replay.starts_with("traces/")
                && tool.test.as_ref().unwrap().replay.ends_with(".0.json")
        );

        let dir = tempfile_dir();
        let mut spec = result.spec;
        attach_replay_fixtures(&mut spec, &result.fixtures, &dir).unwrap();
        let replay = spec.tools[0].test.as_ref().unwrap().replay.clone();
        assert!(dir.join(&replay).is_file());
        let loaded: TraceEntry =
            serde_json::from_str(&std::fs::read_to_string(dir.join(&replay)).unwrap()).unwrap();
        assert!(loaded.response.unwrap().body.unwrap().contains("items"));
    }

    fn tempfile_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "app-to-mcp-compile-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use url::Url;

#[derive(Debug, Deserialize, Clone)]
pub struct CapturedResponse {
    pub status: i64,
    pub mime_type: String,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TraceEntry {
    pub request_id: String,
    pub method: String,
    pub url: String,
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

#[derive(Debug, Serialize)]
pub struct AppSpec {
    pub version: String,
    pub app: AppMeta,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthSpec>,
    pub tools: Vec<ToolSpec>,
}

#[derive(Debug, Serialize)]
pub struct AuthSpec {
    // "bearer" | "cookie" | "api_key" | "basic" | "authorization"
    pub kind: String,
    // Referinta catre OS keychain. Valoarea reala NU sta niciodata in spec.
    pub secret_ref: String,
    // Perechea CSRF, daca a fost detectata: de unde se citeste tokenul si unde se trimite.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub csrf: Option<CsrfSpec>,
}

#[derive(Debug, Serialize)]
pub struct CsrfSpec {
    // de unde se citeste tokenul (ex. "cookie:XSRF-TOKEN")
    pub from: String,
    // unde se trimite inapoi (ex. "header:X-XSRF-TOKEN")
    pub to: String,
}

#[derive(Debug, Serialize)]
pub struct AppMeta {
    pub name: String,
    pub base_url: String,
}

#[derive(Debug, Serialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub sample_count: usize,
    pub request: RequestTemplate,
    pub input: InputSchema,
    pub output: OutputSchema,
}

#[derive(Debug, Serialize)]
pub struct RequestTemplate {
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub static_query: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_body: Option<serde_json::Map<String, Value>>,
}

#[derive(Debug, Serialize)]
pub struct InputSchema {
    pub r#type: String,
    pub properties: BTreeMap<String, PropertySpec>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct PropertySpec {
    pub r#type: String,
    pub location: String, // "query" sau "body"
    pub example: Value,
}

#[derive(Debug, Serialize)]
pub struct OutputSchema {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items_path: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pick: Vec<String>,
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

fn infer_output_schema(entries: &[TraceEntry]) -> OutputSchema {
    let priority = ["objectID", "id", "title", "name", "url", "author", "points", "created_at"];

    for entry in entries {
        let Some(resp) = &entry.response else { continue };
        let Some(body_str) = &resp.body else { continue };
        let Ok(json_val) = serde_json::from_str::<Value>(body_str) else { continue };

        if let Some(obj) = json_val.as_object() {
            for (k, v) in obj {
                if let Some(arr) = v.as_array() {
                    if let Some(Value::Object(first_item)) = arr.first() {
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

                        return OutputSchema {
                            items_path: Some(format!("$.{}[*]", k)),
                            pick,
                        };
                    }
                }
            }
        }
    }

    OutputSchema {
        items_path: None,
        pick: Vec::new(),
    }
}

// Aduna tipurile de auth vazute in trace si alege unul dominant.
// Intoarce None daca niciun request nu avea auth.
fn detect_auth(entries: &[TraceEntry], app_id: &str) -> Option<AuthSpec> {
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
        e.csrf.as_ref().map(|(cookie, header)| CsrfSpec {
            from: format!("cookie:{}", cookie),
            to: format!("header:{}", header),
        })
    });

    // Tipul cel mai frecvent. Daca nu exista auth dar exista CSRF, marcam "cookie"
    // (CSRF insoteste de regula o sesiune pe cookie), ca sa nu pierdem perechea.
    let kind = match counts.into_iter().max_by_key(|(_, n)| *n).map(|(k, _)| k) {
        Some(k) => k,
        None if csrf.is_some() => "cookie".to_string(),
        None => return None,
    };

    Some(AuthSpec {
        kind,
        secret_ref: format!("keychain://app-to-mcp/{}", app_id),
        csrf,
    })
}

pub fn compile_trace_to_yaml(trace_path: &str, out_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(trace_path)?;
    let entries: Vec<TraceEntry> = serde_json::from_str(&raw)?;

    if entries.is_empty() {
        return Err("trace.json este gol!".into());
    }

    // Detectam auth INAINTE ca bucla de clustering sa consume `entries`.
    let app_id = "recorded-web-app";
    let auth = detect_auth(&entries, app_id);

    let mut clusters: BTreeMap<(String, String, String), Vec<TraceEntry>> = BTreeMap::new();
    let mut primary_base_url = String::new();

    for entry in entries {
        let Ok(parsed) = Url::parse(&entry.url) else { continue };
        let origin = format!(
            "{}://{}",
            parsed.scheme(),
            parsed.host_str().unwrap_or("localhost")
        );
        if primary_base_url.is_empty() {
            primary_base_url = origin.clone();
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

            if let Some(post_str) = &item.post_data {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(post_str) {
                    for (k, v) in map {
                        body_observations.entry(k).or_default().push(v);
                    }
                }
            }
        }

        let mut properties = BTreeMap::new();
        let mut required = Vec::new();
        let mut static_query = BTreeMap::new();
        let mut static_body = serde_json::Map::new();

        for (k, vals) in query_observations {
            let unique_vals: HashSet<&String> = vals.iter().collect();
            if total > 1 && unique_vals.len() == 1 {
                static_query.insert(k, vals[0].clone());
            } else {
                if vals.len() == total {
                    required.push(k.clone());
                }
                properties.insert(
                    k,
                    PropertySpec {
                        r#type: "string".to_string(),
                        location: "query".to_string(),
                        example: Value::String(vals.last().unwrap().clone()),
                    },
                );
            }
        }

        for (k, vals) in body_observations {
            let serialized_set: HashSet<String> = vals.iter().map(|v| v.to_string()).collect();
            if total > 1 && serialized_set.len() == 1 {
                static_body.insert(k, vals[0].clone());
            } else {
                if vals.len() == total {
                    required.push(k.clone());
                }
                let sample = vals.last().unwrap().clone();
                properties.insert(
                    k,
                    PropertySpec {
                        r#type: infer_json_type(&sample).to_string(),
                        location: "body".to_string(),
                        example: sample,
                    },
                );
            }
        }

        let tool_name = build_tool_name(&method, &norm_path);
        let output_schema = infer_output_schema(&group);

        tools.push(ToolSpec {
            name: tool_name,
            description: format!("{} {} (inferred from {} trace samples)", method, norm_path, total),
            sample_count: total,
            request: RequestTemplate {
                method: method.clone(),
                path: norm_path,
                static_query,
                static_body: if static_body.is_empty() {
                    None
                } else {
                    Some(static_body)
                },
            },
            input: InputSchema {
                r#type: "object".to_string(),
                properties,
                required,
            },
            output: output_schema,
        });
    }

    let spec = AppSpec {
        version: "0.1".to_string(),
        app: AppMeta {
            name: app_id.to_string(),
            base_url: primary_base_url,
        },
        auth,
        tools,
    };

    let yaml_out = serde_yaml::to_string(&spec)?;
    std::fs::write(out_path, yaml_out)?;
    println!("Compilat cu succes {} tool-uri in {}!", spec.tools.len(), out_path);

    Ok(())
}

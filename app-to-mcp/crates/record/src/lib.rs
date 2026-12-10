//! Web recorder (#69): drives a dedicated Chromium profile over CDP, captures
//! Fetch/XHR request-response pairs, redacts secrets, and writes a trace.
//!
//! The trace is the compiler's input. Secrets never reach it: headers, URL
//! query keys and JSON body fields that look sensitive are redacted here,
//! before anything is stored. `auth_kind` and `csrf` are labels only, read
//! from the raw headers before redaction, never the values.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::{Engine, engine::general_purpose::STANDARD};
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::{
    EventLoadingFinished, EventRequestWillBeSent, EventResponseReceived, GetResponseBodyParams,
    PostDataEntry, ResourceType,
};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::io::{self, AsyncBufReadExt, BufReader};
use url::Url;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CapturedResponse {
    pub status: i64,
    pub mime_type: String,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TraceEntry {
    pub request_id: String,
    pub method: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub post_data: Option<String>,
    pub response: Option<CapturedResponse>,
    // Tipul de autentificare detectat din headerele BRUTE, inainte de redactare.
    // Doar eticheta ("bearer" / "cookie" / "api_key" / "none"), niciodata valoarea.
    #[serde(default)]
    pub auth_kind: String,
    // Perechea CSRF detectata: (nume_cookie, nume_header). Doar nume, nicio valoare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf: Option<(String, String)>,
}

// Deduce tipul de autentificare din headere + url, uitandu-se la valorile REALE
// (apelat inainte de redactare). Nu salveaza nicio valoare, doar eticheta.
pub fn detect_auth_kind(raw_headers: &serde_json::Value, url_str: &str) -> String {
    if let Some(obj) = raw_headers.as_object() {
        for (k, v) in obj {
            let key = k.to_lowercase();
            let val = v.as_str().unwrap_or("");
            if key == "authorization" {
                if val.to_lowercase().starts_with("bearer ") {
                    return "bearer".to_string();
                }
                if val.to_lowercase().starts_with("basic ") {
                    return "basic".to_string();
                }
                return "authorization".to_string();
            }
            if key == "cookie" {
                return "cookie".to_string();
            }
            if key == "x-api-key" {
                return "api_key".to_string();
            }
        }
    }
    let url_l = url_str.to_lowercase();
    if url_l.contains("api-key=") || url_l.contains("api_key=") || url_l.contains("apikey=") {
        return "api_key".to_string();
    }
    "none".to_string()
}

// Detecteaza perechea CSRF (nume_cookie, nume_header). Fara valori, doar nume.
pub fn detect_csrf(raw_headers: &serde_json::Value) -> Option<(String, String)> {
    let obj = raw_headers.as_object()?;
    for (k, _v) in obj {
        let key = k.to_lowercase();
        if key.contains("csrf") || key.contains("xsrf") {
            let cookie_name = if key.contains("xsrf") {
                "XSRF-TOKEN"
            } else {
                "CSRF-TOKEN"
            };
            return Some((cookie_name.to_string(), k.clone()));
        }
    }
    None
}

fn is_noise(url_str: &str) -> bool {
    let noise_patterns = [
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "/cdn-cgi/rum",
        "telemetry.",
        "/isalive",
    ];
    noise_patterns.iter().any(|p| url_str.contains(p))
}

fn redact_url(raw_url: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };

    let sensitive_keys = [
        "key", "token", "secret", "password", "auth", "api_key", "apikey",
    ];
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            let k_lower = k.to_lowercase();
            if sensitive_keys.iter().any(|s| k_lower.contains(s)) {
                (k.into_owned(), "[REDACTED]".to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();

    if !pairs.is_empty() {
        parsed.query_pairs_mut().clear().extend_pairs(pairs);
    }
    parsed.to_string()
}

fn redact_headers(raw: &serde_json::Value) -> HashMap<String, String> {
    let mut clean = HashMap::new();
    let sensitive = [
        "authorization",
        "cookie",
        "set-cookie",
        "x-xsrf-token",
        "x-csrf-token",
        "x-api-key",
    ];

    if let Some(obj) = raw.as_object() {
        for (k, v) in obj {
            let val_str = v.as_str().unwrap_or("").to_string();
            if sensitive.contains(&k.to_lowercase().as_str()) {
                clean.insert(k.clone(), "[REDACTED]".to_string());
            } else {
                clean.insert(k.clone(), val_str);
            }
        }
    }
    clean
}

fn redact_json_value(val: &mut serde_json::Value) {
    let sensitive = [
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "credit_card",
    ];
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if sensitive.iter().any(|s| k.to_lowercase().contains(s)) {
                    *v = serde_json::Value::String("[REDACTED]".to_string());
                } else {
                    redact_json_value(v);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        _ => {}
    }
}

fn decode_and_redact_body(entries: &[PostDataEntry]) -> Option<String> {
    let raw_bytes: Vec<u8> = entries
        .iter()
        .filter_map(|entry| entry.bytes.as_ref())
        .flat_map(|b| {
            let raw: &[u8] = b.as_ref();
            STANDARD.decode(raw).unwrap_or_else(|_| raw.to_vec())
        })
        .collect();

    let text = String::from_utf8(raw_bytes).ok()?;
    if text.is_empty() {
        return None;
    }

    if let Ok(mut json_val) = serde_json::from_str::<serde_json::Value>(&text) {
        redact_json_value(&mut json_val);
        return serde_json::to_string(&json_val).ok();
    }

    Some(text)
}

/// Launch Chromium on `start_url`, capture Fetch/XHR traffic until the user
/// presses ENTER in the terminal, and return the redacted trace in order.
pub async fn record(start_url: &str) -> Result<Vec<TraceEntry>, Box<dyn std::error::Error>> {
    let builder = BrowserConfig::builder()
        .with_head()
        .user_data_dir("/tmp/app-to-mcp-profile");

    // Pe macOS, Chrome nu e in PATH: dam calea explicita. Pe Linux blocul dispare,
    // iar `builder` ramane nemodificat (fara `mut`, ca sa nu pice clippy unused_mut).
    #[cfg(target_os = "macos")]
    let builder =
        builder.chrome_executable("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome");

    let config = builder.build()?;
    let (mut browser, mut handler) = Browser::launch(config).await?;

    let handler_task = tokio::spawn(async move {
        while let Some(event) = handler.next().await {
            if event.is_err() {
                break;
            }
        }
    });

    let page = Arc::new(browser.new_page(start_url).await?);

    let mut request_events = page.event_listener::<EventRequestWillBeSent>().await?;
    let mut response_events = page.event_listener::<EventResponseReceived>().await?;
    let mut finished_events = page.event_listener::<EventLoadingFinished>().await?;

    let traces: Arc<Mutex<HashMap<String, TraceEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let order: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let traces_req = Arc::clone(&traces);
    let order_req = Arc::clone(&order);
    let req_task = tokio::spawn(async move {
        while let Some(ev) = request_events.next().await {
            let is_api = matches!(
                ev.r#type,
                Some(ResourceType::Fetch) | Some(ResourceType::Xhr)
            );
            if !is_api || is_noise(&ev.request.url) {
                continue;
            }

            let post_data = ev
                .request
                .post_data_entries
                .as_deref()
                .and_then(decode_and_redact_body);

            let id = ev.request_id.inner().clone();
            let auth_kind = detect_auth_kind(ev.request.headers.inner(), &ev.request.url);
            let csrf = detect_csrf(ev.request.headers.inner());
            let clean_url = redact_url(&ev.request.url);

            let entry = TraceEntry {
                request_id: id.clone(),
                method: ev.request.method.clone(),
                url: clean_url.clone(),
                headers: redact_headers(ev.request.headers.inner()),
                post_data,
                response: None,
                auth_kind,
                csrf,
            };

            println!("[REQ] {} {}", entry.method, clean_url);
            traces_req.lock().unwrap().insert(id.clone(), entry);
            order_req.lock().unwrap().push(id);
        }
    });

    let traces_res = Arc::clone(&traces);
    let res_task = tokio::spawn(async move {
        while let Some(ev) = response_events.next().await {
            let id = ev.request_id.inner();
            let mut map = traces_res.lock().unwrap();
            if let Some(entry) = map.get_mut(id) {
                entry.response = Some(CapturedResponse {
                    status: ev.response.status,
                    mime_type: ev.response.mime_type.clone(),
                    headers: redact_headers(ev.response.headers.inner()),
                    body: None,
                });
            }
        }
    });

    let traces_fin = Arc::clone(&traces);
    let page_fin = Arc::clone(&page);
    let fin_task = tokio::spawn(async move {
        while let Some(ev) = finished_events.next().await {
            let id_str = ev.request_id.inner().clone();
            let is_tracked = traces_fin.lock().unwrap().contains_key(&id_str);
            if !is_tracked {
                continue;
            }

            if let Ok(body_res) = page_fin
                .execute(GetResponseBodyParams::new(ev.request_id.clone()))
                .await
            {
                let mut map = traces_fin.lock().unwrap();
                if let Some(entry) = map.get_mut(&id_str)
                    && let Some(ref mut resp) = entry.response
                {
                    resp.body = Some(body_res.result.body.clone());
                    println!(
                        "[RES] {} {} -> status {} ({} bytes)",
                        entry.method,
                        entry.url,
                        resp.status,
                        body_res.result.body.len()
                    );
                }
            }
        }
    });

    println!("Browser deschis pe {start_url}! Fa actiuni in pagina.");
    println!("Apasa ENTER in terminal pentru a opri inregistrarea...");

    let mut stdin = BufReader::new(io::stdin());
    let mut line = String::new();
    stdin.read_line(&mut line).await?;

    let final_records: Vec<TraceEntry> = {
        let map = traces.lock().unwrap();
        let ord = order.lock().unwrap();
        ord.iter().filter_map(|id| map.get(id).cloned()).collect()
    };

    req_task.abort();
    res_task.abort();
    fin_task.abort();
    browser.close().await?;
    handler_task.await?;

    Ok(final_records)
}

/// A leaked secret found in a trace that is about to be committed (#71, last
/// box: never write cookies into traces committed to git). `where_` is a short
/// path like `entry[3].headers.Cookie`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceLeak {
    pub where_: String,
    pub reason: String,
}

/// Audit a trace for secrets the recorder's redaction should have removed. The
/// recorder redacts as it captures, so a clean recording returns an empty list;
/// this is the guard for a hand-edited or older trace, and the CLI / a CI check
/// can refuse to commit when it returns anything.
///
/// It reads only what is already in the trace. It flags a `Cookie` /
/// `Set-Cookie` / `Authorization` header whose value is not `[REDACTED]`, and a
/// body that still carries a `Set-Cookie`-shaped line.
pub fn audit_trace(entries: &[TraceEntry]) -> Vec<TraceLeak> {
    let mut leaks = Vec::new();
    let sensitive_headers = ["cookie", "set-cookie", "authorization", "x-api-key"];

    for (i, entry) in entries.iter().enumerate() {
        for (name, value) in &entry.headers {
            if sensitive_headers.contains(&name.to_lowercase().as_str()) && value != "[REDACTED]" {
                leaks.push(TraceLeak {
                    where_: format!("entry[{i}].headers.{name}"),
                    reason: format!("unredacted `{name}` header in a trace"),
                });
            }
        }
        if let Some(resp) = &entry.response {
            for (name, value) in &resp.headers {
                if name.to_lowercase() == "set-cookie" && value != "[REDACTED]" {
                    leaks.push(TraceLeak {
                        where_: format!("entry[{i}].response.headers.{name}"),
                        reason: "unredacted `Set-Cookie` in a response".to_string(),
                    });
                }
            }
            if let Some(body) = &resp.body
                && body.to_lowercase().contains("set-cookie:")
            {
                leaks.push(TraceLeak {
                    where_: format!("entry[{i}].response.body"),
                    reason: "response body contains a Set-Cookie line".to_string(),
                });
            }
        }
    }
    leaks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &[(&str, &str)]) -> CapturedResponse {
        CapturedResponse {
            status: 200,
            mime_type: "application/json".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: None,
        }
    }

    fn entry(headers: &[(&str, &str)], response: Option<CapturedResponse>) -> TraceEntry {
        TraceEntry {
            request_id: "r".to_string(),
            method: "GET".to_string(),
            url: "https://x.example/a".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            post_data: None,
            response,
            auth_kind: "none".to_string(),
            csrf: None,
        }
    }

    #[test]
    fn redacted_trace_is_clean() {
        let entries = vec![entry(
            &[("Cookie", "[REDACTED]"), ("Accept", "application/json")],
            Some(resp(&[("Set-Cookie", "[REDACTED]")])),
        )];
        assert!(audit_trace(&entries).is_empty());
    }

    #[test]
    fn unredacted_cookie_header_is_flagged() {
        let entries = vec![entry(&[("Cookie", "session=abc123")], None)];
        let leaks = audit_trace(&entries);
        assert_eq!(leaks.len(), 1);
        assert!(leaks[0].where_.contains("Cookie"));
    }

    #[test]
    fn set_cookie_in_response_body_is_flagged() {
        let entries = vec![entry(
            &[],
            Some(CapturedResponse {
                status: 200,
                mime_type: "text/plain".to_string(),
                headers: std::collections::HashMap::new(),
                body: Some("Set-Cookie: sid=xyz; HttpOnly".to_string()),
            }),
        )];
        assert!(!audit_trace(&entries).is_empty());
    }
}

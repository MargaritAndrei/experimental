mod compiler;
use base64::{Engine, engine::general_purpose::STANDARD};
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::network::{
    EventLoadingFinished, EventRequestWillBeSent, EventResponseReceived, GetResponseBodyParams,
    PostDataEntry, ResourceType,
};
use futures::StreamExt;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{self, AsyncBufReadExt, BufReader};
use url::Url;

#[derive(Debug, Serialize, Clone)]
struct CapturedResponse {
    status: i64,
    mime_type: String,
    headers: HashMap<String, String>,
    body: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
struct TraceEntry {
    request_id: String,
    method: String,
    url: String,
    headers: HashMap<String, String>,
    post_data: Option<String>,
    response: Option<CapturedResponse>,
    // Tipul de autentificare detectat din headerele BRUTE, inainte de redactare.
    // Doar eticheta ("bearer" / "cookie" / "api_key" / "none"), niciodata valoarea.
    auth_kind: String,
    // Perechea CSRF detectata: (nume_cookie, nume_header). Doar nume, nicio valoare.
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf: Option<(String, String)>,
}

// Deduce tipul de autentificare din headere + url, uitandu-se la valorile REALE
// (apelat inainte de redactare). Nu salveaza nicio valoare, doar eticheta.
fn detect_auth_kind(raw_headers: &serde_json::Value, url_str: &str) -> String {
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
    // Cheie API in query string (ex. Algolia: ?x-algolia-api-key=...)
    let url_l = url_str.to_lowercase();
    if url_l.contains("api-key=") || url_l.contains("api_key=") || url_l.contains("apikey=") {
        return "api_key".to_string();
    }
    "none".to_string()
}

// Detecteaza perechea CSRF: token trimis intr-un request header al carui nume
// contine "csrf"/"xsrf". Deduce numele cookie-ului pereche (XSRF-TOKEN / CSRF-TOKEN).
// Intoarce (cookie_name, header_name). Fara valori, doar nume.
fn detect_csrf(raw_headers: &serde_json::Value) -> Option<(String, String)> {
    let obj = raw_headers.as_object()?;
    for (k, _v) in obj {
        let key = k.to_lowercase();
        if key.contains("csrf") || key.contains("xsrf") {
            // Header tipic: x-xsrf-token -> cookie tipic: XSRF-TOKEN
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("compile") {
        compiler::compile_trace_to_yaml("trace.json", "app-spec.yaml")?;
        return Ok(());
    }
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

    let page = Arc::new(browser.new_page("https://hn.algolia.com").await?);

    let mut request_events = page.event_listener::<EventRequestWillBeSent>().await?;
    let mut response_events = page.event_listener::<EventResponseReceived>().await?;
    let mut finished_events = page.event_listener::<EventLoadingFinished>().await?;

    let traces: Arc<Mutex<HashMap<String, TraceEntry>>> = Arc::new(Mutex::new(HashMap::new()));
    let order: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    // 1. Ascultam Request-urile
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
            // Detectam tipul de auth si CSRF din valorile REALE, inainte sa redactam.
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

    // 2. Ascultam metadatele Response-urilor (status, headers)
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

    // 3. Cand se termina descarcarea raspunsului, preluam body-ul JSON prin CDP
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

    println!("Browser deschis pe https://hn.algolia.com! Cauta 2-3 cuvinte diferite in pagina.");
    println!("Apasa ENTER in terminal pentru a salva trace.json complet...");

    let mut stdin = BufReader::new(io::stdin());
    let mut line = String::new();
    stdin.read_line(&mut line).await?;

    let final_records: Vec<TraceEntry> = {
        let map = traces.lock().unwrap();
        let ord = order.lock().unwrap();
        ord.iter().filter_map(|id| map.get(id).cloned()).collect()
    };

    let json_output = serde_json::to_string_pretty(&final_records)?;
    std::fs::write("trace.json", json_output)?;

    println!(
        "Salvat {} perechi complete (Request + Response) in trace.json!",
        final_records.len()
    );

    req_task.abort();
    res_task.abort();
    fin_task.abort();
    browser.close().await?;
    handler_task.await?;

    Ok(())
}

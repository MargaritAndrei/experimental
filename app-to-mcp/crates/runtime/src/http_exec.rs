//! HTTP executor: templates, auth/CSRF, refresh-once, idempotent retries.

use std::collections::BTreeMap;
use std::time::Duration;

use app_to_mcp_secrets::{SecretRef, SecretStore};
use app_to_mcp_spec::{render, Auth, AuthKind, HttpCall, HttpMethod, Refresh};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde_json::{Map, Value};
use thiserror::Error;

const MAX_IDEMPOTENT_RETRIES: u32 = 3;
const INITIAL_BACKOFF_MS: u64 = 25;

#[derive(Debug, Error)]
pub enum HttpExecError {
    #[error(transparent)]
    Template(#[from] app_to_mcp_spec::Error),
    #[error(transparent)]
    Secrets(#[from] app_to_mcp_secrets::Error),
    #[error("HTTP client error: {0}")]
    Client(#[from] reqwest::Error),
    #[error("{0}")]
    Message(String),
}

/// Run one HTTP tool call against `origin`.
pub async fn execute_http(
    client: &Client,
    origin: &str,
    auth: Option<&Auth>,
    call: &HttpCall,
    args: &Map<String, Value>,
) -> Result<(StatusCode, Value), HttpExecError> {
    let credential = load_credential(auth)?;
    let mut response = send_once(client, origin, auth, call, args, credential.as_deref()).await?;

    if response.status() == StatusCode::UNAUTHORIZED {
        if let Some(refresh) = auth.and_then(|a| a.refresh.as_ref()) {
            run_refresh(client, origin, auth, refresh, credential.as_deref()).await?;
            // Secret may have been rotated out-of-band; reload once.
            let credential = load_credential(auth)?;
            response = send_once(client, origin, auth, call, args, credential.as_deref()).await?;
        }
    }

    let status = response.status();
    let body = read_body(response).await?;
    Ok((status, body))
}

async fn send_once(
    client: &Client,
    origin: &str,
    auth: Option<&Auth>,
    call: &HttpCall,
    args: &Map<String, Value>,
    credential: Option<&str>,
) -> Result<reqwest::Response, HttpExecError> {
    let method = to_reqwest_method(call.method);
    let idempotent = is_idempotent(call.method);
    let mut attempt = 0;

    loop {
        attempt += 1;
        let builder = build_request(client, origin, auth, call, args, credential, method.clone())?;
        match builder.send().await {
            Ok(response) => {
                if idempotent
                    && attempt < MAX_IDEMPOTENT_RETRIES
                    && (response.status().is_server_error()
                        || response.status() == StatusCode::REQUEST_TIMEOUT)
                {
                    tokio::time::sleep(Duration::from_millis(
                        INITIAL_BACKOFF_MS * 2u64.pow(attempt - 1),
                    ))
                    .await;
                    continue;
                }
                return Ok(response);
            }
            Err(err) if idempotent && attempt < MAX_IDEMPOTENT_RETRIES && err.is_connect() => {
                tokio::time::sleep(Duration::from_millis(
                    INITIAL_BACKOFF_MS * 2u64.pow(attempt - 1),
                ))
                .await;
                continue;
            }
            Err(err) => return Err(err.into()),
        }
    }
}

fn build_request(
    client: &Client,
    origin: &str,
    auth: Option<&Auth>,
    call: &HttpCall,
    args: &Map<String, Value>,
    credential: Option<&str>,
    method: Method,
) -> Result<RequestBuilder, HttpExecError> {
    let path = substitute_path(&call.path, args);
    let url = join_origin(origin, &path);
    let mut builder = client.request(method, url);

    if let Some(query) = &call.query {
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (key, template) in query {
            let rendered = render(template, args)?;
            pairs.push((key.clone(), value_to_query_string(&rendered)));
        }
        builder = builder.query(&pairs);
    }

    if let Some(json_body) = &call.json {
        let rendered = render(json_body, args)?;
        builder = builder.json(&rendered);
    } else if let Some(form) = &call.form {
        let mut map = BTreeMap::new();
        for (key, template) in form {
            let rendered = render(template, args)?;
            map.insert(key.clone(), value_to_query_string(&rendered));
        }
        builder = builder.form(&map);
    }

    builder = apply_auth(builder, auth, credential)?;
    Ok(builder)
}

fn load_credential(auth: Option<&Auth>) -> Result<Option<String>, HttpExecError> {
    let Some(auth) = auth else {
        return Ok(None);
    };
    if !auth.kind.needs_secret() {
        return Ok(None);
    }
    let Some(reference) = auth.secret_ref.as_deref() else {
        return Err(HttpExecError::Message(
            "auth requires secret_ref but none is set in the spec".into(),
        ));
    };
    let parsed = SecretRef::parse(reference)?;
    match SecretStore::load(&parsed) {
        Ok(value) => Ok(Some(value)),
        Err(app_to_mcp_secrets::Error::NotFound(r)) => Err(HttpExecError::Message(format!(
            "no credential in the OS keychain for `{r}`; store it before serving"
        ))),
        Err(other) => Err(other.into()),
    }
}

pub(crate) fn apply_auth(
    mut builder: RequestBuilder,
    auth: Option<&Auth>,
    credential: Option<&str>,
) -> Result<RequestBuilder, HttpExecError> {
    let Some(auth) = auth else {
        return Ok(builder);
    };
    match auth.kind {
        AuthKind::None => Ok(builder),
        AuthKind::Bearer | AuthKind::OauthPkce => {
            let secret = credential.ok_or_else(|| {
                HttpExecError::Message("bearer auth needs a keychain credential".into())
            })?;
            builder = builder.header("Authorization", format!("Bearer {secret}"));
            Ok(builder)
        }
        AuthKind::CookieSession => {
            let cookie_header = credential.ok_or_else(|| {
                HttpExecError::Message("cookie-session auth needs a keychain credential".into())
            })?;
            builder = builder.header("Cookie", cookie_header);
            if let Some(csrf) = &auth.csrf {
                let cookie_name = csrf.from.strip_prefix("cookie:").ok_or_else(|| {
                    HttpExecError::Message(format!(
                        "csrf.from must look like cookie:<name>, got `{}`",
                        csrf.from
                    ))
                })?;
                let header_name = csrf.to.strip_prefix("header:").ok_or_else(|| {
                    HttpExecError::Message(format!(
                        "csrf.to must look like header:<name>, got `{}`",
                        csrf.to
                    ))
                })?;
                let token = cookie_value(cookie_header, cookie_name).ok_or_else(|| {
                    HttpExecError::Message(format!(
                        "CSRF cookie `{cookie_name}` missing from stored Cookie header"
                    ))
                })?;
                builder = builder.header(header_name, token);
            }
            Ok(builder)
        }
    }
}

fn cookie_value(cookie_header: &str, name: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let part = part.trim();
        if let Some(value) = part
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
        {
            return Some(value.to_string());
        }
    }
    None
}

async fn run_refresh(
    client: &Client,
    origin: &str,
    auth: Option<&Auth>,
    refresh: &Refresh,
    credential: Option<&str>,
) -> Result<(), HttpExecError> {
    let call = HttpCall {
        method: refresh.method,
        path: refresh.path.clone(),
        query: None,
        json: None,
        form: None,
    };
    let empty = Map::new();
    let response = send_once(client, origin, auth, &call, &empty, credential).await?;
    if !response.status().is_success() {
        return Err(HttpExecError::Message(format!(
            "auth refresh `{} {}` failed with {}",
            method_name(refresh.method),
            refresh.path,
            response.status()
        )));
    }
    Ok(())
}

async fn read_body(response: reqwest::Response) -> Result<Value, HttpExecError> {
    let bytes = response.bytes().await?;
    if bytes.is_empty() {
        return Ok(Value::Null);
    }
    match serde_json::from_slice(&bytes) {
        Ok(value) => Ok(value),
        Err(_) => Ok(Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    }
}

fn to_reqwest_method(method: HttpMethod) -> Method {
    match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
        HttpMethod::Head => Method::HEAD,
    }
}

fn method_name(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Head => "HEAD",
    }
}

fn join_origin(origin: &str, path: &str) -> String {
    let origin = origin.trim_end_matches('/');
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    if path.starts_with('/') {
        format!("{origin}{path}")
    } else {
        format!("{origin}/{path}")
    }
}

fn substitute_path(path: &str, args: &Map<String, Value>) -> String {
    let mut out = path.to_string();
    for (key, value) in args {
        let needle = format!("{{{key}}}");
        if out.contains(&needle) {
            out = out.replace(&needle, &value_to_query_string(value));
        }
    }
    out
}

fn value_to_query_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Exported for unit tests that do not touch the network.
pub fn is_idempotent(method: HttpMethod) -> bool {
    matches!(method, HttpMethod::Get | HttpMethod::Head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_to_mcp_spec::{Csrf, TemplateValue};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn only_get_head_retry() {
        assert!(is_idempotent(HttpMethod::Get));
        assert!(is_idempotent(HttpMethod::Head));
        assert!(!is_idempotent(HttpMethod::Post));
        assert!(!is_idempotent(HttpMethod::Delete));
    }

    #[test]
    fn parses_csrf_cookie() {
        assert_eq!(
            cookie_value("a=1; XSRF-TOKEN=tok; b=2", "XSRF-TOKEN").as_deref(),
            Some("tok")
        );
    }

    #[tokio::test]
    async fn get_with_query_template() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/customers"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "items": [{"id": "1", "name": "Acme"}]
            })))
            .mount(&server)
            .await;

        let client = Client::new();
        let call = HttpCall {
            method: HttpMethod::Get,
            path: "/api/v2/customers".into(),
            query: Some(BTreeMap::from([(
                "q".into(),
                TemplateValue::String("{{query}}".into()),
            )])),
            json: None,
            form: None,
        };
        let mut args = Map::new();
        args.insert("query".into(), Value::String("acme".into()));
        let (status, body) = execute_http(&client, &server.uri(), None, &call, &args)
            .await
            .unwrap();
        assert!(status.is_success());
        assert_eq!(body["items"][0]["name"], json_str("Acme"));
    }

    #[tokio::test]
    async fn injects_bearer_header() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/secure"))
            .and(header("Authorization", "Bearer secret-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&server)
            .await;

        // Bypass keychain: call build_request path via execute with None auth is not enough.
        // Use a direct request through apply_auth in a minimal send.
        let client = Client::new();
        let builder = client.get(format!("{}/secure", server.uri()));
        let auth = Auth {
            kind: AuthKind::Bearer,
            login_url: None,
            csrf: None,
            secret_ref: Some("keychain://app-to-mcp/demo".into()),
            refresh: None,
        };
        let builder = apply_auth(builder, Some(&auth), Some("secret-token")).unwrap();
        let response = builder.send().await.unwrap();
        assert!(response.status().is_success());
    }

    #[tokio::test]
    async fn injects_csrf_from_cookie() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api"))
            .and(header("Cookie", "session=abc; XSRF-TOKEN=tok123"))
            .and(header("X-XSRF-TOKEN", "tok123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"ok": true})))
            .mount(&server)
            .await;

        let client = Client::new();
        let builder = client.post(format!("{}/api", server.uri()));
        let auth = Auth {
            kind: AuthKind::CookieSession,
            login_url: None,
            csrf: Some(Csrf {
                from: "cookie:XSRF-TOKEN".into(),
                to: "header:X-XSRF-TOKEN".into(),
            }),
            secret_ref: Some("keychain://app-to-mcp/demo".into()),
            refresh: None,
        };
        let builder =
            apply_auth(builder, Some(&auth), Some("session=abc; XSRF-TOKEN=tok123")).unwrap();
        assert!(builder.send().await.unwrap().status().is_success());
    }

    fn json_str(s: &str) -> Value {
        Value::String(s.into())
    }
}

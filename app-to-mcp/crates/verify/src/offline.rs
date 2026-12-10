//! Offline replay: mock the recorded response and check the request shape.

use std::path::Path;

use app_to_mcp_runtime::execute_http;
use app_to_mcp_spec::{HttpCall, HttpMethod, Tool};
use reqwest::Client;
use wiremock::matchers::{method, path as path_matcher};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::args::args_from_fixture;
use crate::report::ToolResult;
use crate::{http_call, load_fixture, resolve_replay};

pub async fn test_tool(tool: &Tool, traces_root: &Path) -> ToolResult {
    let Some(replay) = tool.test.as_ref() else {
        return ToolResult {
            name: tool.name.clone(),
            passed: None,
            detail: "skipped: no test.replay".into(),
        };
    };

    let Some(call) = http_call(tool) else {
        return ToolResult {
            name: tool.name.clone(),
            passed: None,
            detail: "skipped: non-HTTP call".into(),
        };
    };

    let fixture_path = resolve_replay(traces_root, &replay.replay);
    let fixture = match load_fixture(&fixture_path) {
        Ok(f) => f,
        Err(err) => {
            return ToolResult {
                name: tool.name.clone(),
                passed: Some(false),
                detail: err.to_string(),
            };
        }
    };

    match run_against_mock(call, &fixture).await {
        Ok(()) => ToolResult {
            name: tool.name.clone(),
            passed: Some(true),
            detail: "ok".into(),
        },
        Err(detail) => ToolResult {
            name: tool.name.clone(),
            passed: Some(false),
            detail,
        },
    }
}

async fn run_against_mock(
    call: &HttpCall,
    fixture: &app_to_mcp_record::TraceEntry,
) -> Result<(), String> {
    let server = MockServer::start().await;
    let expected_status = fixture
        .response
        .as_ref()
        .map(|r| r.status as u16)
        .unwrap_or(200);
    let body = fixture
        .response
        .as_ref()
        .and_then(|r| r.body.clone())
        .unwrap_or_else(|| "{}".into());

    let method_name = method_str(call.method);
    let args = args_from_fixture(call, &fixture.url, fixture.post_data.as_deref());

    // Mock expects the *recorded* path/query from the fixture. The runtime builds
    // the request from `call`; a wrong path in the spec fails the shape check.
    let recorded_path = url::Url::parse(&fixture.url)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| call.path.clone());

    let expected_query_keys: Vec<String> = call
        .query
        .as_ref()
        .map(|q| q.keys().cloned().collect())
        .unwrap_or_default();

    Mock::given(method(method_name))
        .and(path_matcher(recorded_path.as_str()))
        .and(QueryKeysPresent(expected_query_keys))
        .respond_with(
            ResponseTemplate::new(expected_status)
                .set_body_string(body)
                .insert_header("content-type", "application/json"),
        )
        .mount(&server)
        .await;

    let client = Client::new();
    // Offline checks request shape only — skip real auth/keychain.
    let (status, _body) = execute_http(&client, &server.uri(), None, call, &args)
        .await
        .map_err(|e| format!("request failed: {e}"))?;

    let received = server.received_requests().await.unwrap_or_default();
    if received.is_empty() {
        return Err(format!(
            "request shape mismatch: mock expected {method_name} {recorded_path}"
        ));
    }

    if status.as_u16() != expected_status {
        return Err(format!(
            "status mismatch: got {}, expected {expected_status}",
            status.as_u16()
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct QueryKeysPresent(Vec<String>);

impl wiremock::Match for QueryKeysPresent {
    fn matches(&self, request: &Request) -> bool {
        let url = &request.url;
        for key in &self.0 {
            if url.query_pairs().all(|(k, _)| k.as_ref() != key) {
                return false;
            }
        }
        true
    }
}

fn method_str(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Get => "GET",
        HttpMethod::Post => "POST",
        HttpMethod::Put => "PUT",
        HttpMethod::Patch => "PATCH",
        HttpMethod::Delete => "DELETE",
        HttpMethod::Head => "HEAD",
    }
}

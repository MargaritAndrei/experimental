//! End-to-end offline / live verify against wiremock (#74).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use app_to_mcp_record::{CapturedResponse, TraceEntry};
use app_to_mcp_spec::{
    App, AppSpec, Auth, AuthKind, Call, HttpCall, HttpMethod, Output, Replay, Risk, SpecStatus,
    SpecVersion, TemplateValue, Tool,
};
use app_to_mcp_verify::{TestMode, run_live, run_offline};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn fixture_entry(url: &str, body: &str) -> TraceEntry {
    TraceEntry {
        request_id: "1".into(),
        method: "GET".into(),
        url: url.into(),
        headers: Default::default(),
        post_data: None,
        response: Some(CapturedResponse {
            status: 200,
            mime_type: "application/json".into(),
            headers: Default::default(),
            body: Some(body.into()),
        }),
        auth_kind: "none".into(),
        csrf: None,
    }
}

fn sample_spec(origin: &str, replay: &str) -> AppSpec {
    AppSpec {
        spec: SpecVersion::V0,
        app: App {
            id: "demo".into(),
            name: "Demo".into(),
            origin: origin.into(),
            version: 1,
            status: SpecStatus::Active,
        },
        auth: Some(Auth {
            kind: AuthKind::None,
            login_url: None,
            csrf: None,
            secret_ref: None,
            refresh: None,
        }),
        tools: vec![Tool {
            name: "customers.search".into(),
            description: "search".into(),
            risk: Risk::Read,
            input: json!({
                "type": "object",
                "properties": { "q": { "type": "string" } },
                "required": ["q"]
            }),
            call: Call::Http {
                http: HttpCall {
                    method: HttpMethod::Get,
                    path: "/api/v2/customers".into(),
                    query: Some(BTreeMap::from([(
                        "q".into(),
                        TemplateValue::String("{{q}}".into()),
                    )])),
                    json: None,
                    form: None,
                },
            },
            output: Some(Output {
                pick: "$.items[*]".into(),
            }),
            fallback: None,
            test: Some(Replay {
                replay: replay.into(),
            }),
        }],
    }
}

fn write_workspace(body: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let traces = dir.path().join("traces");
    fs::create_dir_all(&traces).unwrap();
    let fixture_rel = "traces/customers.search.0.json";
    let fixture_path = dir.path().join(fixture_rel);
    let entry = fixture_entry("https://origin.example/api/v2/customers?q=acme", body);
    fs::write(&fixture_path, serde_json::to_string_pretty(&entry).unwrap()).unwrap();
    let spec_path = dir.path().join("app-spec.yaml");
    (dir, spec_path, fixture_path)
}

#[tokio::test]
async fn offline_pass_and_fail_on_path() {
    let (dir, _spec_path, _) = write_workspace(r#"{"items":[{"id":"1","name":"Acme"}]}"#);
    let mut spec = sample_spec("https://origin.example", "traces/customers.search.0.json");

    let report = run_offline(&spec, dir.path()).await;
    assert_eq!(report.mode, TestMode::Offline);
    assert_eq!(report.tools[0].passed, Some(true));
    assert!(!report.degraded);

    // Break the expected path so the mock never matches → fail.
    if let Call::Http { http } = &mut spec.tools[0].call {
        http.path = "/api/v2/wrong".into();
    }
    let report = run_offline(&spec, dir.path()).await;
    assert_eq!(report.tools[0].passed, Some(false));
    assert!(!report.degraded);
}

#[tokio::test]
async fn live_pass_then_drift_marks_degraded() {
    let good = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/customers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": [{"id": "1", "name": "Acme"}]
        })))
        .mount(&good)
        .await;

    let (dir, spec_path, _) = write_workspace(r#"{"items":[{"id":"1","name":"Acme"}]}"#);
    let mut spec = sample_spec(&good.uri(), "traces/customers.search.0.json");
    fs::write(&spec_path, spec.to_yaml().unwrap()).unwrap();

    let report = run_live(&spec_path, &mut spec, dir.path(), Some(&good.uri()))
        .await
        .unwrap();
    assert_eq!(report.mode, TestMode::Live);
    assert_eq!(report.tools[0].passed, Some(true));
    assert!(!report.degraded);
    assert_eq!(spec.app.status, SpecStatus::Active);

    // Fresh origin whose body breaks the pick (items is a string, not array).
    let bad = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/customers"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "items": "not-an-array"
        })))
        .mount(&bad)
        .await;

    let report = run_live(&spec_path, &mut spec, dir.path(), Some(&bad.uri()))
        .await
        .unwrap();
    assert_eq!(
        report.tools[0].passed,
        Some(false),
        "detail={}",
        report.tools[0].detail
    );
    assert!(report.degraded);
    assert_eq!(spec.app.status, SpecStatus::Degraded);

    let rewritten = AppSpec::from_path(&spec_path).unwrap();
    assert_eq!(rewritten.app.status, SpecStatus::Degraded);
}

#[tokio::test]
async fn live_skips_write_tools() {
    let (dir, spec_path, _) = write_workspace(r#"{"ok":true}"#);
    let mut spec = sample_spec("https://origin.example", "traces/customers.search.0.json");
    spec.tools[0].risk = Risk::Write;
    spec.tools[0].output = None;
    fs::write(&spec_path, spec.to_yaml().unwrap()).unwrap();

    let report = run_live(&spec_path, &mut spec, dir.path(), None)
        .await
        .unwrap();
    assert_eq!(report.tools[0].passed, None);
    assert!(report.tools[0].detail.contains("not read-only"));
    assert!(!report.degraded);
}

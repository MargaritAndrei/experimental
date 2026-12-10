//! Live read-only contract checks against the real (or test) origin.

use std::path::Path;

use app_to_mcp_runtime::execute_http;
use app_to_mcp_secrets::{SecretRef, SecretStore};
use app_to_mcp_spec::{Auth, Risk, Tool};
use reqwest::Client;

use crate::args::args_from_fixture;
use crate::contract::check_contract;
use crate::report::ToolResult;
use crate::{http_call, load_fixture, resolve_replay};

pub struct LiveOutcome {
    pub name: String,
    pub passed: Option<bool>,
    pub detail: String,
    /// Only true for real contract/drift failures (not auth/setup/skipped).
    pub marks_degraded: bool,
}

impl LiveOutcome {
    pub fn into_tool_result(self) -> ToolResult {
        ToolResult {
            name: self.name,
            passed: self.passed,
            detail: self.detail,
        }
    }
}

pub async fn test_tool(
    tool: &Tool,
    auth: Option<&Auth>,
    origin: &str,
    traces_root: &Path,
) -> LiveOutcome {
    let Some(replay) = tool.test.as_ref() else {
        return LiveOutcome {
            name: tool.name.clone(),
            passed: None,
            detail: "skipped: no test.replay".into(),
            marks_degraded: false,
        };
    };

    if !matches!(tool.risk, Risk::Read) {
        return LiveOutcome {
            name: tool.name.clone(),
            passed: None,
            detail: "skipped: not read-only".into(),
            marks_degraded: false,
        };
    }

    let Some(call) = http_call(tool) else {
        return LiveOutcome {
            name: tool.name.clone(),
            passed: None,
            detail: "skipped: non-HTTP call".into(),
            marks_degraded: false,
        };
    };

    if let Err(detail) = check_auth_ready(auth) {
        return LiveOutcome {
            name: tool.name.clone(),
            passed: Some(false),
            detail,
            marks_degraded: false,
        };
    }

    let fixture_path = resolve_replay(traces_root, &replay.replay);
    let fixture = match load_fixture(&fixture_path) {
        Ok(f) => f,
        Err(err) => {
            return LiveOutcome {
                name: tool.name.clone(),
                passed: Some(false),
                detail: err.to_string(),
                marks_degraded: false,
            };
        }
    };

    let args = args_from_fixture(call, &fixture.url, fixture.post_data.as_deref());
    let client = Client::new();
    let (status, body) = match execute_http(&client, origin, auth, call, &args).await {
        Ok(pair) => pair,
        Err(err) => {
            let msg = err.to_string();
            // Missing credential / template errors are setup, not drift.
            let setup = msg.contains("keychain")
                || msg.contains("credential")
                || msg.contains("secret_ref")
                || msg.contains("template variable");
            return LiveOutcome {
                name: tool.name.clone(),
                passed: Some(false),
                detail: format!("request failed: {msg}"),
                marks_degraded: !setup,
            };
        }
    };

    let fixture_body = fixture.response.as_ref().and_then(|r| r.body.as_deref());
    let pick = tool.output.as_ref().map(|o| o.pick.as_str());
    match check_contract(&body, fixture_body, pick, status.is_success()) {
        Ok(()) => LiveOutcome {
            name: tool.name.clone(),
            passed: Some(true),
            detail: "ok".into(),
            marks_degraded: false,
        },
        Err(detail) => LiveOutcome {
            name: tool.name.clone(),
            passed: Some(false),
            detail,
            marks_degraded: true,
        },
    }
}

fn check_auth_ready(auth: Option<&Auth>) -> Result<(), String> {
    let Some(auth) = auth else {
        return Ok(());
    };
    if !auth.kind.needs_secret() {
        return Ok(());
    }
    let Some(reference) = auth.secret_ref.as_deref() else {
        return Err("auth requires secret_ref but none is set in the spec".into());
    };
    let parsed = SecretRef::parse(reference).map_err(|e| e.to_string())?;
    match SecretStore::load(&parsed) {
        Ok(_) => Ok(()),
        Err(app_to_mcp_secrets::Error::NotFound(r)) => Err(format!(
            "no credential in the OS keychain for `{r}`; store it before live test"
        )),
        Err(other) => Err(other.to_string()),
    }
}

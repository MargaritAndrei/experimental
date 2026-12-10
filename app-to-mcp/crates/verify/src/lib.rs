//! Replay verification (#74): offline mock checks and live contract checks.
//!
//! `app-to-mcp test` runs these. Offline fails are setup/fixture problems;
//! only live contract drift marks the spec `degraded`.

mod args;
mod contract;
mod live;
mod offline;
mod report;

pub use report::{TestMode, TestReport, ToolResult};

use std::path::{Path, PathBuf};

use app_to_mcp_spec::{AppSpec, Call, SpecStatus};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Spec(#[from] app_to_mcp_spec::Error),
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
    #[error("invalid fixture JSON in {path}: {source}")]
    FixtureJson {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid report JSON: {0}")]
    ReportJson(#[from] serde_json::Error),
}

/// Run offline replay tests for every tool that declares `test.replay`.
pub async fn run_offline(spec: &AppSpec, traces_root: &Path) -> TestReport {
    let mut tools = Vec::new();
    for tool in &spec.tools {
        tools.push(offline::test_tool(tool, traces_root).await);
    }
    TestReport {
        mode: TestMode::Offline,
        degraded: false,
        tools,
    }
}

/// Run live read-only contract checks against `origin_override` (or the spec origin).
///
/// When any tool fails a live contract check, `mark_degraded` rewrites the YAML
/// on disk and the report sets `degraded: true`. Auth/setup failures do not.
pub async fn run_live(
    spec_path: &Path,
    spec: &mut AppSpec,
    traces_root: &Path,
    origin_override: Option<&str>,
) -> Result<TestReport, Error> {
    let origin = origin_override.unwrap_or(spec.app.origin.as_str());
    let mut tools = Vec::new();
    let mut contract_failed = false;

    for tool in &spec.tools {
        let result = live::test_tool(tool, spec.auth.as_ref(), origin, traces_root).await;
        if result.passed == Some(false) && result.marks_degraded {
            contract_failed = true;
        }
        tools.push(result.into_tool_result());
    }

    let mut degraded = false;
    if contract_failed {
        spec.app.mark_degraded();
        write_spec(spec_path, spec)?;
        degraded = true;
    }

    Ok(TestReport {
        mode: TestMode::Live,
        degraded,
        tools,
    })
}

/// Load the spec, run offline or live, write `test-results.json` next to the spec.
pub async fn run_path(spec_path: &Path, live: bool) -> Result<TestReport, Error> {
    let mut spec = AppSpec::from_path(spec_path)?;
    let traces_root = spec_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let report = if live {
        run_live(spec_path, &mut spec, &traces_root, None).await?
    } else {
        run_offline(&spec, &traces_root).await
    };

    write_report(spec_path, &report)?;
    Ok(report)
}

fn write_spec(path: &Path, spec: &AppSpec) -> Result<(), Error> {
    let yaml = spec.to_yaml()?;
    std::fs::write(path, yaml).map_err(|source| Error::Write {
        path: path.display().to_string(),
        source,
    })
}

fn write_report(spec_path: &Path, report: &TestReport) -> Result<(), Error> {
    let out = report_path(spec_path);
    let envelope = serde_json::json!({
        "spec": spec_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app-spec.yaml"),
        "mode": report.mode,
        "degraded": report.degraded,
        "tools": report.tools,
    });
    let json = serde_json::to_string_pretty(&envelope)?;
    std::fs::write(&out, json).map_err(|source| Error::Write {
        path: out.display().to_string(),
        source,
    })?;
    Ok(())
}

fn report_path(spec_path: &Path) -> PathBuf {
    match spec_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("test-results.json"),
        _ => PathBuf::from("test-results.json"),
    }
}

pub(crate) fn resolve_replay(traces_root: &Path, replay: &str) -> PathBuf {
    let candidate = Path::new(replay);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        traces_root.join(candidate)
    }
}

pub(crate) fn load_fixture(path: &Path) -> Result<app_to_mcp_record::TraceEntry, Error> {
    let raw = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.display().to_string(),
        source,
    })?;
    serde_json::from_str(&raw).map_err(|source| Error::FixtureJson {
        path: path.display().to_string(),
        source,
    })
}

pub(crate) fn http_call(tool: &app_to_mcp_spec::Tool) -> Option<&app_to_mcp_spec::HttpCall> {
    match &tool.call {
        Call::Http { http } => Some(http),
        _ => None,
    }
}

/// True when the live run actually moved the lifecycle to Degraded.
pub fn is_degraded(spec: &AppSpec) -> bool {
    matches!(spec.app.status, SpecStatus::Degraded)
}

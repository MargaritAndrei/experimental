use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "app-to-mcp",
    about = "Show it an app once, get a typed MCP server for it."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Record user actions in a web or desktop app into a trace.
    Record {
        /// Target URL or application identifier.
        target: String,
    },
    /// Compile a recorded trace into a versioned app spec.
    Compile {
        /// Path to the recorded trace file.
        trace: PathBuf,
    },
    /// Serve an app spec as an MCP server over stdio.
    Serve {
        /// Path to the YAML spec file.
        spec: PathBuf,
    },
    /// Validate an app spec and check for missing risk tiers or inline secrets.
    Lint {
        /// Path to the YAML spec file.
        spec: PathBuf,
    },
    /// Replay recorded traces against an app spec to verify endpoints.
    Test {
        /// Path to the YAML spec file.
        spec: PathBuf,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Record { target } => record_trace(&target)?,
        Command::Compile { trace } => compile_trace(&trace)?,
        Command::Serve { spec } => info!(?spec, "serve: not yet implemented"),
        Command::Lint { spec } => lint_spec(&spec)?,
        Command::Test { spec } => info!(?spec, "test: not yet implemented"),
    }

    Ok(())
}

/// Record a web session into `trace.json` (#69). Runs its own tokio runtime so
/// the rest of the CLI stays sync.
fn record_trace(target: &str) -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let entries = runtime
        .block_on(app_to_mcp_record::record(target))
        .map_err(|e| anyhow::anyhow!("record failed: {e}"))?;
    let json = serde_json::to_string_pretty(&entries)?;
    std::fs::write("trace.json", json)?;
    println!("Salvat {} intrari in trace.json", entries.len());
    Ok(())
}

/// Compile a trace into an app spec, write `app-spec.yaml`, and lint it (#70-72).
fn compile_trace(trace: &Path) -> Result<()> {
    let mut spec = app_to_mcp_compile::compile_path(&trace.display().to_string())
        .map_err(|e| anyhow::anyhow!("compile failed: {e}"))?;

    // LLM pass (#72): better names, descriptions and risk tiers. The heuristic
    // namer runs offline so compile never needs a key; a real provider plugs in
    // here behind the same `Namer` trait. Keyed by the trace path for the cache.
    let trace_hash = trace.display().to_string();
    let mut cache = app_to_mcp_llm::NamingCache::new();
    app_to_mcp_llm::name_spec(
        &mut spec,
        &app_to_mcp_llm::HeuristicNamer,
        &mut cache,
        &trace_hash,
    )
    .map_err(|e| anyhow::anyhow!("naming failed: {e}"))?;

    let yaml = spec
        .to_yaml()
        .map_err(|e| anyhow::anyhow!("serialize failed: {e}"))?;
    std::fs::write("app-spec.yaml", &yaml)?;
    println!("Compilat {} tool-uri in app-spec.yaml", spec.tools.len());
    Ok(())
}

/// Print one line per problem and exit 1. An empty report is a clean spec:
/// the shell can tell the two apart without parsing the messages.
fn lint_spec(path: &Path) -> Result<()> {
    let findings = app_to_mcp_spec::lint_path(path)?;
    if findings.is_empty() {
        println!("{}: ok", path.display());
        return Ok(());
    }
    for finding in &findings {
        eprintln!("error: {finding}");
    }
    bail!("{} problem(s) in {}", findings.len(), path.display());
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn verify_cli() {
        Cli::command().debug_assert();
    }
}

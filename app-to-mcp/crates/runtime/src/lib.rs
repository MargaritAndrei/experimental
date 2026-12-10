//! Serve an app spec as an MCP server (#73).
//!
//! `app-to-mcp serve <spec>` loads the YAML, exposes each tool over stdio via
//! `rmcp`, validates arguments against the tool's input schema, runs the HTTP
//! call (auth + CSRF from the spec / keychain), projects `output.pick`, and
//! returns `structuredContent`. GraphQL and UI calls are rejected until later
//! milestones. Streamable HTTP transport is also deferred.

mod http_exec;
mod policy;
mod project;
mod reload;
mod server;
mod validate;

pub use http_exec::{execute_http, HttpExecError};
pub use policy::{check_policy, AuditEvent, PolicyDecision, PolicyError};
pub use project::{project_output, truncate_value, DEFAULT_MAX_OUTPUT_BYTES};
pub use reload::SpecStore;
pub use validate::validate_args;

use std::path::Path;

use thiserror::Error;

/// Failures that stop the server from starting (bad path, bad YAML).
#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Spec(#[from] app_to_mcp_spec::Error),
    #[error("MCP server failed: {0}")]
    Serve(String),
}

/// Load `path` and serve it as an MCP server on stdio until the client disconnects.
pub async fn serve_stdio(path: impl AsRef<Path>) -> Result<(), Error> {
    let path = path.as_ref().to_path_buf();
    let store = SpecStore::load(path)?;
    server::run_stdio(store)
        .await
        .map_err(|err| Error::Serve(err.to_string()))
}

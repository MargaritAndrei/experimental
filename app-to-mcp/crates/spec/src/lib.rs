//! The app spec is the contract the rest of app-to-mcp shares.
//!
//! The recorder and the compiler write it, the runtime serves it, the cockpit
//! edits it and (later) the registry distributes it. `docs/spec-example.yaml`
//! is the canonical example; this crate is that file as types, plus the JSON
//! Schema published next to it, plus `lint`.
//!
//! `lint` exists because two rules are not expressible as JSON Schema alone:
//! a tool must name its risk tier, and a spec must never contain a literal
//! secret (`secret_ref` points at the OS keychain instead).

mod lint;
mod model;
mod schema;
mod template;

pub use lint::{lint_path, lint_yaml, Finding, FindingKind};
pub use model::{
    App, AppSpec, Auth, AuthKind, Call, Csrf, Fallback, GraphqlCall, HttpCall, HttpMethod, Output,
    Refresh, Replay, Risk, SpecStatus, SpecVersion, Tool, UiCall,
};
pub use schema::spec_json_schema;
pub use template::{render, TemplateValue};

use std::path::Path;

/// A spec file could not be read or is not YAML at all.
///
/// A spec that parses but breaks a rule is not an [`Error`]: [`lint_yaml`]
/// returns it as a list of [`Finding`]s, so one run reports every problem.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// `{{name}}` was rendered, but the caller did not supply `name`.
    #[error("template variable `{name}` is not defined")]
    UnknownVariable { name: String },
}

impl AppSpec {
    pub fn from_yaml(yaml: &str) -> Result<Self, Error> {
        Ok(serde_yaml::from_str(yaml)?)
    }

    pub fn to_yaml(&self) -> Result<String, Error> {
        Ok(serde_yaml::to_string(self)?)
    }

    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let yaml = std::fs::read_to_string(path).map_err(|source| Error::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_yaml(&yaml)
    }
}

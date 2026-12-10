//! Serde model of `docs/spec-example.yaml`.
//!
//! The YAML field names are the spec, so the Rust fields use the same names.
//! `app.version` is a counter, not a semver string: the cockpit adds one when
//! a person approves a patch. `auth.secret_ref` is a pointer such as
//! `keychain://app-to-mcp/acme-crm`; the credential stays in the OS keychain.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::template::TemplateValue;

/// Top-level document. `spec` says which revision of this format the file uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AppSpec {
    pub spec: SpecVersion,
    pub app: App,
    /// Absent only when the recorded app needs no credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    pub tools: Vec<Tool>,
}

/// `app-to-mcp/v0` is the only format this crate reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum SpecVersion {
    #[serde(rename = "app-to-mcp/v0")]
    V0,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub id: String,
    pub name: String,
    /// Site origin (`https://crm.acme.internal`) or the desktop app's identity.
    pub origin: String,
    /// Bumped on every patch a person approves in the cockpit.
    pub version: u64,
    /// Lifecycle from architecture.md. Absent in older specs → [`SpecStatus::Active`].
    #[serde(default, skip_serializing_if = "is_active_status")]
    pub status: SpecStatus,
}

impl App {
    pub fn bump_version(&mut self) {
        self.version = self.version.saturating_add(1);
    }

    pub fn mark_degraded(&mut self) {
        self.status = SpecStatus::Degraded;
    }
}

/// Spec lifecycle (draft → … → active; live test drift → degraded).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum SpecStatus {
    Draft,
    Reviewed,
    #[default]
    Active,
    Degraded,
    Published,
}

fn is_active_status(status: &SpecStatus) -> bool {
    matches!(status, SpecStatus::Active)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub kind: AuthKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrf: Option<Csrf>,
    /// Reference to the credential. Never the credential itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
    /// How a stale credential is renewed (#71). Absent when the recording saw
    /// no refresh. Optional and skipped when empty, so specs without it are
    /// unchanged. Added for M1 auth; keep in sync with the compiler's detector.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<Refresh>,
}

/// The call that renews the credential when a request returns 401. The runtime
/// replays this before retrying the original call; if it also fails, the
/// cockpit asks the user to sign in again. The spec stores the endpoint only,
/// never the token the endpoint returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Refresh {
    /// HTTP method of the renewing call, e.g. `POST`.
    pub method: HttpMethod,
    /// Path of the renewing call, e.g. `/auth/refresh`.
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum AuthKind {
    #[serde(rename = "cookie-session")]
    CookieSession,
    #[serde(rename = "bearer")]
    Bearer,
    #[serde(rename = "oauth-pkce")]
    OauthPkce,
    #[serde(rename = "none")]
    None,
}

impl AuthKind {
    /// `none` has nothing to store. Every other kind needs a `secret_ref`.
    pub fn needs_secret(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Where the CSRF token is read (`cookie:<name>`) and where it is sent (`header:<name>`).
/// The token value is a secret and is not stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Csrf {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub name: String,
    pub description: String,
    pub risk: Risk,
    /// JSON Schema of the arguments. Each tool declares its own properties.
    pub input: serde_json::Value,
    pub call: Call,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<Output>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<Fallback>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<Replay>,
}

/// `read` runs on its own, `write` is logged, `destructive` asks for approval
/// on every call. There is no default: a missing tier is a lint error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    Read,
    Write,
    Destructive,
}

/// A map with exactly one of `http`, `graphql` or `ui`.
// serde_yaml would read an externally tagged enum as `!http`. The spec file
// writes a plain map, so these are untagged one-field variants instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum Call {
    Http { http: HttpCall },
    Graphql { graphql: GraphqlCall },
    Ui { ui: UiCall },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HttpCall {
    pub method: HttpMethod,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<BTreeMap<String, TemplateValue>>,
    /// JSON body. A value that is exactly `{{var}}` keeps the variable's type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<TemplateValue>,
    /// Form body. A call uses `json` or `form`, and lint rejects a call that sets both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<BTreeMap<String, TemplateValue>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GraphqlCall {
    pub endpoint: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<BTreeMap<String, TemplateValue>>,
}

/// Desktop tools replay an element path from the accessibility tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UiCall {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Output {
    /// JSONPath. The runtime returns this slice of the response, not the raw body.
    pub pick: String,
}

/// Recorded element path the healer drives when the `call` starts failing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Fallback {
    pub ui: String,
}

/// Trace file used to replay the tool and check it still works.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Replay {
    pub replay: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_status_defaults_to_active() {
        let yaml = r#"
spec: app-to-mcp/v0
app:
  id: demo
  name: Demo
  origin: https://demo.example
  version: 1
auth:
  kind: none
tools: []
"#;
        let spec = AppSpec::from_yaml(yaml).unwrap();
        assert_eq!(spec.app.status, SpecStatus::Active);
        // Active is omitted on serialize so older readers stay happy.
        let out = spec.to_yaml().unwrap();
        assert!(!out.contains("status:"));
    }

    #[test]
    fn approved_patch_bumps_the_version() {
        let mut app = App {
            id: "acme-crm".to_string(),
            name: "Acme CRM".to_string(),
            origin: "https://crm.acme.internal".to_string(),
            version: 3,
            status: SpecStatus::Active,
        };
        app.bump_version();
        assert_eq!(app.version, 4);
    }

    #[test]
    fn ui_and_form_calls_round_trip() {
        // The published example uses http JSON and GraphQL. These two variants
        // are part of the same format, so they have to survive serde too.
        let yaml = r#"
spec: app-to-mcp/v0
app:
  id: desk
  name: Desk
  origin: https://desk.example
  version: 1
auth:
  kind: none
tools:
  - name: invoice.save
    description: Save the open invoice.
    risk: write
    input:
      type: object
    call:
      ui:
        path: Window/Invoice/Save
  - name: session.login
    description: Sign in with the form on the page.
    risk: write
    input:
      type: object
      properties:
        user: { type: string }
    call:
      http:
        method: POST
        path: /login
        form:
          user: "{{user}}"
          remember: true
"#;
        let spec = AppSpec::from_yaml(yaml).expect("fixture is valid");
        let again = AppSpec::from_yaml(&spec.to_yaml().expect("serialize"))
            .expect("serialized spec parses");
        assert_eq!(spec, again);
        assert!(matches!(spec.tools[0].call, Call::Ui { .. }));
        match &spec.tools[1].call {
            Call::Http { http } => {
                let form = http.form.as_ref().expect("form body");
                assert_eq!(form.get("remember"), Some(&TemplateValue::Bool(true)));
            }
            other => panic!("expected an http call, got {other:?}"),
        }
    }
}

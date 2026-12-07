//! Rules the JSON Schema cannot express on its own.
//!
//! The schema checks the shape (the fields exist and the enums are known).
//! Lint additionally refuses a tool with no risk tier, a `secret_ref` that is
//! not a reference, and a literal credential pasted into a call. Secrets are
//! looked for in `auth` and in `call`, not in `input`: `input` is a JSON Schema
//! describing an argument, so a property named `password` there is a parameter,
//! not a password.

use std::collections::HashSet;
use std::fmt;
use std::path::Path;

use serde_yaml::Value;

use crate::model::{AppSpec, AuthKind};
use crate::schema;
use crate::template::{placeholder_names, whole_placeholder};
use crate::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    MissingRisk,
    InvalidRisk,
    LiteralSecret,
    SecretRef,
    UnknownTemplate,
    InvalidSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: String,
    pub kind: FindingKind,
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path, self.message)
    }
}

pub fn lint_path(path: impl AsRef<Path>) -> Result<Vec<Finding>, Error> {
    let path = path.as_ref();
    let yaml = std::fs::read_to_string(path).map_err(|source| Error::Read {
        path: path.display().to_string(),
        source,
    })?;
    lint_yaml(&yaml)
}

pub fn lint_yaml(yaml: &str) -> Result<Vec<Finding>, Error> {
    let document: Value = serde_yaml::from_str(yaml)?;
    let mut findings = Vec::new();
    check_app(&document, &mut findings);
    check_auth(&document, &mut findings);
    check_tools(&document, &mut findings);
    walk_secret_sites(&document, &mut findings);

    // Shape errors from serde are reported too, unless the checks above already
    // named the same problem (a missing risk shows up here as "missing field").
    match AppSpec::from_yaml(yaml) {
        Ok(spec) => {
            if let Err(err) = schema::validate(&spec) {
                findings.push(invalid(String::from("spec"), err));
            }
        }
        Err(Error::Yaml(err)) => {
            let message = err.to_string();
            let explained = findings.iter().any(|finding| {
                matches!(
                    finding.kind,
                    FindingKind::MissingRisk | FindingKind::InvalidRisk
                ) && message.contains("risk")
            });
            if !explained {
                findings.push(invalid(
                    String::from("spec"),
                    format!("does not match the spec model: {message}"),
                ));
            }
        }
        Err(err) => findings.push(invalid(String::from("spec"), err.to_string())),
    }

    Ok(findings)
}

fn invalid(path: String, message: String) -> Finding {
    Finding {
        path,
        kind: FindingKind::InvalidSpec,
        message,
    }
}

fn check_app(document: &Value, findings: &mut Vec<Finding>) {
    let Some(origin) = get(document, "app")
        .and_then(|app| get(app, "origin"))
        .and_then(Value::as_str)
    else {
        return;
    };
    if !(origin.starts_with("https://") || origin.starts_with("http://")) {
        findings.push(invalid(
            String::from("app.origin"),
            format!("origin must be an http(s) URL, got `{origin}`"),
        ));
    }
}

fn check_auth(document: &Value, findings: &mut Vec<Finding>) {
    let Some(auth) = get(document, "auth") else {
        return;
    };
    if let Some(csrf) = get(auth, "csrf") {
        expect_prefix(csrf, "auth.csrf.from", "from", "cookie:", findings);
        expect_prefix(csrf, "auth.csrf.to", "to", "header:", findings);
    }
    // The kind is read from the YAML (not from the typed model) so a spec that
    // also fails to parse still gets this finding.
    let Some(kind_text) = get(auth, "kind").and_then(Value::as_str) else {
        return;
    };
    // Parse through the same enum the model uses, so the "which kinds need a
    // secret" rule lives in one place (`AuthKind::needs_secret`).
    let Ok(kind) = serde_yaml::from_value::<AuthKind>(Value::String(kind_text.to_string())) else {
        return;
    };
    if kind.needs_secret() && get(auth, "secret_ref").is_none() {
        findings.push(Finding {
            path: String::from("auth.secret_ref"),
            kind: FindingKind::SecretRef,
            message: format!(
                "auth kind `{kind_text}` needs a secret_ref such as keychain://app-to-mcp/<app>"
            ),
        });
    }
}

fn expect_prefix(
    value: &Value,
    path: &str,
    field: &str,
    prefix: &str,
    findings: &mut Vec<Finding>,
) {
    let ok = get(value, field)
        .and_then(Value::as_str)
        .is_some_and(|text| text.starts_with(prefix) && text.len() > prefix.len());
    if !ok {
        findings.push(invalid(
            path.to_string(),
            format!("must look like `{prefix}<name>`"),
        ));
    }
}

fn check_tools(document: &Value, findings: &mut Vec<Finding>) {
    let Some(tools) = get(document, "tools").and_then(Value::as_sequence) else {
        return;
    };
    for (index, tool) in tools.iter().enumerate() {
        let path = tool_path(index, tool);
        match get(tool, "risk").and_then(Value::as_str) {
            None => findings.push(Finding {
                path: path.clone(),
                kind: FindingKind::MissingRisk,
                message: String::from("missing risk tier (read, write or destructive)"),
            }),
            Some("read" | "write" | "destructive") => {}
            Some(other) => findings.push(Finding {
                path: path.clone(),
                kind: FindingKind::InvalidRisk,
                message: format!("risk `{other}` is not read, write or destructive"),
            }),
        }
        if let Some(output) = get(tool, "output") {
            let pick = get(output, "pick").and_then(Value::as_str);
            if !pick.is_some_and(|text| text.starts_with('$')) {
                findings.push(invalid(
                    format!("{path}.output.pick"),
                    String::from("pick must be a JSONPath starting with `$`"),
                ));
            }
        }
        if let Some(call) = get(tool, "call").and_then(|call| get(call, "http")) {
            if get(call, "json").is_some() && get(call, "form").is_some() {
                findings.push(invalid(
                    format!("{path}.call.http"),
                    String::from("an http call sets json or form, not both"),
                ));
            }
        }
        check_templates(tool, &path, findings);
    }
}

fn check_templates(tool: &Value, path: &str, findings: &mut Vec<Finding>) {
    let Some(call) = get(tool, "call") else {
        return;
    };
    let known = input_properties(tool);
    let mut seen = HashSet::new();
    collect_unknown_templates(call, &format!("{path}.call"), &known, &mut seen, findings);
}

fn input_properties(tool: &Value) -> HashSet<String> {
    get(tool, "input")
        .and_then(|input| get(input, "properties"))
        .and_then(Value::as_mapping)
        .map(|properties| {
            properties
                .keys()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn collect_unknown_templates(
    value: &Value,
    path: &str,
    known: &HashSet<String>,
    seen: &mut HashSet<String>,
    findings: &mut Vec<Finding>,
) {
    match value {
        Value::String(text) => {
            for name in placeholder_names(text) {
                if known.contains(&name) || !seen.insert(name.clone()) {
                    continue;
                }
                findings.push(Finding {
                    path: path.to_string(),
                    kind: FindingKind::UnknownTemplate,
                    message: format!("{{{{{name}}}}} is not declared in input.properties"),
                });
            }
        }
        Value::Mapping(mapping) => {
            for (key, child) in mapping {
                let Some(key) = key.as_str() else { continue };
                collect_unknown_templates(child, &format!("{path}.{key}"), known, seen, findings);
            }
        }
        Value::Sequence(items) => {
            for (index, child) in items.iter().enumerate() {
                collect_unknown_templates(
                    child,
                    &format!("{path}[{index}]"),
                    known,
                    seen,
                    findings,
                );
            }
        }
        _ => {}
    }
}

fn walk_secret_sites(document: &Value, findings: &mut Vec<Finding>) {
    if let Some(auth) = get(document, "auth") {
        walk_secrets(auth, "auth", findings);
    }
    let Some(tools) = get(document, "tools").and_then(Value::as_sequence) else {
        return;
    };
    for (index, tool) in tools.iter().enumerate() {
        let path = tool_path(index, tool);
        if let Some(call) = get(tool, "call") {
            walk_secrets(call, &format!("{path}.call"), findings);
        }
        if let Some(fallback) = get(tool, "fallback") {
            walk_secrets(fallback, &format!("{path}.fallback"), findings);
        }
    }
}

fn walk_secrets(value: &Value, path: &str, findings: &mut Vec<Finding>) {
    let Value::Mapping(mapping) = value else {
        if let Value::Sequence(items) = value {
            for (index, child) in items.iter().enumerate() {
                walk_secrets(child, &format!("{path}[{index}]"), findings);
            }
        }
        return;
    };

    for (key, child) in mapping {
        let Some(key) = key.as_str() else { continue };
        let child_path = format!("{path}.{key}");
        if key == "secret_ref" {
            check_secret_ref(child, &child_path, findings);
        } else if is_secret_key(key) {
            check_literal_secret(child, &child_path, key, findings);
        } else if let Some(text) = child.as_str() {
            if looks_like_credential(text) {
                findings.push(Finding {
                    path: child_path.clone(),
                    kind: FindingKind::LiteralSecret,
                    message: String::from(
                        "value looks like a credential; store a secret_ref instead",
                    ),
                });
            }
        }
        if child.as_mapping().is_some() || child.as_sequence().is_some() {
            walk_secrets(child, &child_path, findings);
        }
    }
}

fn check_secret_ref(value: &Value, path: &str, findings: &mut Vec<Finding>) {
    match value.as_str() {
        Some(text) if is_reference(text) => {}
        _ => findings.push(Finding {
            path: path.to_string(),
            kind: FindingKind::SecretRef,
            message: String::from(
                "secret_ref must be a reference like keychain://app-to-mcp/<app>, not the secret",
            ),
        }),
    }
}

fn check_literal_secret(value: &Value, path: &str, key: &str, findings: &mut Vec<Finding>) {
    let Some(text) = scalar_text(value) else {
        return;
    };
    if text.is_empty() || is_safe_secret_value(&text) {
        return;
    }
    findings.push(Finding {
        path: path.to_string(),
        kind: FindingKind::LiteralSecret,
        message: format!(
            "literal secret in `{key}`; the spec may only store a reference such as keychain://..."
        ),
    });
}

/// Argument definitions are schemas, so a secret-shaped key only counts when
/// its value is a scalar someone could actually send.
fn is_secret_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|char| *char != '_' && *char != '-')
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        normalized.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "apikey"
            | "apisecret"
            | "authorization"
            | "accesskey"
            | "privatekey"
            | "clientsecret"
            | "refreshtoken"
            | "accesstoken"
    )
}

fn is_safe_secret_value(text: &str) -> bool {
    text == "[REDACTED]" || whole_placeholder(text).is_some() || is_reference(text)
}

fn is_reference(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || matches!(char, '+' | '.' | '-'))
        && !rest.is_empty()
        && !rest.chars().any(char::is_whitespace)
}

fn looks_like_credential(text: &str) -> bool {
    let text = text.trim();
    if text.starts_with("ghp_") || text.starts_with("github_pat_") {
        return true;
    }
    if (text.starts_with("sk-") || text.starts_with("sk_")) && text.len() >= 20 {
        return true;
    }
    if text.len() == 20
        && text.starts_with("AKIA")
        && text
            .chars()
            .all(|char| char.is_ascii_uppercase() || char.is_ascii_digit())
    {
        return true;
    }
    if text.contains("PRIVATE KEY") && text.contains("BEGIN") {
        return true;
    }
    text.to_ascii_lowercase()
        .strip_prefix("bearer ")
        .is_some_and(|token| token.len() >= 8)
}

fn scalar_text(value: &Value) -> Option<String> {
    if let Some(text) = value.as_str() {
        return Some(text.to_string());
    }
    if let Some(number) = value.as_i64() {
        return Some(number.to_string());
    }
    if let Some(number) = value.as_u64() {
        return Some(number.to_string());
    }
    if let Some(number) = value.as_f64() {
        return Some(number.to_string());
    }
    value.as_bool().map(|boolean| boolean.to_string())
}

fn tool_path(index: usize, tool: &Value) -> String {
    match get(tool, "name").and_then(Value::as_str) {
        Some(name) => format!("tools[{index}] ({name})"),
        None => format!("tools[{index}]"),
    }
}

fn get<'value>(value: &'value Value, key: &str) -> Option<&'value Value> {
    value.as_mapping()?.get(Value::String(key.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(yaml: &str) -> Vec<FindingKind> {
        lint_yaml(yaml)
            .expect("fixture is YAML")
            .into_iter()
            .map(|finding| finding.kind)
            .collect()
    }

    #[test]
    fn literal_password_is_flagged_but_a_template_is_not() {
        let findings = lint_yaml(PLANT).expect("fixture is YAML");
        let secrets: Vec<_> = findings
            .iter()
            .filter(|finding| finding.kind == FindingKind::LiteralSecret)
            .collect();
        assert_eq!(secrets.len(), 1, "{findings:?}");
        assert!(secrets[0].path.contains("password"), "{}", secrets[0].path);
    }

    #[test]
    fn inline_secret_ref_is_flagged() {
        let yaml = PLANT.replace("keychain://app-to-mcp/demo", "hunter2");
        assert!(kinds(&yaml).contains(&FindingKind::SecretRef));
    }

    #[test]
    fn missing_risk_is_flagged() {
        let yaml = PLANT.replace("    risk: write\n", "");
        assert!(kinds(&yaml).contains(&FindingKind::MissingRisk));
    }

    const PLANT: &str = r#"
spec: app-to-mcp/v0
app:
  id: demo
  name: Demo
  origin: https://demo.example
  version: 1
auth:
  kind: bearer
  secret_ref: keychain://app-to-mcp/demo
tools:
  - name: session.login
    description: Sign in.
    risk: write
    input:
      type: object
      properties:
        username: { type: string }
        password: { type: string }
    call:
      http:
        method: POST
        path: /login
        json:
          username: "{{username}}"
          password: "hunter2"
"#;
}

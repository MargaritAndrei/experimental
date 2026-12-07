//! The two checks issue 67 calls done: the example spec round-trips through
//! serde and validates, and lint catches a secret planted in an otherwise
//! valid spec. The schema file is checked here too, because it is generated
//! from the same types and has to stay in step with them.

use std::path::PathBuf;

use app_to_mcp_spec::{lint_yaml, spec_json_schema, AppSpec, FindingKind};

fn docs(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs")
        .join(name)
}

fn example_yaml() -> String {
    std::fs::read_to_string(docs("spec-example.yaml")).expect("spec example is in docs/")
}

fn pretty(value: &serde_json::Value) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("schema is JSON");
    text.push('\n');
    text
}

#[test]
fn example_round_trips_and_validates() {
    let yaml = example_yaml();
    let spec = AppSpec::from_yaml(&yaml).expect("the example is a valid spec");
    let again = AppSpec::from_yaml(&spec.to_yaml().expect("spec serializes"))
        .expect("serializing then parsing returns a spec");
    // Comments are not part of the value, so the comparison is the parsed spec.
    assert_eq!(spec, again);
    assert!(
        lint_yaml(&yaml).expect("example is YAML").is_empty(),
        "the published example should lint clean"
    );
}

#[test]
fn published_schema_matches_the_model() {
    let generated = pretty(&spec_json_schema());
    let path = docs("app-spec.schema.json");
    if std::env::var_os("UPDATE_SCHEMA").is_some() {
        std::fs::write(&path, &generated).expect("docs/ is writable");
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(
        committed, generated,
        "docs/app-spec.schema.json does not match the model; regenerate with UPDATE_SCHEMA=1"
    );
}

#[test]
fn lint_catches_a_planted_secret() {
    let mut yaml = example_yaml();
    // Drop a real-looking token into a call the example already has.
    yaml = yaml.replace(
        "status: draft",
        "status: draft, api_key: sk-planted-secret-value",
    );
    let findings = lint_yaml(&yaml).expect("edited example is still YAML");
    assert!(
        findings
            .iter()
            .any(|finding| finding.kind == FindingKind::LiteralSecret),
        "expected a literal-secret finding, got {findings:?}"
    );
}

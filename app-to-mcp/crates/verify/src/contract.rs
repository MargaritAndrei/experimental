//! Live response contract checks against the recorded fixture.

use app_to_mcp_runtime::project_output;
use serde_json::Value;

/// Compare the live body to the fixture using `output.pick` when present.
pub fn check_contract(
    live_body: &Value,
    fixture_body: Option<&str>,
    pick: Option<&str>,
    live_status_success: bool,
) -> Result<(), String> {
    if !live_status_success {
        return Err("live response was not successful (5xx/4xx)".into());
    }

    if let Some(pick) = pick.filter(|p| !p.is_empty()) {
        let fixture_json = parse_fixture_body(fixture_body)?;
        let expected =
            project_output(&fixture_json, pick).map_err(|e| format!("fixture pick: {e}"))?;
        let actual = project_output(live_body, pick).map_err(|e| format!("live pick: {e}"))?;
        if !types_compatible(&expected, &actual) {
            return Err(format!(
                "projected type drift at `{pick}`: fixture={}, live={}",
                type_name(&expected),
                type_name(&actual)
            ));
        }
        return Ok(());
    }

    // No pick: require a JSON object or array (reject HTML / opaque strings).
    match live_body {
        Value::Object(_) | Value::Array(_) => Ok(()),
        Value::Null => Err("live body was empty".into()),
        Value::String(s) => Err(format!(
            "live body is not JSON object/array (got string, {} bytes)",
            s.len()
        )),
        other => Err(format!(
            "live body is not JSON object/array (got {})",
            type_name(other)
        )),
    }
}

fn parse_fixture_body(body: Option<&str>) -> Result<Value, String> {
    let Some(raw) = body.filter(|s| !s.is_empty()) else {
        return Err("fixture has no response body to compare".into());
    };
    serde_json::from_str(raw).map_err(|e| format!("fixture body is not JSON: {e}"))
}

fn types_compatible(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(_), Value::Bool(_)) => true,
        (Value::Number(_), Value::Number(_)) => true,
        (Value::String(_), Value::String(_)) => true,
        (Value::Array(a), Value::Array(b)) => {
            // Empty live array is ok if fixture was also an array.
            if a.is_empty() || b.is_empty() {
                return true;
            }
            types_compatible(&a[0], &b[0])
        }
        (Value::Object(a), Value::Object(b)) => {
            // Shared keys must keep compatible types; extra keys are fine.
            a.keys().all(|k| match (a.get(k), b.get(k)) {
                (Some(ev), Some(av)) => types_compatible(ev, av),
                (Some(_), None) => true, // live may omit optional fields
                _ => true,
            })
        }
        _ => false,
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pick_type_match_passes() {
        check_contract(
            &json!({"items": [{"id": "2"}]}),
            Some(r#"{"items":[{"id":"1"}]}"#),
            Some("$.items[*]"),
            true,
        )
        .unwrap();
    }

    #[test]
    fn pick_type_drift_fails() {
        let err = check_contract(
            &json!({"items": "nope"}),
            Some(r#"{"items":[{"id":"1"}]}"#),
            Some("$.items[*]"),
            true,
        )
        .unwrap_err();
        assert!(err.contains("pick") || err.contains("array") || err.contains("drift"));
    }

    #[test]
    fn no_pick_rejects_html_string() {
        let err = check_contract(&Value::String("<html>".into()), None, None, true).unwrap_err();
        assert!(err.contains("object/array"));
    }
}

//! Validate tool arguments against the JSON Schema in `tool.input`.

use serde_json::Value;

/// Returns `Ok(())` when `args` matches `schema`, else a human-readable error.
pub fn validate_args(schema: &Value, args: &Value) -> Result<(), String> {
    let mut schema = schema.clone();
    if let Some(object) = schema.as_object_mut() {
        // Draft URI would force a network fetch; strip it for offline validation.
        object.remove("$schema");
    }
    jsonschema::validate(&schema, args).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_missing_required() {
        let schema = json!({
            "type": "object",
            "required": ["query"],
            "properties": { "query": { "type": "string" } }
        });
        let err = validate_args(&schema, &json!({})).unwrap_err();
        assert!(
            err.to_lowercase().contains("required") || err.contains("query"),
            "{err}"
        );
    }

    #[test]
    fn accepts_valid_object() {
        let schema = json!({
            "type": "object",
            "required": ["query"],
            "properties": { "query": { "type": "string" } }
        });
        assert!(validate_args(&schema, &json!({"query": "acme"})).is_ok());
    }
}

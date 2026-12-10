//! `output.pick` projection and size truncation.

use serde_json::{json, Map, Value};

/// Soft cap for tool results returned to the model.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 32 * 1024;

/// Apply a small JSONPath subset used by the v0 example and the compiler:
/// `$.a.b`, `$.items[*]`, `$.items[*].{id, name}`.
pub fn project_output(body: &Value, pick: &str) -> Result<Value, String> {
    let pick = pick.trim();
    if pick.is_empty() {
        return Ok(body.clone());
    }
    if !pick.starts_with('$') {
        return Err(format!("pick must start with `$`, got `{pick}`"));
    }

    let mut rest = pick.trim_start_matches('$');
    if rest.starts_with('.') {
        rest = &rest[1..];
    }

    let (path_part, fields) = match rest.rsplit_once(".{") {
        Some((path, trailing)) => {
            let fields = trailing
                .strip_suffix('}')
                .ok_or_else(|| format!("pick `{pick}`: missing closing `}}`"))?;
            let names: Vec<&str> = fields
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if names.is_empty() {
                return Err(format!("pick `{pick}`: empty field list"));
            }
            (path, Some(names))
        }
        None => (rest, None),
    };

    let selected = if path_part.is_empty() {
        body.clone()
    } else {
        walk(body, path_part)?
    };

    Ok(match fields {
        None => selected,
        Some(names) => project_fields(&selected, &names)?,
    })
}

fn walk(value: &Value, path: &str) -> Result<Value, String> {
    let mut current = value.clone();
    for segment in path.split('.').filter(|s| !s.is_empty()) {
        if let Some(name) = segment.strip_suffix("[*]") {
            let array = current
                .get(name)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("pick: `{name}` is not an array"))?;
            return Ok(Value::Array(array.clone()));
        }
        current = current
            .get(segment)
            .cloned()
            .ok_or_else(|| format!("pick: missing key `{segment}`"))?;
    }
    Ok(current)
}

fn project_fields(value: &Value, names: &[&str]) -> Result<Value, String> {
    match value {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(project_object_fields(item, names)?);
            }
            Ok(Value::Array(out))
        }
        other => project_object_fields(other, names),
    }
}

fn project_object_fields(value: &Value, names: &[&str]) -> Result<Value, String> {
    let object = value
        .as_object()
        .ok_or_else(|| String::from("pick: expected an object to select fields from"))?;
    let mut picked = Map::new();
    for name in names {
        if let Some(v) = object.get(*name) {
            picked.insert((*name).to_string(), v.clone());
        }
    }
    Ok(Value::Object(picked))
}

/// If `value` serializes larger than `max_bytes`, replace it with a short
/// pointer so the model context is not flooded.
pub fn truncate_value(value: Value, max_bytes: usize) -> Value {
    let Ok(serialized) = serde_json::to_string(&value) else {
        return value;
    };
    if serialized.len() <= max_bytes {
        return value;
    }
    let preview_len = max_bytes.min(512);
    json!({
        "_truncated": true,
        "bytes": serialized.len(),
        "max_bytes": max_bytes,
        "preview": &serialized[..preview_len],
        "pointer": "response truncated; re-call with a narrower output.pick or smaller page",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_wildcard_fields() {
        let body = json!({
            "items": [
                {"id": "1", "name": "Acme", "email": "a@x", "secret": "no"},
                {"id": "2", "name": "Beta", "email": "b@x", "secret": "no"}
            ]
        });
        let out = project_output(&body, "$.items[*].{id, name, email}").unwrap();
        assert_eq!(
            out,
            json!([
                {"id": "1", "name": "Acme", "email": "a@x"},
                {"id": "2", "name": "Beta", "email": "b@x"}
            ])
        );
    }

    #[test]
    fn truncates_large_payloads() {
        let big = Value::String("x".repeat(1000));
        let truncated = truncate_value(big, 100);
        assert_eq!(truncated["_truncated"], json!(true));
        assert!(truncated["bytes"].as_u64().unwrap() > 100);
    }
}

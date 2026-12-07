//! `{{var}}` substitution that keeps JSON types.
//!
//! A placeholder that is the whole value is replaced by the variable itself,
//! so `total: "{{amount}}"` with `amount` = `10` becomes the number 10 and not
//! the string `"10"`. A placeholder inside a longer string is written into that
//! string, because the surrounding text can only be a string. URL paths stay
//! strings for the same reason; the type rule is about JSON values.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::Error;

/// A JSON value. A string that is exactly `{{var}}` is replaced by the variable's own type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum TemplateValue {
    // `BTreeMap`, not JSON's insertion-order map, so the same spec serializes
    // to the same YAML whatever order the compiler inserted the keys.
    Null,
    Bool(bool),
    Number(serde_json::Number),
    String(String),
    Array(Vec<TemplateValue>),
    Object(BTreeMap<String, TemplateValue>),
}

/// Replace every `{{var}}` in `value`. `vars` is the tool's arguments.
pub fn render(value: &TemplateValue, vars: &Map<String, Value>) -> Result<Value, Error> {
    match value {
        TemplateValue::Null => Ok(Value::Null),
        TemplateValue::Bool(value) => Ok(Value::Bool(*value)),
        TemplateValue::Number(value) => Ok(Value::Number(value.clone())),
        TemplateValue::String(template) => render_string_value(template, vars),
        TemplateValue::Array(items) => {
            let mut rendered = Vec::with_capacity(items.len());
            for item in items {
                rendered.push(render(item, vars)?);
            }
            Ok(Value::Array(rendered))
        }
        TemplateValue::Object(fields) => {
            let mut rendered = Map::new();
            for (key, item) in fields {
                rendered.insert(key.clone(), render(item, vars)?);
            }
            Ok(Value::Object(rendered))
        }
    }
}

/// Names referenced by `{{name}}` in `input`, in the order they appear.
pub(crate) fn placeholder_names(input: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = input;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else { break };
        let name = after[..end].trim();
        if is_ident(name) {
            names.push(name.to_string());
        }
        rest = &after[end + 2..];
    }
    names
}

/// `{{amount}}` and `{{ amount }}` are one typed hole. `total {{amount}}` is text.
pub(crate) fn whole_placeholder(input: &str) -> Option<&str> {
    let trimmed = input.trim();
    let inner = trimmed.strip_prefix("{{")?.strip_suffix("}}")?;
    let name = inner.trim();
    if is_ident(name) {
        Some(name)
    } else {
        None
    }
}

fn is_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|char| char == '_' || char.is_ascii_alphanumeric())
}

fn render_string_value(template: &str, vars: &Map<String, Value>) -> Result<Value, Error> {
    // The whole value is one hole, so the variable decides the JSON type.
    if let Some(name) = whole_placeholder(template) {
        return lookup(name, vars);
    }
    if !template.contains("{{") {
        return Ok(Value::String(template.to_string()));
    }

    let mut rendered = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        rendered.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            rendered.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let name = after[..end].trim();
        if is_ident(name) {
            rendered.push_str(&embed(&lookup(name, vars)?));
        } else {
            rendered.push_str(&rest[start..start + 2 + end + 2]);
        }
        rest = &after[end + 2..];
    }
    rendered.push_str(rest);
    Ok(Value::String(rendered))
}

fn lookup(name: &str, vars: &Map<String, Value>) -> Result<Value, Error> {
    vars.get(name)
        .cloned()
        .ok_or_else(|| Error::UnknownVariable {
            name: name.to_string(),
        })
}

/// Text form of a value used inside a longer string. Strings are inserted raw,
/// so `invoice {{id}}` becomes `invoice 9` and not `invoice "9"`.
fn embed(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vars(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => panic!("vars must be a JSON object"),
        }
    }

    #[test]
    fn whole_placeholder_keeps_the_number() {
        let body: TemplateValue = serde_yaml::from_str(
            "{ customerId: '{{customer_id}}', total: '{{amount}}', note: 'total {{amount}}' }",
        )
        .unwrap();
        let rendered = render(&body, &vars(json!({"customer_id": "c-1", "amount": 19.5}))).unwrap();

        assert_eq!(rendered["customerId"], json!("c-1"));
        // The hole is the entire value, so the number stays a number.
        assert_eq!(rendered["total"], json!(19.5));
        assert!(rendered["total"].is_number());
        // The same variable inside a sentence can only be text.
        assert_eq!(rendered["note"], json!("total 19.5"));
    }

    #[test]
    fn missing_variable_is_an_error() {
        let value = TemplateValue::String("{{amount}}".to_string());
        let error = render(&value, &Map::new()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "template variable `amount` is not defined"
        );
    }
}

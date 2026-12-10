//! Infer tool arguments from a recorded TraceEntry vs the call templates.

use std::collections::BTreeMap;

use app_to_mcp_spec::{HttpCall, TemplateValue};
use serde_json::{Map, Value};
use url::Url;

/// Build args so replaying `call` against the fixture URL/body reconstructs the sample.
pub fn args_from_fixture(
    call: &HttpCall,
    fixture_url: &str,
    post_data: Option<&str>,
) -> Map<String, Value> {
    let mut args = Map::new();

    if let Ok(parsed) = Url::parse(fixture_url) {
        fill_path_args(&call.path, parsed.path(), &mut args);
        if let Some(query) = &call.query {
            let pairs: BTreeMap<String, String> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            for (key, template) in query {
                if let Some(name) = whole_placeholder_str(template)
                    && let Some(value) = pairs.get(key)
                {
                    args.insert(name, Value::String(value.clone()));
                }
            }
        }
    }

    if let Some(json_tmpl) = &call.json
        && let Some(body) = post_data
        && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(body)
    {
        fill_template_args(json_tmpl, &Value::Object(map), &mut args);
    }

    if let Some(form) = &call.form
        && let Some(body) = post_data
    {
        let pairs: BTreeMap<String, String> = body
            .split('&')
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=')?;
                Some((urlencoding_decode(k), urlencoding_decode(v)))
            })
            .collect();
        for (key, template) in form {
            if let Some(name) = whole_placeholder_str(template)
                && let Some(value) = pairs.get(key)
            {
                args.insert(name, Value::String(value.clone()));
            }
        }
    }

    args
}

fn fill_path_args(template_path: &str, actual_path: &str, args: &mut Map<String, Value>) {
    let tmpl_segs: Vec<&str> = template_path.split('/').collect();
    let actual_segs: Vec<&str> = actual_path.split('/').collect();
    if tmpl_segs.len() != actual_segs.len() {
        return;
    }
    for (tmpl, actual) in tmpl_segs.into_iter().zip(actual_segs) {
        if let Some(name) = tmpl.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
            && !name.is_empty()
            && !name.contains('{')
        {
            args.insert(name.to_string(), Value::String(actual.to_string()));
        }
    }
}

fn fill_template_args(template: &TemplateValue, actual: &Value, args: &mut Map<String, Value>) {
    match (template, actual) {
        (TemplateValue::String(s), value) => {
            if let Some(name) = whole_placeholder(s) {
                args.insert(name.to_string(), value.clone());
            }
        }
        (TemplateValue::Object(fields), Value::Object(map)) => {
            for (key, child) in fields {
                if let Some(v) = map.get(key) {
                    fill_template_args(child, v, args);
                }
            }
        }
        (TemplateValue::Array(items), Value::Array(values)) => {
            for (child, v) in items.iter().zip(values.iter()) {
                fill_template_args(child, v, args);
            }
        }
        _ => {}
    }
}

fn whole_placeholder(input: &str) -> Option<&str> {
    let trimmed = input.trim();
    let inner = trimmed.strip_prefix("{{")?.strip_suffix("}}")?;
    let name = inner.trim();
    if is_ident(name) { Some(name) } else { None }
}

fn whole_placeholder_str(value: &TemplateValue) -> Option<String> {
    match value {
        TemplateValue::String(s) => whole_placeholder(s).map(str::to_string),
        _ => None,
    }
}

fn is_ident(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c == '_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

fn urlencoding_decode(s: &str) -> String {
    // Enough for form fixtures: `+` → space, `%XX` → byte.
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = &s[i + 1..i + 3];
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v as char);
                    i += 3;
                } else {
                    out.push('%');
                    i += 1;
                }
            }
            c => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_to_mcp_spec::HttpMethod;

    #[test]
    fn extracts_query_and_path() {
        let call = HttpCall {
            method: HttpMethod::Get,
            path: "/api/users/{id}".into(),
            query: Some(BTreeMap::from([(
                "q".into(),
                TemplateValue::String("{{query}}".into()),
            )])),
            json: None,
            form: None,
        };
        let args = args_from_fixture(&call, "https://ex/api/users/42?q=acme", None);
        assert_eq!(args.get("id"), Some(&Value::String("42".into())));
        assert_eq!(args.get("query"), Some(&Value::String("acme".into())));
    }
}

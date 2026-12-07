//! JSON Schema for the spec, generated from the serde model.
//!
//! Generating it (instead of writing it by hand) means the schema and the
//! types cannot describe different formats. The committed copy lives at
//! `docs/app-spec.schema.json` so other languages can validate a spec too;
//! a test checks that the file still matches this model.

use crate::model::AppSpec;

/// Schema of [`AppSpec`], as a JSON value ready to publish or to validate with.
pub fn spec_json_schema() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(AppSpec)).expect("the generated schema is JSON")
}

/// Validate `spec` against the schema produced from its own type.
///
/// `$schema` is removed first. It names the JSON Schema draft for editors, and
/// a validator that tries to download that draft would need the network to
/// check a file that is already on disk.
pub fn validate(spec: &AppSpec) -> Result<(), String> {
    let mut schema = spec_json_schema();
    if let Some(object) = schema.as_object_mut() {
        object.remove("$schema");
    }
    let instance = serde_json::to_value(spec).map_err(|err| err.to_string())?;
    jsonschema::validate(&schema, &instance).map_err(|err| err.to_string())
}

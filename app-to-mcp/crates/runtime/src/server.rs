//! MCP `ServerHandler` backed by a hot-reloadable [`SpecStore`].

use std::sync::Arc;

use app_to_mcp_spec::{Call, Tool as SpecTool};
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParam, CallToolResult, Content, Implementation, ListToolsResult,
    PaginatedRequestParam, ServerCapabilities, ServerInfo, Tool,
};
use rmcp::service::{RequestContext, RoleServer, ServiceExt};
use rmcp::{transport::stdio, ErrorData as McpError};
use serde_json::{Map, Value};
use tokio::sync::Mutex;

use crate::http_exec::execute_http;
use crate::policy::check_policy;
use crate::project::{project_output, truncate_value, DEFAULT_MAX_OUTPUT_BYTES};
use crate::reload::SpecStore;
use crate::validate::validate_args;

#[derive(Clone)]
pub struct SpecServer {
    store: Arc<SpecStore>,
    client: reqwest::Client,
    /// Serialize destructive / network work so reload + call don't race oddly.
    gate: Arc<Mutex<()>>,
}

impl SpecServer {
    pub fn new(store: SpecStore) -> Self {
        Self {
            store: Arc::new(store),
            client: reqwest::Client::new(),
            gate: Arc::new(Mutex::new(())),
        }
    }

    fn mcp_tools(spec_tools: &[SpecTool]) -> Result<Vec<Tool>, McpError> {
        spec_tools
            .iter()
            .map(|tool| {
                let schema = input_schema_object(&tool.input)?;
                Ok(Tool::new(
                    tool.name.clone(),
                    tool.description.clone(),
                    Arc::new(schema),
                ))
            })
            .collect()
    }

    async fn invoke(&self, name: &str, args: Value) -> Result<CallToolResult, McpError> {
        let _lock = self.gate.lock().await;
        let spec = self
            .store
            .current()
            .map_err(|err| McpError::internal_error(err.to_string(), None))?;

        let tool = spec
            .tools
            .iter()
            .find(|tool| tool.name == name)
            .ok_or_else(|| McpError::invalid_params(format!("unknown tool `{name}`"), None))?;

        validate_args(&tool.input, &args).map_err(|err| McpError::invalid_params(err, None))?;

        check_policy(&tool.name, tool.risk)
            .map_err(|err| McpError::invalid_request(err.to_string(), None))?;

        let args_map = match args {
            Value::Object(map) => map,
            Value::Null => Map::new(),
            other => {
                return Err(McpError::invalid_params(
                    format!("tool arguments must be an object, got {other}"),
                    None,
                ))
            }
        };

        match &tool.call {
            Call::Http { http } => {
                let (_status, body) = execute_http(
                    &self.client,
                    &spec.app.origin,
                    spec.auth.as_ref(),
                    http,
                    &args_map,
                )
                .await
                .map_err(|err| McpError::internal_error(err.to_string(), None))?;

                let projected = match &tool.output {
                    Some(output) => project_output(&body, &output.pick)
                        .map_err(|err| McpError::internal_error(err, None))?,
                    None => body,
                };
                let projected = truncate_value(projected, DEFAULT_MAX_OUTPUT_BYTES);
                Ok(CallToolResult::structured(projected))
            }
            Call::Graphql { .. } => Ok(CallToolResult::error(vec![Content::text(
                "graphql calls are not implemented in this runtime slice yet",
            )])),
            Call::Ui { .. } => Ok(CallToolResult::error(vec![Content::text(
                "ui calls are not implemented in this runtime slice yet",
            )])),
        }
    }
}

fn input_schema_object(input: &Value) -> Result<serde_json::Map<String, Value>, McpError> {
    match input {
        Value::Object(map) => Ok(map.clone()),
        _ => Err(McpError::internal_error(
            "tool.input must be a JSON object schema",
            None,
        )),
    }
}

impl ServerHandler for SpecServer {
    fn get_info(&self) -> ServerInfo {
        let app_name = self
            .store
            .current()
            .map(|spec| spec.app.name)
            .unwrap_or_else(|_| "app-to-mcp".into());
        ServerInfo {
            protocol_version: Default::default(),
            capabilities: ServerCapabilities::builder().enable_tools().build(),
            server_info: Implementation {
                name: "app-to-mcp".into(),
                title: Some(format!("app-to-mcp ({app_name})")),
                version: env!("CARGO_PKG_VERSION").into(),
                website_url: None,
                icons: None,
            },
            instructions: Some(
                "Tools come from an app-to-mcp spec. Destructive tools need APP_TO_MCP_ALLOW_DESTRUCTIVE=1."
                    .into(),
            ),
        }
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParam>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let spec = self
            .store
            .current()
            .map_err(|err| McpError::internal_error(err.to_string(), None))?;
        let tools = Self::mcp_tools(&spec.tools)?;
        Ok(ListToolsResult {
            tools,
            next_cursor: None,
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParam,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let args = request
            .arguments
            .map(Value::Object)
            .unwrap_or(Value::Object(Map::new()));
        self.invoke(request.name.as_ref(), args).await
    }
}

pub async fn run_stdio(store: SpecStore) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server = SpecServer::new(store);
    let running = server.serve(stdio()).await?;
    running.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn lists_and_calls_http_tool() {
        let mock = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/customers"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [{"id": "1", "name": "Acme", "email": "a@x"}]
            })))
            .mount(&mock)
            .await;

        let dir = std::env::temp_dir().join(format!("app-to-mcp-serve-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("spec.yaml");
        let yaml = format!(
            r#"
spec: app-to-mcp/v0
app:
  id: demo
  name: Demo
  origin: {origin}
  version: 1
auth:
  kind: none
tools:
  - name: customers.search
    description: Find customers
    risk: read
    input:
      type: object
      required: [query]
      properties:
        query: {{ type: string }}
    call:
      http:
        method: GET
        path: /api/v2/customers
        query:
          q: "{{{{query}}}}"
    output:
      pick: "$.items[*].{{id, name, email}}"
"#,
            origin = mock.uri()
        );
        std::fs::write(&path, yaml).unwrap();

        let server = SpecServer::new(SpecStore::load(&path).unwrap());
        let listed = SpecServer::mcp_tools(&server.store.current().unwrap().tools).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name.as_ref(), "customers.search");

        let result = server
            .invoke("customers.search", json!({"query": "acme"}))
            .await
            .unwrap();
        assert_eq!(result.is_error, Some(false));
        assert_eq!(
            result.structured_content.unwrap(),
            json!([{"id": "1", "name": "Acme", "email": "a@x"}])
        );
    }
}

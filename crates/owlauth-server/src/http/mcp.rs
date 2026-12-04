//! Streamable HTTP transports only reviewed operations into the Control router.
use std::sync::Arc;

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerInfo, Tool, ToolAnnotations,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use tower::ServiceExt as _;
use tower_http::limit::RequestBodyLimitLayer;
use url::{Position, Url};

use super::{
    control::{Operation, authentication},
    server::authorization,
};
use crate::config::ControlApiKey;

const MAX_BODY: usize = 256 * 1024;
const MAX_RESULT: usize = 128 * 1024;
const PAGE_SIZE: usize = 16;

#[derive(Clone)]
struct Admission {
    operator: ControlApiKey,
    host: String,
    origin: String,
    permits: Arc<Semaphore>,
}

#[derive(Clone)]
struct Authorized(HeaderValue);

pub(super) fn router(
    control: Router,
    operator: ControlApiKey,
    url: &Url,
    operations: Arc<Vec<Operation>>,
) -> Router {
    let host = url[Position::BeforeHost..Position::AfterPort].to_owned();
    let origin = url.origin().ascii_serialization();
    let admission = Admission {
        operator,
        host,
        origin,
        permits: Arc::new(Semaphore::new(16)),
    };
    let server = Mcp {
        control,
        operations,
    };
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .disable_allowed_hosts()
        .disable_allowed_origins();
    let transport = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    Router::new()
        .route_service("/mcp", transport)
        .layer(RequestBodyLimitLayer::new(MAX_BODY))
        .layer(from_fn_with_state(admission, admit))
}

async fn admit(State(state): State<Admission>, mut request: Request, next: Next) -> Response {
    if authentication(&state.operator, request.headers()).is_err() {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response();
    }
    if !canonical_host(&request, &state.host)
        || !matching_header(request.headers(), header::ORIGIN, &state.origin, true)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(_permit) = state.permits.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let mut credential = authorization(request.headers())
        .expect("admitted header")
        .clone();
    credential.set_sensitive(true);
    request.headers_mut().remove(header::AUTHORIZATION);
    request.extensions_mut().insert(Authorized(credential));
    next.run(request).await
}

fn canonical_host(request: &Request, expected: &str) -> bool {
    let authority = request.uri().authority();
    if authority.is_some_and(|a| !a.as_str().eq_ignore_ascii_case(expected)) {
        return false;
    }
    matching_header(
        request.headers(),
        header::HOST,
        expected,
        authority.is_some(),
    )
}

fn matching_header(
    headers: &HeaderMap,
    name: header::HeaderName,
    expected: &str,
    allow_absent: bool,
) -> bool {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return allow_absent;
    };
    values.next().is_none()
        && first
            .to_str()
            .is_ok_and(|value| value.eq_ignore_ascii_case(expected))
}

#[derive(Clone)]
struct Mcp {
    control: Router,
    operations: Arc<Vec<Operation>>,
}

impl ServerHandler for Mcp {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("owlauth-server", env!("CARGO_PKG_VERSION")),
        )
    }

    fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        let operations = &self.operations;
        let start = match request
            .and_then(|r| r.cursor)
            .map(|v| v.parse::<usize>().map_err(|_| bad_parameters()))
            .transpose()
        {
            Ok(cursor) => cursor.unwrap_or(0),
            Err(error) => return std::future::ready(Err(error)),
        };
        if start > operations.len() {
            return std::future::ready(Err(bad_parameters()));
        }
        let end = (start + PAGE_SIZE).min(operations.len());
        std::future::ready(Ok(ListToolsResult {
            tools: operations[start..end].iter().map(tool).collect(),
            next_cursor: (end < operations.len()).then(|| end.to_string()),
            ..ListToolsResult::default()
        }))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let id = request
            .name
            .strip_prefix("owlauth_")
            .ok_or_else(bad_parameters)?;
        let op = self
            .operations
            .iter()
            .find(|op| op.id == id)
            .ok_or_else(bad_parameters)?;
        let credential = context
            .extensions
            .get::<Parts>()
            .and_then(|parts| parts.extensions.get::<Authorized>())
            .ok_or_else(|| {
                ErrorData::internal_error("Control transport authentication missing", None)
            })?;
        let forwarded = forward(op, request.arguments.unwrap_or_default(), &credential.0)?;
        let response = self
            .control
            .clone()
            .oneshot(forwarded)
            .await
            .expect("infallible Control router");
        let status = response.status();
        let bytes = to_bytes(response.into_body(), MAX_RESULT)
            .await
            .map_err(|_| ErrorData::internal_error("Control result exceeds limit", None))?;
        let value: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .map_err(|_| ErrorData::internal_error("Invalid Control result", None))?
        };
        let result = json!({"status":status.as_u16(),"body":value});
        Ok(if status.is_success() {
            CallToolResult::structured(result)
        } else {
            CallToolResult::structured_error(result)
        }
        .into())
    }
}

fn tool(op: &Operation) -> Tool {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for (name, path, must) in &op.parameters {
        properties.insert(
            name.clone(),
            json!({"type":if name=="limit" && !path {"integer"} else {"string"}}),
        );
        if *must {
            required.push(name.as_str());
        }
    }
    if let Some(mut schema) = op.body_schema.clone() {
        if let Some(body) = schema.as_object_mut() {
            body.insert("additionalProperties".into(), Value::Bool(false));
        }
        properties.insert("body".into(), schema);
        required.push("body");
    }
    if op.method == Method::POST
        && !matches!(op.id.as_str(), "drainMaintenance" | "pruneMaintenance")
    {
        properties.insert(
            "idempotency_key".into(),
            json!({"type":"string","maxLength":128}),
        );
    }
    let mut metadata = ToolAnnotations::default();
    metadata.read_only_hint = Some(
        op.method == Method::GET
            || matches!(op.id.as_str(), "lookupUserByEmail" | "preflightProvider"),
    );
    metadata.destructive_hint = Some(
        op.method == Method::DELETE
            || matches!(
                op.id.as_str(),
                "deleteProject"
                    | "disableProject"
                    | "revokeSigningKey"
                    | "revokeServerKey"
                    | "disableUser"
                    | "revokeApplicationSession"
                    | "revokeBrowserSession"
                    | "cancelIdentityMutationIntent"
                    | "confirmIdentityMutationIntent"
                    | "drainMaintenance"
                    | "pruneMaintenance"
            ),
    );
    metadata.idempotent_hint = Some(matches!(op.method, Method::GET | Method::PUT));
    metadata.open_world_hint = Some(matches!(
        op.id.as_str(),
        "preflightProvider"
            | "testProjectSmtpConfiguration"
            | "testDeploymentSmtpConfiguration"
            | "testWebhookEndpoint"
            | "drainMaintenance"
    ));
    let schema = json!({"type":"object","properties":properties,"required":required,"additionalProperties":false});
    Tool::new(
        format!("owlauth_{}", op.id),
        op.id.clone(),
        schema.as_object().expect("object schema").clone(),
    )
    .with_annotations(metadata)
}

fn forward(
    op: &Operation,
    mut args: Map<String, Value>,
    key: &HeaderValue,
) -> Result<Request, ErrorData> {
    let mut path = op.path.clone();
    let mut query = Vec::new();
    for (name, is_path, required) in &op.parameters {
        let Some(arg) = args.remove(name) else {
            if *required {
                return Err(bad_parameters());
            }
            continue;
        };
        if *is_path {
            let value = arg
                .as_str()
                .filter(|v| {
                    !v.is_empty()
                        && v.len() <= 128
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                })
                .ok_or_else(bad_parameters)?;
            path = path.replace(&format!("{{{name}}}"), value);
        } else {
            let value = if name == "limit" {
                arg.as_u64().ok_or_else(bad_parameters)?.to_string()
            } else {
                arg.as_str().ok_or_else(bad_parameters)?.to_owned()
            };
            query.push((name, value));
        }
    }
    if !query.is_empty() {
        let mut encoder = url::form_urlencoded::Serializer::new(String::new());
        for (name, value) in query {
            encoder.append_pair(name, &value);
        }
        path.push('?');
        path.push_str(&encoder.finish());
    }
    let mut builder = Request::builder()
        .method(op.method.clone())
        .uri(path)
        .header(header::AUTHORIZATION, key);
    if op.method == Method::POST
        && let Some(value) = args.remove("idempotency_key")
    {
        builder = builder.header(
            "idempotency-key",
            value.as_str().ok_or_else(bad_parameters)?,
        );
    }
    let body = if op.body_schema.is_some() {
        let value = args
            .remove("body")
            .filter(Value::is_object)
            .ok_or_else(bad_parameters)?;
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(value.to_string())
    } else {
        Body::empty()
    };
    if !args.is_empty() {
        return Err(bad_parameters());
    }
    builder.body(body).map_err(|_| bad_parameters())
}

fn bad_parameters() -> ErrorData {
    ErrorData::invalid_params("Invalid Control tool parameters", None)
}

#[cfg(test)]
mod tests {
    use crate::http::control::{
        catalog,
        tests::{config, operator, postgres, request, router, service},
    };
    use axum::http::Method;
    use serde_json::{Value, json};

    #[test]
    fn tools_reflect_reviewed_control_operations() {
        let catalog = catalog();
        let project = catalog
            .iter()
            .find(|item| item.id == "createProject")
            .unwrap();
        let hints = |id: &str| {
            let annotations =
                super::tool(catalog.iter().find(|operation| operation.id == id).unwrap())
                    .annotations
                    .unwrap();
            (
                annotations.read_only_hint,
                annotations.destructive_hint,
                annotations.idempotent_hint,
                annotations.open_world_hint,
            )
        };
        for (id, read, destructive, idempotent, external) in [
            ("getProject", true, false, true, false),
            ("lookupUserByEmail", true, false, false, false),
            ("preflightProvider", true, false, false, true),
            ("confirmIdentityMutationIntent", false, true, false, false),
            ("deleteProject", false, true, false, false),
            ("createServerKey", false, false, false, false),
            ("testWebhookEndpoint", false, false, false, true),
            ("drainMaintenance", false, true, false, true),
            ("pruneMaintenance", false, true, false, false),
        ] {
            assert_eq!(
                hints(id),
                (
                    Some(read),
                    Some(destructive),
                    Some(idempotent),
                    Some(external)
                ),
                "{id}"
            );
        }
        let tool = super::tool(project);
        assert_eq!(tool.name, "owlauth_createProject");
        assert_eq!(
            tool.input_schema["properties"]["body"]["properties"]["name"]["type"],
            "string"
        );
        assert_eq!(tool.input_schema["additionalProperties"], false);
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end MCP authorization and tool journey"
    )]
    async fn real_mcp_transport_routes_authorized_tools_to_postgres() {
        let Some(config) =
            config("http::mcp::tests::real_mcp_transport_routes_authorized_tools_to_postgres")
        else {
            return;
        };
        let Some((_db, pool)) = postgres().await else {
            return;
        };
        let (state, key, _mail) = service(config, pool.clone());
        let app = router(state, key, true);
        let key = operator();
        let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"track2-test","version":"1"}}});
        let headers = [
            ("host", "control.test"),
            ("accept", "application/json, text/event-stream"),
        ];
        assert_eq!(
            request(&app, Method::POST, "/mcp", "", initialize.clone(), &headers)
                .await
                .0,
            401
        );
        assert_eq!(
            request(
                &app,
                Method::POST,
                "/mcp",
                &key,
                initialize.clone(),
                &[("host", "rebinding.invalid"), headers[1]]
            )
            .await
            .0,
            403
        );
        assert_eq!(
            request(
                &app,
                Method::POST,
                "/mcp",
                &key,
                initialize.clone(),
                &[headers[0], headers[1], ("origin", "https://evil.test")]
            )
            .await
            .0,
            403
        );
        let (status, body) = request(&app, Method::POST, "/mcp", &key, initialize, &headers).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["result"]["serverInfo"]["name"], "owlauth-server");
        let headers = [
            headers[0],
            headers[1],
            ("mcp-protocol-version", "2025-11-25"),
        ];
        let mut cursor = None;
        let mut tools = Vec::new();
        loop {
            let params = cursor
                .as_ref()
                .map_or_else(|| json!({}), |cursor| json!({"cursor":cursor}));
            let list = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":params});
            let result = request(&app, Method::POST, "/mcp", &key, list, &headers).await;
            assert_eq!(result.0, 200, "{}", result.1);
            tools.extend(
                result.1["result"]["tools"]
                    .as_array()
                    .expect("MCP tools result")
                    .iter()
                    .map(|tool| tool["name"].as_str().unwrap().to_owned()),
            );
            cursor = result.1["result"]["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
        }
        let expected: Vec<_> = catalog()
            .iter()
            .map(|op| format!("owlauth_{}", op.id))
            .collect();
        assert_eq!(tools, expected);
        let send = |name: &'static str, args: Value| json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":args}});
        let created = request(
            &app,
            Method::POST,
            "/mcp",
            &key,
            send(
                "owlauth_createProject",
                json!({"body":{"name":"MCP project"},"idempotency_key":"mcp-create"}),
            ),
            &headers,
        )
        .await;
        assert_eq!(created.0, 200, "{}", created.1);
        let created = &created.1["result"]["structuredContent"];
        assert_eq!(created["status"], 201, "{created}");
        let project = &created["body"]["id"];
        let read = request(
            &app,
            Method::POST,
            "/mcp",
            &key,
            send("owlauth_getProject", json!({"project_id":project})),
            &headers,
        )
        .await;
        assert_eq!(
            read.1["result"]["structuredContent"]["body"]["id"], *project,
            "{}",
            read.1
        );
        let audited: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action='createProject'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(audited, 1);
    }
}

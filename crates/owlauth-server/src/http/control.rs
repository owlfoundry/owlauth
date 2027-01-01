//! Control operations are compiled from the reviewed operator contract.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, MatchedPath, Path, Query, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Redirect, Response},
    routing::{MethodFilter, get, on, post},
};
use owlauth_types::control::{ServiceDescriptor, SystemCapabilities};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use url::Url;
use uuid::Uuid;

use super::{
    Plane,
    console_session::{ConsoleAuthorized, ConsoleSession},
    middleware::RequestContext,
    server::{authorization, credential, read_json},
};
use crate::{
    config::ControlApiKey,
    error::{AppError, ErrorKind},
    service::control::{Call, ControlService, Query as ControlQuery},
    web_assets::{self, Plane as WebPlane},
};

#[derive(Clone)]
struct ControlState {
    pool: PgPool,
    key: ControlApiKey,
    descriptor: ServiceDescriptor,
    capabilities: Vec<String>,
    auth_url: String,
    session: ConsoleSession,
}

pub(crate) fn full_router(
    service: ControlService,
    key: ControlApiKey,
    mut descriptor: ServiceDescriptor,
    control_url: &Url,
    mcp_enabled: bool,
    timeout: Duration,
) -> Router {
    let mut capabilities = base_capabilities();
    capabilities.extend(
        [
            "projects",
            "applications",
            "signing_keys",
            "providers",
            "server_keys",
            "email",
            "smtp",
            "users",
            "identity_mutation",
            "webhooks",
            "maintenance",
        ]
        .map(str::to_owned),
    );
    let catalog = Arc::new(catalog());
    if mcp_enabled {
        let mut endpoint = control_url.clone();
        endpoint.set_path(&format!("{}/mcp", control_url.path().trim_end_matches('/')));
        descriptor.mcp_url = Some(endpoint.to_string());
        capabilities.push("mcp".into());
    } else {
        descriptor.mcp_url = None;
    }
    let session = ConsoleSession::new(&key, &descriptor.instance_id, control_url);
    let api = business_routes(service.clone(), key.clone(), &catalog);
    let mut routes = base(ControlState {
        pool: service.pool,
        key: key.clone(),
        descriptor,
        capabilities,
        auth_url: service.auth_url.origin().ascii_serialization(),
        session: session.clone(),
    })
    .merge(api);
    if mcp_enabled {
        let mcp = super::mcp::router(
            super::shell(routes.clone(), true, timeout),
            key,
            control_url,
            catalog,
        );
        routes = routes.merge(mcp);
    }
    // MCP uses its own admission and invokes an ordinary authenticated API router.
    let origin = control_url.origin().ascii_serialization();
    let routes = routes.layer(from_fn(move |request: Request, next: Next| {
        let origin = origin.clone();
        let session = session.clone();
        async move { api_browser_admission(&origin, Some(&session), request, next).await }
    }));
    super::shell(routes.merge(console(control_url)), true, timeout)
}

fn console(url: &Url) -> Router {
    let base = url.path().to_owned();
    let canonical = format!("{}/console/", base.trim_end_matches('/'));
    let redirect = move || {
        let canonical = canonical.clone();
        async move { Redirect::permanent(&canonical) }
    };
    let shell = move || {
        let base = base.clone();
        async move { web_assets::shell(WebPlane::Control, &base, None) }
    };
    Router::new()
        .route("/", get(redirect.clone()))
        .route("/console", get(redirect))
        .route("/console/", get(shell.clone()))
        .route("/console/{*path}", get(shell))
        .merge(web_assets::assets(WebPlane::Control))
}

async fn api_browser_admission(
    origin: &str,
    session: Option<&ConsoleSession>,
    mut request: Request,
    next: Next,
) -> Response {
    let ctx = request
        .extensions()
        .get::<RequestContext>()
        .expect("Control request context");
    if request.uri().path().starts_with("/v1/")
        && !admitted_browser_request(request.headers(), request.method(), origin)
    {
        return super::error::response(
            &AppError::new(ErrorKind::Forbidden, "Control browser origin"),
            Plane::Control,
            &ctx.id,
        );
    }
    if request.uri().path().starts_with("/v1/")
        && session.is_some_and(|session| session.authorize(request.headers(), request.method()))
    {
        request.extensions_mut().insert(ConsoleAuthorized);
    }
    next.run(request).await
}

pub(super) fn admitted_browser_request(headers: &HeaderMap, method: &Method, origin: &str) -> bool {
    let has_metadata = headers
        .keys()
        .any(|name| name.as_str().starts_with("sec-fetch-"));
    let origin_required =
        has_metadata && !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    let matches = |name: &str, values: &[&str], required: bool| {
        let mut headers = headers.get_all(name).iter();
        match headers.next() {
            Some(value) => {
                headers.next().is_none()
                    && value.to_str().is_ok_and(|value| values.contains(&value))
            }
            None => !required,
        }
    };
    matches(header::ORIGIN.as_str(), &[origin], origin_required)
        && matches("sec-fetch-site", &["same-origin"], false)
        && matches("sec-fetch-mode", &["cors", "same-origin"], false)
        && matches("sec-fetch-dest", &["empty"], false)
}

fn base_capabilities() -> Vec<String> {
    vec!["health".into(), "discovery".into(), "system".into()]
}

fn base(state: ControlState) -> Router {
    Router::new()
        .route("/health", get(super::health))
        .route("/ready", get(ready))
        .route("/.well-known/owlauth", get(discovery))
        .route("/v1/system", get(system))
        .route(
            "/console/session",
            post(start_console_session)
                .delete(end_console_session)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .with_state(state)
}

async fn ready(State(state): State<ControlState>) -> impl IntoResponse {
    let result = super::pool_ready(&state.pool).await;
    if let Err(error) = &result {
        error.log();
    }
    super::readiness(result.is_ok())
}

async fn discovery(State(state): State<ControlState>) -> Json<Value> {
    let mut descriptor = serde_json::to_value(&state.descriptor).expect("descriptor serializes");
    if state.descriptor.mcp_url.is_none() {
        descriptor
            .as_object_mut()
            .expect("object descriptor")
            .remove("mcp_url");
    }
    Json(descriptor)
}

async fn system(
    State(state): State<ControlState>,
    Extension(ctx): Extension<RequestContext>,
    request: Request,
) -> Response {
    if let Err(error) = control_authentication(&state.key, &request) {
        return super::error::response(&error, Plane::Control, &ctx.id);
    }
    Json(system_capabilities(state)).into_response()
}

fn system_capabilities(state: ControlState) -> SystemCapabilities {
    SystemCapabilities {
        deployment_id: state.descriptor.instance_id,
        api_version: "v1".into(),
        capabilities: state.capabilities,
        auth_url: state.auth_url,
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct UnlockConsole {
    operator_key: String,
}

async fn start_console_session(
    State(state): State<ControlState>,
    Extension(ctx): Extension<RequestContext>,
    request: Request,
) -> Response {
    use axum::extract::FromRequest;
    let result = async {
        if !state
            .session
            .endpoint_admitted(request.headers(), request.method())
        {
            return Err(AppError::new(
                ErrorKind::Forbidden,
                "Console browser origin",
            ));
        }
        let Json(input) = Json::<UnlockConsole>::from_request(request, &())
            .await
            .map_err(|_| AppError::new(ErrorKind::Invalid, "Console session request"))?;
        let key = zeroize::Zeroizing::new(input.operator_key);
        if !state.key.matches(&key) {
            return Err(AppError::new(ErrorKind::Unauthorized, "Control credential"));
        }
        let cookie = state.session.issue()?;
        Ok((
            [(header::SET_COOKIE, cookie)],
            Json(system_capabilities(state)),
        )
            .into_response())
    }
    .await;
    result.unwrap_or_else(|error| super::error::response(&error, Plane::Control, &ctx.id))
}

async fn end_console_session(
    State(state): State<ControlState>,
    Extension(ctx): Extension<RequestContext>,
    request: Request,
) -> Response {
    if !state
        .session
        .endpoint_admitted(request.headers(), request.method())
    {
        let error = AppError::new(ErrorKind::Forbidden, "Console browser origin");
        return super::error::response(&error, Plane::Control, &ctx.id);
    }
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, state.session.clear())],
    )
        .into_response()
}

fn control_authentication(key: &ControlApiKey, request: &Request) -> Result<(), AppError> {
    if request.extensions().get::<ConsoleAuthorized>().is_some() {
        return Ok(());
    }
    authentication(key, request.headers())
}

pub(super) fn authentication(key: &ControlApiKey, headers: &HeaderMap) -> Result<(), AppError> {
    if authorization(headers).is_some_and(|header| key.matches(credential(header))) {
        Ok(())
    } else {
        Err(AppError::new(ErrorKind::Unauthorized, "Control credential"))
    }
}

#[derive(Clone)]
pub(super) struct Operation {
    pub id: String,
    pub method: Method,
    pub path: String,
    pub body_schema: Option<Value>,
    pub parameters: Vec<(String, bool, bool)>, // name, path parameter, required
    status: u16,
}

pub(super) fn catalog() -> Vec<Operation> {
    let api = serde_json::to_value(owlauth_types::control::openapi())
        .expect("Control OpenAPI serializes");
    let paths = api["paths"].as_object().expect("contract paths");
    let mut entries = Vec::new();
    for (path, routes) in paths {
        if !path.starts_with("/v1/") {
            continue;
        }
        for (method, doc) in routes.as_object().expect("contract path") {
            let Ok(method) = Method::from_bytes(method.to_ascii_uppercase().as_bytes()) else {
                continue;
            };
            let Some(id) = doc["operationId"].as_str() else {
                continue;
            };
            let status = doc["responses"]
                .as_object()
                .expect("contract responses")
                .keys()
                .find_map(|key| {
                    key.parse::<u16>()
                        .ok()
                        .filter(|code| (200..300).contains(code))
                })
                .expect("contract success");
            let parameters = doc["parameters"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|parameter| {
                    let location = parameter["in"].as_str()?;
                    if !matches!(location, "query" | "path") {
                        return None;
                    }
                    Some((
                        parameter["name"].as_str()?.into(),
                        location == "path",
                        parameter["required"].as_bool().unwrap_or_default(),
                    ))
                })
                .collect();
            let schema = &doc["requestBody"]["content"]["application/json"]["schema"];
            let body_schema = if schema.is_null() {
                None
            } else {
                Some(expand_schema(schema, &api, 0))
            };
            entries.push(Operation {
                id: id.into(),
                method,
                path: path.clone(),
                body_schema,
                parameters,
                status,
            });
        }
    }
    entries.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    entries
}

fn expand_schema(schema: &Value, api: &Value, depth: u8) -> Value {
    if depth >= 16 {
        return json!({});
    }
    if let Some(target) = schema["$ref"]
        .as_str()
        .and_then(|v| v.strip_prefix('#'))
        .and_then(|ptr| api.pointer(ptr))
    {
        return expand_schema(target, api, depth + 1);
    }
    match schema {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), expand_schema(value, api, depth + 1)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|value| expand_schema(value, api, depth + 1))
                .collect(),
        ),
        _ => schema.clone(),
    }
}

#[derive(Clone)]
struct Business {
    service: ControlService,
    key: ControlApiKey,
    operations: BTreeMap<(String, Method), Operation>,
}

fn business_routes(service: ControlService, key: ControlApiKey, catalog: &[Operation]) -> Router {
    let mut routes = Router::new();
    let mut operations = BTreeMap::new();
    for op in catalog.iter().filter(|op| op.id != "getSystem") {
        let method = MethodFilter::try_from(op.method.clone()).expect("Control HTTP method");
        routes = routes.route(&op.path, on(method, dispatch));
        operations.insert((op.path.clone(), op.method.clone()), op.clone());
    }
    routes
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(Business {
            service,
            key,
            operations,
        })
}

async fn dispatch(
    State(state): State<Business>,
    Extension(ctx): Extension<RequestContext>,
    Path(params): Path<BTreeMap<String, String>>,
    path: MatchedPath,
    request: Request,
) -> Response {
    let result = invoke(&state, &ctx, params, path.as_str(), request).await;
    result.unwrap_or_else(|e| super::error::response(&e, Plane::Control, &ctx.id))
}

async fn invoke(
    state: &Business,
    ctx: &RequestContext,
    params: BTreeMap<String, String>,
    path: &str,
    request: Request,
) -> Result<Response, AppError> {
    control_authentication(&state.key, &request)?;
    let bad = || AppError::new(ErrorKind::Invalid, "Control request");
    let method = if request.method() == Method::HEAD {
        Method::GET
    } else {
        request.method().clone()
    };
    let op = state
        .operations
        .get(&(path.to_owned(), method))
        .ok_or_else(|| AppError::new(ErrorKind::NotFound, "Control route"))?;
    let Query(query) = Query::<ControlQuery>::try_from_uri(request.uri()).map_err(|_| bad())?;
    let mut header = request.headers().get_all("idempotency-key").iter();
    let idempotency = header
        .next()
        .map(|v| v.to_str().map_err(|_| bad()))
        .transpose()?;
    if header.next().is_some()
        || idempotency.is_some_and(|key| {
            key.is_empty()
                || key.len() > 128
                || !key.bytes().all(|c| c.is_ascii_graphic() && c != b',')
        })
    {
        return Err(bad());
    }
    let read_only = op.method == Method::GET
        || matches!(op.id.as_str(), "lookupUserByEmail" | "preflightProvider");
    let idempotency = idempotency
        .filter(|_| {
            !read_only
                && op.method == Method::POST
                && !op.id.starts_with("test")
                && !matches!(op.id.as_str(), "drainMaintenance" | "pruneMaintenance")
                || op.id == "testWebhookEndpoint"
        })
        .map(str::to_owned);
    let body = if op.body_schema.is_some() {
        read_json(request).await?
    } else {
        Value::Null
    };
    let (status, body) = state
        .service
        .invoke(Call {
            operation: op.id.clone(),
            params,
            query,
            status: op.status,
            read_only,
            idempotency,
            request_id: Uuid::parse_str(&ctx.id).map_err(|_| bad())?,
            body,
        })
        .await?;
    let status = StatusCode::from_u16(status).map_err(|_| bad())?;
    Ok(if status == StatusCode::NO_CONTENT {
        status.into_response()
    } else {
        (status, Json(body)).into_response()
    })
}

#[cfg(test)]
pub(super) mod tests {
    use crate::{
        ActiveProvider, ProviderRegistrations,
        config::{Config, ControlApiKey},
        crypto::SoftwareCustodyProvider,
        db::{
            migrate::{MigrationMode, migrate},
            pool::{PoolLimits, connect_pool},
        },
        error::{AppError, ErrorKind},
        providers::{
            MailOutcome, MailTransport, SmtpTarget, UpstreamAuthRequest, UpstreamIdentity,
            UpstreamProof, UpstreamProviderClient, egress::EgressPolicy,
        },
        service::{control::ControlService, server_api::EmailData},
    };
    use async_trait::async_trait;
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Method, Request},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use owlauth_key_provider::{ProviderFormatVersion, ProviderId};
    use owlauth_types::control::{ProviderKind, ServiceDescriptor};
    use serde_json::{Value, json};
    use sqlx::{PgPool, postgres::PgConnectOptions};
    use std::{
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    use testcontainers::{
        ContainerAsync, GenericImage, ImageExt,
        core::{IntoContainerPort, WaitFor},
        runners::AsyncRunner,
    };
    use tower::ServiceExt as _;
    use url::Url;

    mod user_directory;

    pub(in crate::http) const TIMEOUT: Duration = Duration::from_secs(5);
    pub(in crate::http) const AUTH: &str = "https://auth.test/";
    pub(in crate::http) const CONTROL: &str = "https://control.test/";

    // The production config loader owns operator credential construction. An isolated test
    // subprocess supplies its environment without changing env from a multithreaded test binary.
    pub(in crate::http) fn config(test: &str) -> Option<Config> {
        const CHILD: &str = "OWLAUTH_TRACK2_HTTP_TEST_CHILD";
        let ring = |b| format!("1:{}", URL_SAFE_NO_PAD.encode([b; 32]));
        if std::env::var(CHILD).as_deref() == Ok(test) {
            return Some(Config::from_env().unwrap());
        }
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(CHILD, test)
            .env("OWLAUTH_MODE", "all")
            .env("OWLAUTH_MIGRATION_MODE", "verify")
            .env("OWLAUTH_AUTH_URL", AUTH)
            .env("OWLAUTH_CONTROL_URL", CONTROL)
            .env("OWLAUTH_DEPLOYMENT_ID", "track2-test")
            .env(
                "OWLAUTH_DATABASE_URL",
                "postgres://owlauth:track2@localhost/owl",
            )
            .env_remove("OWLAUTH_RUNTIME_DATABASE_URL")
            .env_remove("OWLAUTH_CONTROL_DATABASE_URL")
            .env_remove("OWLAUTH_SERVER_DATABASE_URL")
            .env("OWLAUTH_RUNTIME_ROOT_KEYS", ring(1))
            .env("OWLAUTH_CUSTODY_ROOT_KEYS", ring(2))
            .env("OWLAUTH_SERVER_KEY_DIGEST_KEYS", ring(3))
            .env("OWLAUTH_CONTROL_API_KEY", operator())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
        None
    }

    pub(in crate::http) fn operator() -> String {
        format!("owl_ctrl_v1_{}", URL_SAFE_NO_PAD.encode([4; 32]))
    }

    pub(in crate::http) async fn postgres() -> Option<(ContainerAsync<GenericImage>, PgPool)> {
        let container = GenericImage::new("postgres", "17-bookworm")
            .with_exposed_port(5432.tcp())
            .with_wait_for(WaitFor::message_on_stdout(
                "PostgreSQL init process complete; ready for start up.",
            ))
            .with_wait_for(WaitFor::message_on_stderr(
                "database system is ready to accept connections",
            ))
            .with_env_var("POSTGRES_PASSWORD", "owlauth_test")
            .with_env_var("POSTGRES_USER", "owlauth")
            .with_env_var("POSTGRES_DB", "owlauth")
            .start()
            .await;
        let container = match container {
            Ok(container) => container,
            Err(error) => {
                assert!(
                    std::env::var("OWLAUTH_REQUIRE_DOCKER").as_deref() != Ok("1"),
                    "PostgreSQL container: {error}"
                );
                eprintln!("skipping PostgreSQL integration test: {error}");
                return None;
            }
        };
        let options = PgConnectOptions::new_without_pgpass()
            .host(&container.get_host().await.unwrap().to_string())
            .port(container.get_host_port_ipv4(5432).await.unwrap())
            .username("owlauth")
            .password("owlauth_test")
            .database("owlauth");
        let limits = PoolLimits {
            acquire: TIMEOUT,
            lock: Duration::from_millis(300),
            statement: TIMEOUT,
            idle_transaction: TIMEOUT,
            idle_connection: Duration::from_mins(1),
        };
        migrate(&options, limits, MigrationMode::Auto)
            .await
            .unwrap();
        let pool = connect_pool(&options, 5, limits, "track2-http-test")
            .await
            .unwrap();
        Some((container, pool))
    }

    pub(in crate::http) fn service(
        config: Config,
        pool: PgPool,
    ) -> (ControlService, ControlApiKey, Arc<TestMail>) {
        let id = ProviderId::new("software").unwrap();
        let software = Arc::new(SoftwareCustodyProvider::new(
            id.clone(),
            config.custody_root_keys,
        ));
        let mut registry = ProviderRegistrations::new();
        registry
            .register_signing_provisioner(id.clone(), software.clone())
            .unwrap();
        registry
            .register_secret_sealer(id.clone(), software.clone())
            .unwrap();
        registry
            .register_secret_opener(id.clone(), software)
            .unwrap();
        let active = ActiveProvider::new(id, ProviderFormatVersion::new(1).unwrap());
        registry.select_active_signing_provider(active.clone());
        registry.select_active_secret_provider(active);
        let mail = Arc::new(TestMail(AtomicBool::new(false)));
        (
            ControlService {
                pool,
                wake: crate::workers::WorkerWake::default(),
                drain: crate::workers::DrainService::default(),
                registrations: Arc::new(registry),
                deployment_id: config.deployment_id,
                auth_url: config.auth_url,
                server_keys: config.server_key_digest_keys,
                email: EmailData(config.runtime_root_keys),
                upstream: Arc::new(TestProvider),
                mail: mail.clone(),
            },
            config.control_api_key.unwrap(),
            mail,
        )
    }

    pub(in crate::http) fn router(
        service: ControlService,
        key: ControlApiKey,
        mcp: bool,
    ) -> Router {
        router_at(service, key, CONTROL, mcp)
    }

    fn router_at(service: ControlService, key: ControlApiKey, control: &str, mcp: bool) -> Router {
        super::full_router(
            service,
            key,
            ServiceDescriptor {
                schema_version: "1".into(),
                product: "owlauth-server".into(),
                instance_id: "track2-test".into(),
                api_base_url: format!("{control}v1/"),
                api_versions: vec!["v1".into()],
                credential_class: "operator-api-key".into(),
                mcp_url: None,
            },
            &Url::parse(control).unwrap(),
            mcp,
            TIMEOUT,
        )
    }

    pub(in crate::http) struct TestMail(AtomicBool);
    #[async_trait]
    impl MailTransport for TestMail {
        async fn send(
            &self,
            target: SmtpTarget,
            message: lettre::Message,
            _policy: &EgressPolicy,
        ) -> Result<MailOutcome, AppError> {
            assert_eq!(target.hostname, "smtp.example.com");
            assert_eq!(target.credentials.unwrap().1.as_str(), "smtp-password");
            assert!(
                String::from_utf8(message.formatted())
                    .unwrap()
                    .contains("OwlAuth SMTP verification")
            );
            Ok(if self.0.load(Ordering::Relaxed) {
                MailOutcome::Sent
            } else {
                MailOutcome::PostDataAmbiguous
            })
        }
    }
    struct TestProvider;
    #[async_trait]
    impl UpstreamProviderClient for TestProvider {
        async fn preflight(
            &self,
            kind: ProviderKind,
            issuer: &Url,
            _: crate::providers::OidcOptions,
            _policy: &EgressPolicy,
        ) -> Result<owlauth_types::control::ProviderPreflightResult, AppError> {
            assert_eq!(kind, ProviderKind::Oidc);
            assert_eq!(issuer.as_str(), "https://issuer.example.com/");
            Ok(owlauth_types::control::ProviderPreflightResult {
                issuer: String::new(),
                allowed: true,
                oidc: None,
                diagnostics: Vec::new(),
            })
        }
        async fn authorization_url(
            &self,
            _: UpstreamAuthRequest,
            _: &EgressPolicy,
        ) -> Result<Url, AppError> {
            Err(AppError::new(
                ErrorKind::Internal,
                "unexpected provider call",
            ))
        }
        async fn verify(
            &self,
            _: UpstreamProof,
            _: &EgressPolicy,
        ) -> Result<UpstreamIdentity, AppError> {
            Err(AppError::new(
                ErrorKind::Internal,
                "unexpected provider call",
            ))
        }
    }

    pub(in crate::http) async fn request(
        app: &Router,
        method: Method,
        path: &str,
        credential: &str,
        body: Value,
        headers: &[(&str, &str)],
    ) -> (u16, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if !credential.is_empty() {
            builder = builder.header("authorization", format!("Bearer {credential}"));
        }
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let response = app
            .clone()
            .oneshot(
                builder
                    .body(if body.is_null() {
                        Body::empty()
                    } else {
                        Body::from(body.to_string())
                    })
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status().as_u16();
        let raw = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
        let value = if raw.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()))
        };
        (status, value)
    }

    async fn provider_application_pages(
        app: &Router,
        project: &str,
        first: &Value,
        provider: &str,
    ) {
        let second = control(
            app,
            Method::POST,
            &format!("{project}/applications"),
            json!({"name":"Second app","allowed_origins":[],"redirect_uris":[],"projection_fields":[]}),
            201,
        )
        .await;
        let second_id = second["id"].as_str().unwrap();
        control(
            app,
            Method::PUT,
            &format!("{project}/applications/{second_id}/providers/{provider}"),
            Value::Null,
            200,
        )
        .await;
        let lookup = format!("{project}/providers/{provider}/applications");
        let page = control(
            app,
            Method::GET,
            &format!("{lookup}?limit=1"),
            Value::Null,
            200,
        )
        .await;
        let cursor = page["next_cursor"].as_str().unwrap();
        let next = control(
            app,
            Method::GET,
            &format!("{lookup}?limit=1&cursor={cursor}"),
            Value::Null,
            200,
        )
        .await;
        let ids = [
            &page["items"][0]["application_id"],
            &next["items"][0]["application_id"],
        ];
        assert!(ids.contains(&&first["id"]) && ids.contains(&&second["id"]));
        assert!(next["next_cursor"].is_null());
        let other = control(
            app,
            Method::POST,
            "/v1/projects",
            json!({"name":"Other project"}),
            201,
        )
        .await;
        let other_id = other["id"].as_str().unwrap();
        control(
            app,
            Method::GET,
            &format!("/v1/projects/{other_id}/providers/{provider}/applications"),
            Value::Null,
            404,
        )
        .await;
    }

    async fn control(app: &Router, method: Method, path: &str, body: Value, status: u16) -> Value {
        let result = request(app, method, path, &operator(), body, &[]).await;
        assert_eq!(result.0, status, "{path}: {}", result.1);
        result.1
    }

    async fn browser(
        app: &Router,
        method: Method,
        path: &str,
        origin: Option<&str>,
        console: bool,
        cookie: Option<&str>,
    ) -> axum::response::Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        if console {
            request = request.header("x-owlauth-console", "1");
        }
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        app.clone()
            .oneshot(
                request
                    .body(Body::from(json!({"operator_key": operator()}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn console_session_stays_on_control_http_and_enforces_browser_admission() {
        let Some(config) = config(
            "http::control::tests::console_session_stays_on_control_http_and_enforces_browser_admission",
        ) else {
            return;
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1/unused")
            .unwrap();
        let (service, key, _) = service(config, pool);
        for (control, origin, name, secure) in [
            (CONTROL, "https://control.test", "__Host-owl_console", true),
            (
                "http://localhost:8081/",
                "http://localhost:8081",
                "owl_console",
                false,
            ),
        ] {
            let app = router_at(service.clone(), key.clone(), control, true);
            let endpoint = "/console/session";
            for (supplied, header) in [
                (None, true),
                (Some("https://other.test"), true),
                (Some(origin), false),
            ] {
                assert_eq!(
                    browser(&app, Method::POST, endpoint, supplied, header, None)
                        .await
                        .status(),
                    403
                );
            }
            let started = browser(&app, Method::POST, endpoint, Some(origin), true, None).await;
            assert_eq!(started.status(), 200);
            let issued = started.headers()["set-cookie"].to_str().unwrap();
            let (cookie, attributes) = issued.split_once(';').unwrap();
            assert!(cookie.starts_with(&format!("{name}=v1.")));
            assert!(!issued.contains(&operator()));
            let flags = "; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400";
            assert_eq!(
                format!(";{attributes}"),
                if secure {
                    format!("{flags}; Secure")
                } else {
                    flags.into()
                }
            );
            let probe = browser(&app, Method::GET, "/v1/system", None, true, Some(cookie)).await;
            assert_eq!(probe.status(), 200);
            let json: Value =
                serde_json::from_slice(&to_bytes(probe.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(json["auth_url"], "https://auth.test");
            assert_eq!(
                browser(&app, Method::GET, "/v1/system", None, false, Some(cookie))
                    .await
                    .status(),
                401
            );
            assert_eq!(
                browser(&app, Method::POST, "/mcp", Some(origin), true, Some(cookie))
                    .await
                    .status(),
                401
            );
            assert_eq!(
                browser(&app, Method::DELETE, endpoint, None, true, Some(cookie))
                    .await
                    .status(),
                403
            );
            let ended = browser(
                &app,
                Method::DELETE,
                endpoint,
                Some(origin),
                true,
                Some(cookie),
            )
            .await;
            assert_eq!(ended.status(), 204);
            assert_eq!(
                ended.headers()["set-cookie"],
                format!(
                    "{name}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
                    if secure { "; Secure" } else { "" }
                )
            );
            assert_eq!(
                browser(&app, Method::GET, "/v1/system", None, true, None)
                    .await
                    .status(),
                401
            );
        }
    }

    #[tokio::test]
    async fn provider_oidc_options_are_project_scoped_revision_checked_and_optional_on_update() {
        let Some(conf) = config(concat!(
            "http::control::tests",
            "::provider_oidc_options_are_project_scoped_revision_checked_and_optional_on_update"
        )) else {
            return;
        };
        let Some((_db, pool)) = postgres().await else {
            return;
        };
        let (service, key, _) = service(conf, pool);
        let app = router(service, key, false);
        let project = control(
            &app,
            Method::POST,
            "/v1/projects",
            json!({"name":"Enterprise SSO"}),
            201,
        )
        .await;
        let root = format!("/v1/projects/{}/providers", project["id"].as_str().unwrap());
        let body = json!({"key":"office","kind":"oidc","display_name":"Work","issuer":"https://issuer.example.com",
            "client_id":"client","client_secret":"fixture-secret","scopes":["openid"],
            "pkce_metadata_policy":"operator_verified_s256","token_endpoint_auth_method":"client_secret_basic"});
        let created = control(&app, Method::POST, &root, body.clone(), 201).await;
        assert_eq!(created["pkce_metadata_policy"], "operator_verified_s256");
        assert_eq!(created["token_endpoint_auth_method"], "client_secret_basic");
        let path = format!("{root}/{}", created["id"].as_str().unwrap());
        let revised = control(&app, Method::PATCH, &path, json!({"display_name":"Renamed","scopes":["openid"],
            "expected_revision":created["revision"],"token_endpoint_auth_method":"client_secret_post"}), 200).await;
        assert_eq!(revised["pkce_metadata_policy"], "operator_verified_s256");
        assert_eq!(revised["token_endpoint_auth_method"], "client_secret_post");
        control(&app, Method::PATCH, &path, json!({"display_name":"Stale","scopes":["openid"],
            "expected_revision":created["revision"],"pkce_metadata_policy":"require_s256_metadata"}), 409).await;
        assert_eq!(
            control(&app, Method::GET, &path, Value::Null, 200).await,
            revised
        );
        let mut github = body;
        github["key"] = json!("github");
        github["kind"] = json!("github");
        github["issuer"] = json!("https://github.com");
        control(&app, Method::POST, &root, github, 400).await;
    }

    #[tokio::test]
    async fn application_session_policy_is_opt_in_project_scoped_and_revision_fenced() {
        let Some(conf) = config(
            "http::control::tests::application_session_policy_is_opt_in_project_scoped_and_revision_fenced",
        ) else {
            return;
        };
        let Some((_db, pool)) = postgres().await else {
            return;
        };
        let (service, key, _) = service(conf, pool);
        let router = router(service, key, false);
        let first = control(
            &router,
            Method::POST,
            "/v1/projects",
            json!({"name":"First"}),
            201,
        )
        .await;
        let other = control(
            &router,
            Method::POST,
            "/v1/projects",
            json!({"name":"Other"}),
            201,
        )
        .await;
        let root = format!(
            "/v1/projects/{}/applications",
            first["id"].as_str().unwrap()
        );
        let application = control(&router, Method::POST, &root, json!({"name":"Client",
            "allowed_origins":["https://client.example.com"],"redirect_uris":["https://client.example.com/callback"],"projection_fields":[]}), 201).await;
        let id = application["id"].as_str().unwrap();
        let path = format!("{root}/{id}/session-policy");
        let initial = control(&router, Method::GET, &path, Value::Null, 200).await;
        assert_eq!(initial["revision"], 1);
        assert_eq!(initial["unbounded"], false);
        assert_eq!(initial["idle_window_seconds"], Value::Null);
        assert!(initial["project_lifetime_seconds"].as_u64().unwrap() >= 60);

        let policy = json!({"expected_revision":1,"idle_window_seconds":604_800,"unbounded":true});
        let wrong = format!(
            "/v1/projects/{}/applications/{id}/session-policy",
            other["id"].as_str().unwrap()
        );
        control(&router, Method::PUT, &wrong, policy.clone(), 409).await;
        let changed = control(&router, Method::PUT, &path, policy.clone(), 200).await;
        assert_eq!(changed["revision"], 2);
        assert_eq!(changed["idle_window_seconds"], 604_800);
        assert_eq!(changed["unbounded"], true);
        control(&router, Method::PUT, &path, policy, 409).await;
        let config_path = format!("{root}/{id}/configuration");
        let configuration = control(&router, Method::GET, &config_path, Value::Null, 200).await;
        assert_eq!(
            configuration["revision"],
            application["configuration"]["revision"]
        );
        for invalid in [
            json!({"expected_revision":2,"unbounded":true}),
            json!({"expected_revision":2,"idle_window_seconds":59,"unbounded":false}),
            json!({"expected_revision":2,"idle_window_seconds":120,"absolute_lifetime_seconds":60,"unbounded":false}),
            json!({"expected_revision":2,"idle_window_seconds":120,"absolute_lifetime_seconds":120,"unbounded":true}),
        ] {
            control(&router, Method::PUT, &path, invalid, 400).await;
        }
        let fixed = control(
            &router,
            Method::PUT,
            &path,
            json!({"expected_revision":2,"unbounded":false}),
            200,
        )
        .await;
        assert_eq!(fixed["revision"], 3);
        assert_eq!(fixed["idle_window_seconds"], Value::Null);
    }

    #[tokio::test]
    async fn feishu_tenant_key_is_revision_fenced_and_can_be_cleared() {
        let Some(conf) =
            config("http::control::tests::feishu_tenant_key_is_revision_fenced_and_can_be_cleared")
        else {
            return;
        };
        let Some((_db, pool)) = postgres().await else {
            return;
        };
        let (service, key, _) = service(conf, pool);
        let app = router(service, key, false);
        let project = control(
            &app,
            Method::POST,
            "/v1/projects",
            json!({"name":"Feishu"}),
            201,
        )
        .await;
        let root = format!("/v1/projects/{}/providers", project["id"].as_str().unwrap());
        let body = json!({"key":"work","kind":"feishu","display_name":"Work","issuer":"https://open.larksuite.com/",
            "client_id":"app-id","client_secret":"fixture-secret","scopes":[],"expected_tenant_key":"our-tenant"});
        for (field, value) in [
            ("issuer", json!("https://open.larksuite.com/extra")),
            ("expected_tenant_key", json!(" ")),
            ("token_endpoint_auth_method", json!("client_secret_basic")),
            ("kind", json!("github")),
        ] {
            let mut invalid = body.clone();
            invalid[field] = value;
            control(&app, Method::POST, &root, invalid, 400).await;
        }
        let created = control(&app, Method::POST, &root, body, 201).await;
        assert_eq!(created["issuer"], "https://open.larksuite.com");
        assert_eq!(created["brand"], "lark");
        assert_eq!(created["expected_tenant_key"], "our-tenant");
        let path = format!("{root}/{}", created["id"].as_str().unwrap());
        let renamed = control(
            &app,
            Method::PATCH,
            &path,
            json!({"display_name":"Renamed","scopes":[],"expected_revision":created["revision"]}),
            200,
        )
        .await;
        assert_eq!(renamed["expected_tenant_key"], "our-tenant");
        control(&app, Method::PATCH, &path,
            json!({"display_name":"Stale","scopes":[],"expected_revision":created["revision"],"expected_tenant_key":null}),409).await;
        let cleared = control(&app, Method::PATCH, &path,
            json!({"display_name":"Renamed","scopes":[],"expected_revision":renamed["revision"],"expected_tenant_key":null}),200).await;
        assert!(cleared.get("expected_tenant_key").is_none());
        assert_eq!(
            control(&app, Method::GET, &path, Value::Null, 200).await,
            cleared
        );
    }

    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "end-to-end Control journey")]
    async fn full_control_lifecycle() {
        let Some(conf) = config("http::control::tests::full_control_lifecycle") else {
            return;
        };
        let Some((_db, pool)) = postgres().await else {
            return;
        };
        let (service, key, mail) = service(conf, pool.clone());
        let email = service.email.clone();
        let app = router(service, key, false);
        let (status, project) = request(
            &app,
            Method::POST,
            "/v1/projects",
            &operator(),
            json!({"name":"Demo","belongs_to":"org"}),
            &[("idempotency-key", "create-project")],
        )
        .await;
        assert_eq!(status, 201, "{project}");
        let repeat = request(
            &app,
            Method::POST,
            "/v1/projects",
            &operator(),
            json!({"name":"Demo","belongs_to":"org"}),
            &[("idempotency-key", "create-project")],
        )
        .await;
        assert_eq!(repeat, (201, project.clone()));
        assert_eq!(
            request(
                &app,
                Method::POST,
                "/v1/projects",
                &operator(),
                json!({"name":"Other"}),
                &[("idempotency-key", "create-project")]
            )
            .await
            .0,
            409
        );
        let page = control(
            &app,
            Method::GET,
            "/v1/projects?belongs_to=org&limit=1",
            Value::Null,
            200,
        )
        .await;
        assert_eq!(page["items"][0]["id"], project["id"]);
        let base = format!("/v1/projects/{}", project["id"].as_str().unwrap());
        let presentation = format!("{base}/presentation");
        assert_eq!(
            control(&app, Method::GET, &presentation, Value::Null, 200).await,
            json!({"accent_theme":"teal","color_scheme":"system","surface_style":"grid","show_powered_by":true,"default_locale":"en","presentation_revision":1})
        );
        let settings = json!({"accent_theme":"rose","color_scheme":"dark","surface_style":"plain","show_powered_by":false,"default_locale":"ar","expected_revision":1});
        let saved = control(&app, Method::PUT, &presentation, settings.clone(), 200).await;
        assert_eq!(saved["presentation_revision"], 2);
        assert_eq!(saved["default_locale"], "ar");
        control(&app, Method::PUT, &presentation, settings.clone(), 409).await;
        let mut invalid = settings;
        invalid["accent_theme"] = json!("custom css");
        invalid["expected_revision"] = json!(2);
        control(&app, Method::PUT, &presentation, invalid, 400).await;
        assert_eq!(
            control(&app, Method::GET, &presentation, Value::Null, 200).await,
            saved
        );
        let project_id = uuid::Uuid::parse_str(project["id"].as_str().unwrap()).unwrap();
        let security_revision: i64 =
            sqlx::query_scalar("SELECT security_revision FROM projects WHERE id=$1")
                .bind(project_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(security_revision, 1);
        let audit_count: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE project_id=$1 AND action='updateProjectPresentation'")
            .bind(project_id).fetch_one(&pool).await.unwrap();
        assert_eq!(audit_count, 1);
        let apps = format!("{base}/applications");
        let created=control(&app,Method::POST,&apps,json!({"name":"Client","allowed_origins":["https://client.example.com"],"redirect_uris":["https://client.example.com/callback"],"projection_fields":["verified_email"]}),201).await;
        assert!(
            created["publishable_keys"][0]
                .as_str()
                .unwrap()
                .starts_with("owl_pk_")
        );
        let a = format!("{apps}/{}", created["id"].as_str().unwrap());
        let p=control(&app,Method::POST,&format!("{base}/providers"),json!({"key":"demo","kind":"oidc","display_name":"OIDC","issuer":"https://accounts.google.com/","client_id":"client","client_secret":"test-client-secret","scopes":["openid"]}),201).await;
        assert_eq!(p["brand"], "google");
        assert_eq!(p["kind"], "oidc");
        assert!(!p.to_string().contains("test-client-secret"));
        let pd = p["id"].as_str().unwrap();
        control(
            &app,
            Method::PUT,
            &format!("{a}/providers/{pd}"),
            Value::Null,
            200,
        )
        .await;
        provider_application_pages(&app, &base, &created, pd).await;
        assert_eq!(
            control(
                &app,
                Method::POST,
                &format!("{base}/providers/preflight"),
                json!({"kind":"oidc","issuer":"https://issuer.example.com/"}),
                200
            )
            .await["allowed"],
            true
        );
        let signing = control(
            &app,
            Method::GET,
            &format!("{base}/signing-keys"),
            Value::Null,
            200,
        )
        .await;
        assert_eq!(signing["items"][0]["status"], "active");
        let rotate = control(
            &app,
            Method::POST,
            &format!("{base}/signing-keys/rotate"),
            json!({}),
            202,
        )
        .await;
        assert_eq!(rotate["key"]["status"], "active");
        let keys = format!("{base}/server-keys");
        let hdr = [("idempotency-key", "one-time-key")];
        let (status, key) = request(
            &app,
            Method::POST,
            &keys,
            &operator(),
            json!({"name":"Backend"}),
            &hdr,
        )
        .await;
        assert_eq!(status, 201, "{key}");
        assert!(
            key["credential"]
                .as_str()
                .unwrap()
                .starts_with("owl_sk_v1_")
        );
        let replay = request(
            &app,
            Method::POST,
            &keys,
            &operator(),
            json!({"name":"Backend"}),
            &hdr,
        )
        .await;
        assert_eq!(replay.0, 409);
        assert!(!replay.1.to_string().contains("owl_sk_v1_"));
        let kid = key["key"]["key_id"].as_str().unwrap();
        assert!(
            control(
                &app,
                Method::POST,
                &format!("{keys}/{kid}/revoke"),
                Value::Null,
                200
            )
            .await["revoked_at"]
                .is_string()
        );
        let policy=control(&app,Method::PUT,&format!("{base}/email-policy"),json!({"enabled":true,"otp_enabled":true,"magic_link_enabled":false,"expected_revision":1}),200).await;
        assert_eq!(policy["enabled"], true);
        let smtp=control(&app,Method::POST,&format!("{base}/smtp-configurations"),json!({"name":"Development","host":"smtp.example.com","port":465,"tls_mode":"implicit_tls","sender_address":"no-reply@example.com","username":"demo","password":"smtp-password"}),201).await;
        let s = format!(
            "{base}/smtp-configurations/{}",
            smtp["id"].as_str().unwrap()
        );
        let body = json!({"recipient":"test@example.com","expected_revision":1});
        assert_eq!(
            control(&app, Method::POST, &format!("{s}/test"), body.clone(), 200).await["last_test_status"],
            "failed"
        );
        control(
            &app,
            Method::POST,
            &format!("{s}/activate"),
            json!({"expected_revision":1}),
            409,
        )
        .await;
        mail.0.store(true, Ordering::Relaxed);
        assert_eq!(
            control(&app, Method::POST, &format!("{s}/test"), body, 200).await["last_test_status"],
            "succeeded"
        );
        assert_eq!(
            control(
                &app,
                Method::POST,
                &format!("{s}/activate"),
                json!({"expected_revision":1}),
                200
            )
            .await["status"],
            "active"
        );
        let endpoint=control(&app,Method::POST,&format!("{a}/webhook-endpoints"),json!({"url":"https://receiver.example.com/events","event_types":["user.projection.created"]}),201).await;
        let e = format!(
            "{a}/webhook-endpoints/{}",
            endpoint["endpoint"]["id"].as_str().unwrap()
        );
        let rotated = control(
            &app,
            Method::POST,
            &format!("{e}/secret-rotations"),
            json!({"expected_revision":1,"overlap_seconds":60}),
            201,
        )
        .await;
        assert_ne!(endpoint["secret"], rotated["secret"]);
        control(
            &app,
            Method::POST,
            &format!("{e}/secret-rotations"),
            json!({"expected_revision":2,"overlap_seconds":60}),
            409,
        )
        .await;
        let delivery = control(
            &app,
            Method::POST,
            &format!("{e}/test"),
            json!({"expected_revision":2}),
            202,
        )
        .await;
        let replay = control(
            &app,
            Method::POST,
            &format!("{e}/deliveries/{}/replay", delivery["id"].as_str().unwrap()),
            Value::Null,
            202,
        )
        .await;
        assert_eq!(replay["replay_of"], delivery["id"]);
        identity_lifecycle(
            &app,
            &pool,
            &email,
            uuid::Uuid::parse_str(project["id"].as_str().unwrap()).unwrap(),
        )
        .await;
        let disabled = control(
            &app,
            Method::POST,
            &format!("{base}/disable"),
            json!({"expected_revision":2}),
            200,
        )
        .await;
        assert_eq!(disabled["status"], "disabled");
        let deleted = control(
            &app,
            Method::DELETE,
            &base,
            json!({"expected_revision":3}),
            202,
        )
        .await;
        assert_eq!(deleted["status"], "deleting");
        assert!(deleted["deletion_requested_at"].is_string());
        let audits: Vec<String> =
            sqlx::query_scalar("SELECT action FROM audit_events ORDER BY created_at")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|action| action.as_str() == "createProject")
                .count(),
            2 // Original request once, plus the project used to verify assignment isolation.
        );
        assert!(audits.iter().any(|action| action == "deleteProject"));
        let stored:String=sqlx::query_scalar("SELECT response_body::text FROM control_idempotency_records WHERE operation='createServerKey'").fetch_one(&pool).await.unwrap();
        assert!(!stored.contains(key["credential"].as_str().unwrap()));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercise link, unlink, and merge against one fixture"
    )]
    async fn identity_lifecycle(
        app: &Router,
        pool: &PgPool,
        email: &EmailData,
        project: uuid::Uuid,
    ) {
        use uuid::Uuid;
        let user = Uuid::new_v4();
        let other = Uuid::new_v4();
        let identity = Uuid::new_v4();
        let provider = Uuid::new_v4();
        sqlx::query("UPDATE projects SET email_enabled=true WHERE id=$1")
            .bind(project)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO provider_configurations(project_id,id,provider_key,kind,display_name,issuer,client_id)
            VALUES($1,$2,'oidc','oidc','OIDC','https://issuer.example.com','test')")
            .bind(project).bind(provider).execute(pool).await.unwrap();
        let other_identity = Uuid::new_v4();
        sqlx::query("INSERT INTO project_users(project_id,id) VALUES($1,$2),($1,$3)")
            .bind(project)
            .bind(user)
            .bind(other)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_identities(project_id,id,user_id,provider_issuer,provider_subject,kind,primary_profile)
            VALUES($1,$2,$3,'https://issuer.example.com','first','oidc',true),($1,$4,$5,'https://issuer.example.com','second','oidc',true)")
            .bind(project).bind(identity).bind(user).bind(other_identity).bind(other).execute(pool).await.unwrap();
        let base = format!("/v1/projects/{project}");
        let collection = format!("{base}/identity-mutation-intents");
        let create = control(
            app,
            Method::POST,
            &collection,
            json!({"kind":"link","user_id":user.to_string()}),
            201,
        )
        .await;
        let link = Uuid::parse_str(create["intent"]["id"].as_str().unwrap()).unwrap();
        let proof = create["hosted_url"]
            .as_str()
            .unwrap()
            .rsplit_once('.')
            .unwrap()
            .1;
        let digest = email
            .0
            .digest(
                1,
                b"mutation-bootstrap",
                &[project.as_bytes(), link.as_bytes()],
                proof.as_bytes(),
            )
            .unwrap();
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT bootstrap_digest FROM identity_mutation_intents WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(link)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(stored, digest);
        let confirm = format!("{collection}/{link}/confirm");
        control(app, Method::POST, &confirm, Value::Null, 409).await;
        let slot:Uuid=sqlx::query_scalar("SELECT id FROM identity_mutation_slots WHERE project_id=$1 AND intent_id=$2 AND ordinal=2").bind(project).bind(link).fetch_one(pool).await.unwrap();
        let material = email
            .0
            .seal(
                b"mutation-email",
                &[project.as_bytes(), slot.as_bytes()],
                b"link@example.com",
            )
            .unwrap();
        sqlx::query("UPDATE identity_mutation_slots SET verified_identity_id=$3,verified_at=now(),proof_provider_id=$4,proof_provider_revision=1 WHERE project_id=$1 AND intent_id=$2 AND ordinal=1")
            .bind(project).bind(link).bind(identity).bind(provider).execute(pool).await.unwrap();
        sqlx::query("UPDATE identity_mutation_slots SET proof_issuer='urn:owlauth:email',proof_subject='link-proof',proof_profile=$3,verified_email_envelope=$4,verified_at=now()
            WHERE project_id=$1 AND id=$2").bind(project).bind(slot).bind(json!({"kind":"email","provider":null,"profile":{}})).bind(material).execute(pool).await.unwrap();
        mark_hosted_ready(pool, project, link).await;
        assert_eq!(
            control(app, Method::POST, &confirm, Value::Null, 200).await["status"],
            "confirmed"
        );
        let lookup = format!("{base}/users/lookup");
        assert_eq!(
            control(
                app,
                Method::POST,
                &lookup,
                json!({"email":"link@example.com"}),
                200
            )
            .await["id"],
            user.to_string()
        );
        let added: Uuid = sqlx::query_scalar(
            "SELECT id FROM user_identities WHERE project_id=$1 AND user_id=$2 AND kind='email'",
        )
        .bind(project)
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap();
        let create = control(
            app,
            Method::POST,
            &collection,
            json!({"kind":"unlink","user_id":user.to_string(),"identity_id":added.to_string()}),
            201,
        )
        .await;
        let unlink = Uuid::parse_str(create["intent"]["id"].as_str().unwrap()).unwrap();
        sqlx::query("UPDATE identity_mutation_slots SET verified_identity_id=$3,verified_at=now(),proof_issuer='urn:owlauth:email' WHERE project_id=$1 AND intent_id=$2")
            .bind(project).bind(unlink).bind(added).execute(pool).await.unwrap();
        let binding = seed_primary_projection(pool, email, project, user, identity).await;
        mark_hosted_ready(pool, project, unlink).await;
        control(
            app,
            Method::POST,
            &format!("{collection}/{unlink}/confirm"),
            Value::Null,
            200,
        )
        .await;
        let stored: (Vec<u8>, i64) = sqlx::query_as(
            "SELECT verified_email_envelope,projection_revision FROM application_user_bindings
            WHERE project_id=$1 AND application_id=$2 AND user_id=$3",
        )
        .bind(project)
        .bind(binding.0)
        .bind(user)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(
            stored,
            (binding.1, 1),
            "non-primary unlink preserves projection and ciphertext"
        );
        control(
            app,
            Method::POST,
            &lookup,
            json!({"email":"link@example.com"}),
            404,
        )
        .await;
        let create = control(
            app,
            Method::POST,
            &collection,
            json!({"kind":"merge","user_id":user.to_string(),"other_user_id":other.to_string()}),
            201,
        )
        .await;
        let merge = Uuid::parse_str(create["intent"]["id"].as_str().unwrap()).unwrap();
        sqlx::query("UPDATE identity_mutation_slots SET verified_identity_id=CASE WHEN ordinal=1 THEN $3 ELSE $4 END,verified_at=now(),proof_provider_id=$5,proof_provider_revision=1 WHERE project_id=$1 AND intent_id=$2")
            .bind(project).bind(merge).bind(identity).bind(other_identity).bind(provider).execute(pool).await.unwrap();
        mark_hosted_ready(pool, project, merge).await;
        control(
            app,
            Method::POST,
            &format!("{collection}/{merge}/confirm"),
            Value::Null,
            200,
        )
        .await;
        let tombstone = control(
            app,
            Method::GET,
            &format!("{base}/users/{other}"),
            Value::Null,
            200,
        )
        .await;
        assert_eq!(tombstone["status"], "merged");
        assert_eq!(tombstone["merged_into_user_id"], user.to_string());
    }
    async fn seed_primary_projection(
        pool: &PgPool,
        email: &EmailData,
        project: uuid::Uuid,
        user: uuid::Uuid,
        identity: uuid::Uuid,
    ) -> (uuid::Uuid, Vec<u8>) {
        let application: uuid::Uuid = sqlx::query_scalar(
            "SELECT id FROM applications WHERE project_id=$1 ORDER BY id LIMIT 1",
        )
        .bind(project)
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query("UPDATE applications SET projection_fields=ARRAY['verified_email'] WHERE project_id=$1 AND id=$2")
            .bind(project).bind(application).execute(pool).await.unwrap();
        let address = b"primary@example.com";
        let sealed = email
            .0
            .seal(
                b"identity-email",
                &[project.as_bytes(), identity.as_bytes()],
                address,
            )
            .unwrap();
        sqlx::query(
            "UPDATE user_identities SET verified_email_envelope=$3 WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(identity)
        .bind(sealed)
        .execute(pool)
        .await
        .unwrap();
        let sealed = email
            .0
            .seal(
                b"binding-email",
                &[project.as_bytes(), application.as_bytes(), user.as_bytes()],
                address,
            )
            .unwrap();
        sqlx::query("INSERT INTO application_user_bindings(project_id,application_id,user_id,verified_email_envelope) VALUES($1,$2,$3,$4)")
            .bind(project).bind(application).bind(user).bind(&sealed).execute(pool).await.unwrap();
        (application, sealed)
    }

    async fn mark_hosted_ready(pool: &PgPool, project: uuid::Uuid, intent: uuid::Uuid) {
        sqlx::query(
            "UPDATE identity_mutation_intents SET ready_at=now() WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(intent)
        .execute(pool)
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod web_tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn console_handles_only_its_documents_and_exact_immutable_assets() {
        let router = console(&Url::parse("https://control.example/").unwrap());
        let request = |method, path: &str, accept_encoding: &'static str| {
            router.clone().oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::ACCEPT_ENCODING, accept_encoding)
                    .body(Body::empty())
                    .unwrap(),
            )
        };
        for path in ["/", "/console"] {
            let response = request(Method::GET, path, "identity").await.unwrap();
            assert_eq!(response.status(), StatusCode::PERMANENT_REDIRECT);
            assert_eq!(response.headers()[header::LOCATION], "/console/");
        }
        let response = request(Method::GET, "/console/projects/safe-id", "gzip")
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let html = std::str::from_utf8(&bytes).unwrap();
        let entry = html
            .split_once("<script type=\"module\" src=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        assert!(entry.starts_with("/console/assets/control-"));
        let alias = entry.replacen("control-", "%63ontrol-", 1);
        assert_eq!(
            request(Method::GET, &alias, "identity")
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        let gzip = request(Method::GET, entry, "gzip").await.unwrap();
        assert_eq!(gzip.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(gzip.headers()[header::VARY], "accept-encoding");
        let head = request(Method::HEAD, entry, "identity").await.unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        assert!(head.headers().contains_key(header::CONTENT_LENGTH));
        assert!(to_bytes(head.into_body(), 1024).await.unwrap().is_empty());
        for path in [
            "/console/assets",
            "/console/assets/",
            "/console/assets/no.js",
            "/v1/system",
            "/health",
            "/ready",
            "/.well-known/owlauth",
            "/mcp",
            "/auth/",
        ] {
            assert_eq!(
                request(Method::GET, path, "identity")
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn browser_admission_is_api_scoped_and_does_not_require_client_headers() {
        let origin = "https://control.example";
        let router = super::super::shell(
            Router::new()
                .route(
                    "/v1/test",
                    get(|| async { StatusCode::OK }).post(|| async { StatusCode::OK }),
                )
                .route("/mcp", get(|| async { StatusCode::OK }))
                .layer(from_fn(move |request, next| {
                    api_browser_admission(origin, None, request, next)
                })),
            true,
            Duration::from_secs(1),
        );
        let request = |method, path: &str, headers: &[(&str, &str)]| {
            let mut request = Request::builder().method(method).uri(path);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            router.clone().oneshot(request.body(Body::empty()).unwrap())
        };
        let browser = [
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ];
        for (method, headers, expected) in [
            (Method::POST, vec![], StatusCode::OK),
            (Method::GET, browser.to_vec(), StatusCode::OK),
            (Method::POST, browser.to_vec(), StatusCode::FORBIDDEN),
            (
                Method::POST,
                [browser.as_slice(), &[("origin", origin)]].concat(),
                StatusCode::OK,
            ),
            (Method::GET, vec![("origin", "null")], StatusCode::FORBIDDEN),
            (
                Method::GET,
                vec![("origin", origin), ("origin", origin)],
                StatusCode::FORBIDDEN,
            ),
            (
                Method::GET,
                vec![("sec-fetch-site", "same-site")],
                StatusCode::FORBIDDEN,
            ),
            (
                Method::GET,
                vec![("sec-fetch-mode", "navigate")],
                StatusCode::FORBIDDEN,
            ),
            (
                Method::GET,
                vec![("sec-fetch-dest", "document")],
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = request(method, "/v1/test", &headers).await.unwrap();
            assert_eq!(response.status(), expected, "{headers:?}");
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
        }
        assert_eq!(
            request(Method::GET, "/mcp", &[("origin", "null")])
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }
}

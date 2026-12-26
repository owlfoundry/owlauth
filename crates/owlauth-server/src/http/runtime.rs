//! Runtime HTTP ownership; Auth's shared listeners combine this with the Server API router.
use axum::{Router, extract::State, routing::get};
use sqlx::PgPool;
use std::time::Duration;

#[derive(Clone)]
struct AuthReadiness {
    runtime: PgPool,
    server: PgPool,
}

async fn ready(State(state): State<AuthReadiness>) -> impl axum::response::IntoResponse {
    let result = tokio::try_join!(
        super::pool_ready(&state.runtime),
        super::pool_ready(&state.server)
    );
    if let Err(error) = &result {
        error.log();
    }
    super::readiness(result.is_ok())
}

use std::sync::Arc;

use axum::{
    Json,
    extract::{
        Extension, FromRequest, FromRequestParts, Path, Query, Request,
        rejection::{PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::post,
};
use owlauth_types::control::DrainMaintenance;
use owlauth_types::presentation::HostedPresentation;
use owlauth_types::runtime::{
    BrowserAction, BrowserLogoutPrepareRequest, EmailChallengeRequest, EmailProofMode,
    HandoffExchangeRequest, InteractionBootstrap, LastUsedKind, LastUsedMethod, LoginStartRequest,
    MagicConfirmRequest, NavigationResponse, OtpVerifyRequest, RefreshRequest,
    SelectProviderRequest,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::{
    config::DrainApiKey,
    db::{auth as db, sessions::unauthorized},
    error::{AppError, ErrorKind},
    service::{
        auth::{
            BootstrapPage, BrowserCookie, BrowserProof, CallbackPage, Completion,
            EmailBrowserProof, LoginEnded, PresentedEmail, ProviderCallback, Runtime, internal,
            invalid,
        },
        server_api::ServerService,
        sessions::SessionActivity,
    },
    telemetry::Metrics,
    web_assets::{self, Plane},
    web_manifest,
    workers::{DEFAULT_MAX_ITEMS, DrainService, ManualDrain},
};

const INTERACTION: &str = "owl_interaction";
const EMAIL_TRANSFER: &str = "owl_email_transfer";
const IDENTITY: &str = "owl_identity_proof";
const BROWSER: &str = "owl_browser";
const LOGOUT: &str = "owl_logout";
const LAST_USED_PATH: &str = "/auth/interactions";
const LAST_USED_MAX_AGE: i32 = 7_776_000;

#[derive(Clone)]
struct RuntimeState(Arc<Runtime>);

pub(crate) fn full_router(
    runtime: Runtime,
    server: ServerService,
    timeout: Duration,
    maintenance: Option<(DrainApiKey, DrainService)>,
) -> Router {
    let readiness = AuthReadiness {
        runtime: runtime.pool.clone(),
        server: server.pool.clone(),
    };
    let state = RuntimeState(Arc::new(runtime));
    let api = Router::new()
        .route("/config", get(config))
        .route("/login/start", post(start))
        .route("/handoff/exchange", post(exchange))
        .route("/sessions/refresh", post(refresh))
        .route("/sessions/renew", post(renew))
        .route("/users/me", get(current_user))
        .route("/sessions/logout", post(logout))
        .route("/browser-logout/prepare", post(prepare_logout))
        .route(
            "/browser-logout/{preparation}/confirm",
            post(confirm_logout),
        )
        .route(
            "/interactions/{interaction}/provider",
            post(select_provider),
        )
        .route(
            "/interactions/{interaction}/email/challenges",
            post(create_email),
        )
        .route("/interactions/{interaction}/email/otp/verify", post(otp))
        .route(
            "/interactions/{interaction}/email/magic/confirm",
            post(magic),
        )
        .route("/interactions/{interaction}/session/reuse", post(reuse))
        .route(
            "/identity-mutations/{intent}/slots/{slot}/provider",
            post(mutation_provider),
        )
        .route(
            "/identity-mutations/{intent}/slots/{slot}/email/challenges",
            post(mutation_email),
        )
        .route(
            "/identity-mutations/{intent}/slots/{slot}/email/otp/verify",
            post(mutation_otp),
        )
        .route(
            "/identity-mutations/{intent}/slots/{slot}/email/magic/confirm",
            post(mutation_magic),
        )
        .route(
            "/identity-mutations/{intent}/confirm",
            post(mutation_confirm),
        );
    let routes = Router::new()
        .nest("/v1/projects/{project}/auth", api)
        .layer(from_fn_with_state(state.clone(), cors))
        .route("/projects/{project}/.well-known/jwks.json", get(jwks))
        .route(
            "/projects/{project}/auth/callback/{provider}",
            get(callback),
        )
        .route("/auth/", get(idle))
        .route("/auth/interactions/{interaction}", get(bootstrap))
        .route("/auth/email/confirm/{challenge}", get(magic_page::<false>))
        .route("/auth/browser-logout/{preparation}", get(bootstrap_logout))
        .route("/auth/identity-mutations/{intent}", get(mutation_bootstrap))
        .route(
            "/auth/identity-mutations/email/confirm/{challenge}",
            get(magic_page::<true>),
        )
        .with_state(state);
    let health = Router::new()
        .route("/health", get(super::health))
        .route("/ready", get(ready))
        .with_state(readiness);
    let maintenance = maintenance.map_or_else(Router::new, |state| {
        Router::new()
            .route("/internal/maintenance/drain", post(maintenance_drain))
            .with_state(state)
    });
    super::shell(
        routes
            .merge(maintenance)
            .merge(web_assets::assets(Plane::Runtime))
            .merge(health)
            .merge(super::server::full_router(server)),
        false,
        timeout,
    )
}

async fn maintenance_drain(
    State((key, drain)): State<(DrainApiKey, DrainService)>,
    Extension(ctx): Extension<super::RequestContext>,
    request: Request,
) -> Response {
    let result = async {
        if !super::server::authorization(request.headers())
            .is_some_and(|header| key.matches(super::server::credential(header)))
        {
            return Err(unauthorized());
        }
        let input: DrainMaintenance =
            super::server::decode(super::server::read_json(request).await?)?;
        drain
            .drain_once(
                input.max_items.unwrap_or(DEFAULT_MAX_ITEMS),
                ManualDrain::Auth,
            )
            .await
            .map(Json)
    }
    .await;
    result.map_or_else(
        |error| super::error::response(&error, ctx.plane, &ctx.id),
        IntoResponse::into_response,
    )
}

struct Meta {
    method: Method,
    headers: HeaderMap,
    request_id: String,
    metrics: Metrics,
}

impl<S: Send + Sync> FromRequestParts<S> for Meta {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        let context = parts.extensions.get::<super::RequestContext>();
        std::future::ready(Ok(Self {
            method: parts.method.clone(),
            headers: parts.headers.clone(),
            request_id: context.map_or_else(String::new, |context| context.id.clone()),
            metrics: context.map_or_else(Metrics::default, |context| context.metrics.clone()),
        }))
    }
}

impl Meta {
    fn event<T>(&self, flow: &'static str, result: &Result<T, AppError>) {
        self.metrics
            .auth_event(flow, result.as_ref().map(|_| ()).map_err(AppError::kind));
    }

    fn event_reply<T: IntoResponse>(
        &self,
        flow: &'static str,
        result: Result<T, AppError>,
    ) -> Response {
        self.event(flow, &result);
        self.reply(result)
    }

    fn reply<T: IntoResponse>(&self, result: Result<T, AppError>) -> Response {
        result.map_or_else(
            |error| super::error::response(&error, super::Plane::Runtime, &self.request_id),
            IntoResponse::into_response,
        )
    }

    fn origin(&self) -> Option<&str> {
        self.headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|header| header.to_str().ok())
            .flat_map(|line| line.split(';'))
            .filter_map(|part| part.trim().split_once('='))
            .find_map(|(key, value)| (key == name).then_some(value))
    }

    fn bearer(&self) -> Result<&str, AppError> {
        self.headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, value)| scheme.eq_ignore_ascii_case("Bearer") && !value.is_empty())
            .map(|(_, value)| value)
            .ok_or_else(unauthorized)
    }

    fn navigation(&self) -> Result<(), AppError> {
        if self.method != Method::GET {
            return Err(invalid("GET navigation required"));
        }
        for (name, expected) in [
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ] {
            if self
                .headers
                .get(name)
                .is_some_and(|header| header != expected)
            {
                return Err(invalid("top-level navigation required"));
            }
        }
        Ok(())
    }

    fn proof<'a>(
        &'a self,
        runtime: &Runtime,
        name: &str,
        csrf: &'a str,
    ) -> Result<BrowserProof<'a>, AppError> {
        self.require_same_origin(runtime)?;
        Ok(BrowserProof {
            cookie: self.cookie(name).ok_or_else(unauthorized)?,
            csrf,
        })
    }
    fn require_same_origin(&self, runtime: &Runtime) -> Result<(), AppError> {
        if self.origin() != Some(runtime.origin.origin().ascii_serialization().as_str())
            || self
                .headers
                .get("sec-fetch-site")
                .is_some_and(|site| site != "same-origin")
        {
            return Err(AppError::new(
                ErrorKind::Forbidden,
                "same-origin browser proof required",
            ));
        }
        Ok(())
    }
}

async fn cors(
    State(RuntimeState(runtime)): State<RuntimeState>,
    request: Request,
    next: Next,
) -> Response {
    let Some(header) = request.headers().get(header::ORIGIN).cloned() else {
        return next.run(request).await;
    };
    let meta = Meta {
        method: request.method().clone(),
        metrics: Metrics::default(),
        headers: request.headers().clone(),
        request_id: request
            .extensions()
            .get::<super::RequestContext>()
            .map_or_else(String::new, |context| context.id.clone()),
    };
    let Ok(origin) = header.to_str() else {
        return meta.reply::<Response>(Err(invalid("invalid request origin")));
    };
    let path = request.uri().path();
    let mut segments = path.split('/');
    let (Some("v1"), Some("projects"), Some(project), Some("auth")) = (
        segments.nth(1),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return next.run(request).await;
    };
    let own = origin == runtime.origin.origin().ascii_serialization();
    let browser_route = matches!(segments.next(), Some("interactions" | "identity-mutations"))
        || path.ends_with("/confirm");
    if !own {
        match db::allowed_origin(&runtime.pool, project, origin).await {
            Ok(true) if !browser_route => {}
            Ok(_) => {
                return meta.reply::<Response>(Err(AppError::new(
                    ErrorKind::Forbidden,
                    "origin not allowed",
                )));
            }
            Err(error) => return meta.reply::<Response>(Err(error)),
        }
    }
    let preflight = request.method() == Method::OPTIONS;
    let mut response = if preflight {
        if !request
            .headers()
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .is_some_and(|method| method == "GET" || method == "POST")
        {
            return meta.reply::<Response>(Err(invalid("invalid CORS method")));
        }
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, header);
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type"),
        );
    }
    response
}

fn secure_cookie(
    response: &mut Response,
    runtime: &Runtime,
    name: &str,
    value: &str,
    path: &str,
    max_age: i32,
) {
    let tls = if runtime.origin.scheme() == "https" {
        "; Secure"
    } else {
        ""
    };
    let value =
        format!("{name}={value}; Path={path}; HttpOnly; SameSite=Lax; Max-Age={max_age}{tls}");
    if let Ok(header) = HeaderValue::from_str(&value) {
        response.headers_mut().append(header::SET_COOKIE, header);
    }
}

fn last_used_cookie_name(project: &str) -> String {
    let digest = Sha256::digest(project.as_bytes());
    format!("owl_lu_{}", web_manifest::hex(&digest[..8]))
}

fn valid_hint_provider_key(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn encode_last_used(method: &LastUsedMethod) -> Option<String> {
    match (
        method.kind,
        method.provider_key.as_deref(),
        method.email_mode,
    ) {
        (LastUsedKind::Provider, Some(key), None) if valid_hint_provider_key(key) => {
            Some(format!("provider:{key}"))
        }
        (LastUsedKind::Email, None, Some(EmailProofMode::Otp)) => Some("email:otp".into()),
        (LastUsedKind::Email, None, Some(EmailProofMode::MagicLink)) => {
            Some("email:magic_link".into())
        }
        _ => None,
    }
}

fn project_last_used(value: &str, boot: &InteractionBootstrap) -> Option<LastUsedMethod> {
    let mode = match value {
        "email:otp" => EmailProofMode::Otp,
        "email:magic_link" => EmailProofMode::MagicLink,
        _ => {
            let key = value.strip_prefix("provider:")?;
            return (valid_hint_provider_key(key) && boot.providers.iter().any(|p| p.key == key))
                .then(|| LastUsedMethod::provider(key.into()));
        }
    };
    let enabled = &boot.email_proof_modes;
    if enabled.contains(&mode) {
        Some(LastUsedMethod::email(mode))
    } else {
        enabled.first().copied().map(LastUsedMethod::email)
    }
}

fn browser_cookies(
    response: &mut Response,
    runtime: &Runtime,
    project: &str,
    previous: &BrowserCookie,
    value: Option<&str>,
) {
    if matches!(previous, BrowserCookie::Retired) {
        secure_cookie(response, runtime, BROWSER, "", "/", 0);
    }
    for path in [
        "/auth".into(),
        format!("/v1/projects/{project}/auth"),
        format!("/projects/{project}/auth/callback"),
    ] {
        if matches!(previous, BrowserCookie::Retired) {
            secure_cookie(response, runtime, BROWSER, "", &path, 0);
        }
        if let Some(value) = value {
            secure_cookie(response, runtime, BROWSER, value, &path, 604_800);
        }
    }
}

struct RuntimeJson<T>(T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for RuntimeJson<T> {
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = request.into_parts();
        let Ok(meta) = Meta::from_request_parts(&mut parts, state).await;
        Json::<T>::from_request(Request::from_parts(parts, body), state)
            .await
            .map(|Json(input)| Self(input))
            .map_err(|rejection| {
                let mut response = meta.reply::<Response>(Err(invalid("invalid JSON body")));
                *response.status_mut() = rejection.status();
                response
            })
    }
}

fn hosted_headers(response: &mut Response) {
    web_assets::document_headers(response.headers_mut());
}

async fn idle(State(RuntimeState(runtime)): State<RuntimeState>) -> Response {
    web_assets::shell(Plane::Runtime, runtime.origin.path(), None)
}

fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|range| {
            let mut params = range.split(';');
            params
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/html"))
                && params.all(|param| {
                    let Some((name, value)) = param.split_once('=') else {
                        return true;
                    };
                    !name.trim().eq_ignore_ascii_case("q")
                        || value
                            .trim()
                            .parse::<f32>()
                            .is_ok_and(|q| q > 0.0 && q <= 1.0)
                })
        })
}

fn hosted_shell(
    runtime: &Runtime,
    flow: &str,
    dto: &impl Serialize,
    presentation: &HostedPresentation,
) -> Result<Response, AppError> {
    let data = serde_json::to_string(dto).map_err(internal)?;
    Ok(web_assets::shell(
        Plane::Runtime,
        runtime.origin.path(),
        Some((flow, &data, presentation)),
    ))
}

fn bootstrap_representation(
    runtime: &Runtime,
    meta: &Meta,
    flow: &str,
    dto: &impl Serialize,
    presentation: &HostedPresentation,
) -> Result<Response, AppError> {
    if accepts_html(&meta.headers) {
        hosted_shell(runtime, flow, dto, presentation)
    } else {
        Ok(Json(dto).into_response())
    }
}

fn hosted_reply(runtime: &Runtime, meta: &Meta, result: Result<Response, AppError>) -> Response {
    hosted_reply_with_presentation(runtime, meta, result, None)
}

fn hosted_reply_with_presentation(
    runtime: &Runtime,
    meta: &Meta,
    result: Result<Response, AppError>,
    presentation: Option<&HostedPresentation>,
) -> Response {
    let failed = result.is_err();
    let mut response = meta.reply(result);
    if failed && meta.method == Method::GET && accepts_html(&meta.headers) {
        let code = if response.status().is_server_error() {
            "unavailable"
        } else {
            "invalid"
        };
        let payload = presentation.map_or_else(
            || serde_json::json!({"code":code}),
            |presentation| serde_json::json!({"code":code,"presentation":presentation}),
        );
        // Keep the canonical status and headers, including WWW-Authenticate on 401.
        let (_, body) = web_assets::shell(
            Plane::Runtime,
            runtime.origin.path(),
            Some((
                "error",
                &payload.to_string(),
                presentation.unwrap_or(&HostedPresentation::default()),
            )),
        )
        .into_parts();
        *response.body_mut() = body;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
    }
    negotiated_headers(&mut response);
    response
}

fn login_ended(runtime: &Runtime, meta: &Meta, ended: &LoginEnded) -> Result<Response, AppError> {
    if !accepts_html(&meta.headers) {
        return Err(unauthorized());
    }
    hosted_shell(
        runtime,
        "error",
        &serde_json::json!({
            "code": "ended",
            "ui_locale": ended.ui_locale,
            "presentation": ended.presentation,
        }),
        &ended.presentation,
    )
}

fn negotiated_headers(response: &mut Response) {
    hosted_headers(response);
    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Accept"));
}

#[derive(Deserialize)]
struct AppQuery {
    application_id: String,
}

async fn config(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
    query: Result<Query<AppQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return meta.reply::<Response>(Err(invalid("invalid query")));
    };
    meta.reply(
        runtime
            .public_config(&project, &query.application_id, meta.origin())
            .await
            .map(Json),
    )
}

async fn jwks(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
) -> Response {
    meta.reply(runtime.jwks(&project).await.map(|keys| {
        (
            [
                (header::CACHE_CONTROL, "public, max-age=60"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            Json(keys),
        )
    }))
}

async fn start(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<LoginStartRequest>,
) -> Response {
    meta.event_reply(
        "login_start",
        runtime
            .start(&project, meta.origin(), input)
            .await
            .map(|started| (StatusCode::CREATED, Json(started))),
    )
}

fn is_prefetch(headers: &HeaderMap) -> bool {
    ["sec-purpose", "purpose"].into_iter().any(|name| {
        headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split([',', ';']))
            .any(|value| value.trim().eq_ignore_ascii_case("prefetch"))
    })
}

async fn bootstrap(
    State(RuntimeState(runtime)): State<RuntimeState>,
    handle: Result<Path<String>, PathRejection>,
    meta: Meta,
) -> Response {
    if is_prefetch(&meta.headers) {
        return hosted_reply(
            &runtime,
            &meta,
            Err(invalid("speculative navigation is unsupported")),
        );
    }
    let browser = runtime.browser_cookie(meta.cookie(BROWSER));
    let result = async {
        meta.navigation()?;
        let Path(handle) = handle.map_err(|_| invalid("invalid interaction path"))?;
        runtime
            .bootstrap(
                &handle,
                meta.cookie(INTERACTION),
                &browser,
                accepts_html(&meta.headers),
            )
            .await
    }
    .await;
    match result {
        Ok(boot) => {
            let id = boot.id;
            let project = &boot.project;
            let result = match boot.page {
                BootstrapPage::Interaction(mut dto) => {
                    dto.last_used_method = meta
                        .cookie(&last_used_cookie_name(project))
                        .and_then(|hint| project_last_used(hint, &dto));
                    bootstrap_representation(
                        &runtime,
                        &meta,
                        "interaction",
                        &dto,
                        &dto.presentation,
                    )
                }
                BootstrapPage::Redirect { url, unavailable } => {
                    meta.metrics.auth_event(
                        "provider_redirect",
                        if unavailable {
                            Err(ErrorKind::Unavailable)
                        } else {
                            Ok(())
                        },
                    );
                    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, url)]).into_response())
                }
                BootstrapPage::Expired(url) => {
                    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, url)]).into_response())
                }
                BootstrapPage::Ended(ended) => login_ended(&runtime, &meta, &ended),
            };
            let mut response = hosted_reply(&runtime, &meta, result);
            browser_cookies(&mut response, &runtime, project, &browser, None);
            if let Some(binding) = boot.binding {
                for (path, max_age) in [
                    ("/auth".into(), 1800),
                    (
                        format!("/v1/projects/{project}/auth/interactions/{id}"),
                        600,
                    ),
                    (format!("/projects/{project}/auth/callback"), 1800),
                ] {
                    secure_cookie(
                        &mut response,
                        &runtime,
                        INTERACTION,
                        &binding,
                        &path,
                        max_age,
                    );
                }
            }
            response
        }
        Err(error) => {
            let mut resp = hosted_reply(&runtime, &meta, Err(error));
            if matches!(browser, BrowserCookie::Retired) {
                secure_cookie(&mut resp, &runtime, BROWSER, "", "/auth", 0);
                secure_cookie(&mut resp, &runtime, BROWSER, "", "/", 0);
            }
            resp
        }
    }
}

async fn select_provider(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<SelectProviderRequest>,
) -> Response {
    meta.event_reply(
        "provider_redirect",
        async {
            let proof = meta.proof(&runtime, INTERACTION, &input.csrf)?;
            runtime
                .select_provider(&project, id, proof, &input.provider_key)
                .await
                .map(|url| Json(NavigationResponse { url }))
        }
        .await,
    )
}

async fn create_email(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<EmailChallengeRequest>,
) -> Response {
    meta.event_reply(
        "email_challenge_create",
        async {
            let proof = meta.proof(&runtime, INTERACTION, &input.csrf)?;
            runtime
                .create_email(&project, id, proof, &input)
                .await
                .map(|email| (StatusCode::ACCEPTED, Json(email)))
        }
        .await,
    )
}

async fn otp(
    State(state): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<OtpVerifyRequest>,
) -> Response {
    login_email(
        &state.0,
        (project, id),
        &meta,
        &input.csrf,
        &input.challenge_id,
        &input.code,
        "otp",
    )
    .await
}

async fn magic(
    State(state): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<MagicConfirmRequest>,
) -> Response {
    login_email(
        &state.0,
        (project, id),
        &meta,
        &input.csrf,
        &input.challenge_id,
        &input.transfer_token,
        "magic_link",
    )
    .await
}

async fn login_email(
    runtime: &Runtime,
    (project, id): (String, Uuid),
    meta: &Meta,
    csrf: &str,
    challenge: &str,
    value: &str,
    method: &'static str,
) -> Response {
    let browser = runtime.browser_cookie(meta.cookie(BROWSER));
    let result = async {
        meta.require_same_origin(runtime)?;
        let browser = EmailBrowserProof {
            interaction: meta.cookie(INTERACTION),
            transfer: meta.cookie(EMAIL_TRANSFER),
            csrf,
        };
        runtime
            .verify_email(
                &project,
                id,
                browser,
                PresentedEmail {
                    id: uuid(challenge)?,
                    method,
                    value,
                },
            )
            .await
    }
    .await;
    meta.event(email_flow(method), &result);
    completion(runtime, meta, &project, &browser, result, false)
}

fn email_flow(method: &str) -> &'static str {
    if method == "otp" {
        "email_otp_verify"
    } else {
        "email_magic_confirm"
    }
}

async fn reuse(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<BrowserAction>,
) -> Response {
    let browser = runtime.browser_cookie(meta.cookie(BROWSER));
    let result = async {
        let proof = meta.proof(&runtime, INTERACTION, &input.csrf)?;
        runtime.reuse(&project, id, proof, &browser).await
    }
    .await;
    meta.event("session_reuse", &result);
    completion(&runtime, &meta, &project, &browser, result, false)
}

#[derive(Deserialize)]
struct CallbackQuery {
    state: String,
    code: Option<String>,
    error: Option<String>,
}

async fn callback(
    State(RuntimeState(runtime)): State<RuntimeState>,
    path: Result<Path<(String, String)>, PathRejection>,
    meta: Meta,
    input: Result<Query<CallbackQuery>, QueryRejection>,
) -> Response {
    if is_prefetch(&meta.headers) {
        return hosted_reply(
            &runtime,
            &meta,
            Err(invalid("speculative navigation is unsupported")),
        );
    }
    let Ok(Path((project, provider))) = path else {
        let result = Err(invalid("invalid callback path"));
        meta.event("provider_callback", &result);
        return hosted_reply(&runtime, &meta, result);
    };
    let browser = runtime.browser_cookie(meta.cookie(BROWSER));
    let result = async {
        meta.navigation()?;
        let Query(input) = input.map_err(|_| invalid("invalid callback query"))?;
        let response = if let Some(error) = &input.error {
            ProviderCallback::Error(error)
        } else {
            ProviderCallback::Code(input.code.as_deref().ok_or_else(unauthorized)?)
        };
        runtime
            .callback(
                &project,
                &provider,
                &input.state,
                response,
                meta.cookie(INTERACTION),
                meta.cookie(IDENTITY),
            )
            .await
    }
    .await;
    match result {
        Ok(CallbackPage::Navigation(completed)) => {
            meta.metrics.auth_event(
                "provider_callback",
                completed.error_kind.map_or(Ok(()), Err),
            );
            completion(
                &runtime,
                &meta,
                &project,
                &browser,
                Ok(completed.completion),
                true,
            )
        }
        Ok(CallbackPage::Ended(ended)) => {
            meta.metrics
                .auth_event("provider_callback", Err(ErrorKind::Unauthorized));
            let result = login_ended(&runtime, &meta, &ended);
            let mut response = hosted_reply(&runtime, &meta, result);
            browser_cookies(&mut response, &runtime, &project, &browser, None);
            response
        }
        Err(error) => {
            meta.metrics
                .auth_event("provider_callback", Err(error.kind()));
            let presentation = if meta.method == Method::GET && accepts_html(&meta.headers) {
                runtime.active_presentation(&project).await.ok()
            } else {
                None
            };
            let mut response =
                hosted_reply_with_presentation(&runtime, &meta, Err(error), presentation.as_ref());
            browser_cookies(&mut response, &runtime, &project, &browser, None);
            response
        }
    }
}

fn completion(
    runtime: &Runtime,
    meta: &Meta,
    project: &str,
    browser: &BrowserCookie,
    result: Result<Completion, AppError>,
    redirect: bool,
) -> Response {
    let mut response = match result {
        Ok(completed) => {
            let mut response = if redirect {
                (StatusCode::SEE_OTHER, [(header::LOCATION, completed.url)]).into_response()
            } else {
                Json(NavigationResponse { url: completed.url }).into_response()
            };
            browser_cookies(
                &mut response,
                runtime,
                project,
                browser,
                completed.browser_cookie.as_deref(),
            );
            if let Some(value) = completed.last_used.as_ref().and_then(encode_last_used) {
                secure_cookie(
                    &mut response,
                    runtime,
                    &last_used_cookie_name(project),
                    &value,
                    LAST_USED_PATH,
                    LAST_USED_MAX_AGE,
                );
            }
            response
        }
        Err(error) => {
            let mut response = meta.reply::<Response>(Err(error));
            browser_cookies(&mut response, runtime, project, browser, None);
            response
        }
    };
    hosted_headers(&mut response);
    response
}

async fn exchange(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<HandoffExchangeRequest>,
) -> Response {
    meta.event_reply(
        "handoff_exchange",
        async {
            runtime
                .exchange(&project, input, meta.origin())
                .await
                .map(Json)
        }
        .await,
    )
}

async fn refresh(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<RefreshRequest>,
) -> Response {
    meta.event_reply(
        "token_refresh",
        runtime
            .rotate_session(&project, input, meta.origin(), SessionActivity::Refresh)
            .await
            .map(Json),
    )
}

async fn renew(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<RefreshRequest>,
) -> Response {
    meta.event_reply(
        "session_renewal",
        runtime
            .rotate_session(&project, input, meta.origin(), SessionActivity::Renew)
            .await
            .map(Json),
    )
}

async fn current_user(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
) -> Response {
    meta.event_reply(
        "current_user",
        async {
            runtime
                .current_user(&project, meta.bearer()?, meta.origin())
                .await
                .map(Json)
        }
        .await,
    )
}

async fn logout(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
) -> Response {
    meta.event_reply(
        "logout",
        async {
            runtime
                .logout(&project, meta.bearer()?, meta.origin())
                .await
                .map(|()| StatusCode::NO_CONTENT)
        }
        .await,
    )
}

async fn prepare_logout(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path(project): Path<String>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<BrowserLogoutPrepareRequest>,
) -> Response {
    meta.reply(
        async {
            runtime
                .prepare_browser_logout(&project, meta.bearer()?, &input, meta.origin())
                .await
                .map(|prep| (StatusCode::CREATED, Json(prep)))
        }
        .await,
    )
}

async fn bootstrap_logout(
    State(RuntimeState(runtime)): State<RuntimeState>,
    handle: Result<Path<String>, PathRejection>,
    meta: Meta,
) -> Response {
    let browser = runtime.browser_cookie(meta.cookie(BROWSER));
    let result = async {
        meta.navigation()?;
        let Path(handle) = handle.map_err(|_| invalid("invalid logout preparation path"))?;
        runtime
            .bootstrap_browser_logout(&handle, meta.cookie(LOGOUT), &browser)
            .await
    }
    .await;
    let mut response = hosted_reply(
        &runtime,
        &meta,
        result.and_then(|(dto, binding)| {
            let project = &dto.project_public_id;
            let mut response = bootstrap_representation(
                &runtime,
                &meta,
                "browser-logout",
                &dto,
                &dto.presentation,
            )?;
            if let Some(binding) = binding {
                secure_cookie(
                    &mut response,
                    &runtime,
                    LOGOUT,
                    &binding,
                    "/auth/browser-logout",
                    300,
                );
                secure_cookie(
                    &mut response,
                    &runtime,
                    LOGOUT,
                    &binding,
                    &format!("/v1/projects/{project}/auth/browser-logout"),
                    300,
                );
            }
            Ok(response)
        }),
    );
    if matches!(browser, BrowserCookie::Retired) {
        secure_cookie(&mut response, &runtime, BROWSER, "", "/auth", 0);
    }
    response
}

async fn confirm_logout(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<BrowserAction>,
) -> Response {
    let browser = runtime.browser_cookie(meta.cookie(BROWSER));
    let result = async {
        let proof = meta.proof(&runtime, LOGOUT, &input.csrf)?;
        runtime
            .confirm_browser_logout(&project, id, proof, &browser)
            .await
    }
    .await;
    let clear = result.is_ok();
    let mut response = meta.event_reply(
        "browser_logout",
        result.map(|url| Json(NavigationResponse { url })),
    );
    if clear || matches!(browser, BrowserCookie::Retired) {
        browser_cookies(
            &mut response,
            &runtime,
            &project,
            &BrowserCookie::Retired,
            None,
        );
    }
    response
}

async fn mutation_bootstrap(
    State(RuntimeState(runtime)): State<RuntimeState>,
    handle: Result<Path<String>, PathRejection>,
    meta: Meta,
) -> Response {
    let result = async {
        meta.navigation()?;
        let Path(handle) = handle.map_err(|_| invalid("invalid identity mutation path"))?;
        runtime
            .bootstrap_mutation(&handle, meta.cookie(IDENTITY))
            .await
    }
    .await;
    hosted_reply(
        &runtime,
        &meta,
        result.and_then(|(dto, binding)| {
            let mut response = bootstrap_representation(
                &runtime,
                &meta,
                "identity-mutation",
                &dto,
                &dto.presentation,
            )?;
            if let Some(binding) = binding {
                for path in ["/auth/identity-mutations", "/v1/projects", "/projects"] {
                    secure_cookie(&mut response, &runtime, IDENTITY, &binding, path, 600);
                }
            }
            Ok(response)
        }),
    )
}

async fn mutation_provider(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id), RouteId(slot))): Path<(String, RouteId, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<SelectProviderRequest>,
) -> Response {
    meta.event_reply(
        "provider_redirect",
        async {
            let proof = meta.proof(&runtime, IDENTITY, &input.csrf)?;
            runtime
                .select_mutation_provider(&project, id, slot, proof, &input.provider_key)
                .await
                .map(|url| Json(NavigationResponse { url }))
        }
        .await,
    )
}

async fn mutation_email(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id), RouteId(slot))): Path<(String, RouteId, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<EmailChallengeRequest>,
) -> Response {
    meta.event_reply(
        "email_challenge_create",
        async {
            let proof = meta.proof(&runtime, IDENTITY, &input.csrf)?;
            runtime
                .create_mutation_email(&project, id, slot, proof, &input)
                .await
                .map(|reply| (StatusCode::ACCEPTED, Json(reply)))
        }
        .await,
    )
}

async fn mutation_otp(
    State(state): State<RuntimeState>,
    Path((project, RouteId(id), RouteId(slot))): Path<(String, RouteId, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<OtpVerifyRequest>,
) -> Response {
    mutation_verify(
        &state.0,
        (project, id, slot),
        &meta,
        &input.csrf,
        &input.challenge_id,
        &input.code,
        "otp",
    )
    .await
}

async fn mutation_magic(
    State(state): State<RuntimeState>,
    Path((project, RouteId(id), RouteId(slot))): Path<(String, RouteId, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<MagicConfirmRequest>,
) -> Response {
    mutation_verify(
        &state.0,
        (project, id, slot),
        &meta,
        &input.csrf,
        &input.challenge_id,
        &input.transfer_token,
        "magic_link",
    )
    .await
}

async fn mutation_verify(
    runtime: &Runtime,
    (project, id, slot): (String, Uuid, Uuid),
    meta: &Meta,
    csrf: &str,
    challenge: &str,
    value: &str,
    method: &'static str,
) -> Response {
    meta.event_reply(
        email_flow(method),
        async {
            let proof = meta.proof(runtime, IDENTITY, csrf)?;
            runtime
                .verify_mutation_email(
                    &project,
                    id,
                    slot,
                    proof,
                    PresentedEmail {
                        id: uuid(challenge)?,
                        method,
                        value,
                    },
                )
                .await
                .map(Json)
        }
        .await,
    )
}

async fn mutation_confirm(
    State(RuntimeState(runtime)): State<RuntimeState>,
    Path((project, RouteId(id))): Path<(String, RouteId)>,
    meta: Meta,
    RuntimeJson(input): RuntimeJson<BrowserAction>,
) -> Response {
    meta.event_reply(
        "identity_mutation_confirm",
        async {
            let proof = meta.proof(&runtime, IDENTITY, &input.csrf)?;
            runtime
                .confirm_mutation(&project, id, proof)
                .await
                .map(Json)
        }
        .await,
    )
}

async fn magic_page<const MUTATION: bool>(
    State(RuntimeState(runtime)): State<RuntimeState>,
    challenge: Result<Path<RouteId>, PathRejection>,
    meta: Meta,
) -> Response {
    let result = async {
        meta.navigation()?;
        let Path(RouteId(challenge)) =
            challenge.map_err(|_| invalid("invalid challenge identifier"))?;
        let cookie = meta.cookie(if MUTATION { IDENTITY } else { INTERACTION });
        let (page, transfer) = runtime
            .magic_page(challenge, MUTATION, cookie, meta.cookie(EMAIL_TRANSFER))
            .await?;
        let flow = if MUTATION {
            "identity-mutation-magic"
        } else {
            "email-magic"
        };
        let mut response = hosted_shell(&runtime, flow, &page, &page.presentation)?;
        if let Some(transfer) = transfer {
            for path in [format!("/auth/email/confirm/{challenge}"), page.action] {
                secure_cookie(
                    &mut response,
                    &runtime,
                    EMAIL_TRANSFER,
                    &transfer,
                    &path,
                    300,
                );
            }
        }
        Ok::<_, AppError>(response)
    }
    .await;
    hosted_reply(&runtime, &meta, result)
}

fn uuid(value: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(value).map_err(|_| invalid("invalid identifier"))
}

#[derive(Deserialize)]
#[serde(try_from = "String")]
struct RouteId(Uuid);

impl TryFrom<String> for RouteId {
    type Error = uuid::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Uuid::parse_str(&value).map(Self)
    }
}

#[cfg(test)]
mod tests {
    mod provider_navigation;

    use super::*;
    use async_trait::async_trait;
    use axum::body::{Body, to_bytes};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use owlauth_key_provider::{
        ConfigurationSecretSealer, ContextVersion, DeploymentId, FieldPurpose, MaterialId,
        MaterialKind, OperationId, OwnerId, OwnerKind, ProjectId, ProtectionContext,
        ProtectionContextParts, ProviderFormatVersion, ProviderId, ProvisionSigningKeyRequest,
        Scope, SealSecretRequest, SecretPlaintext, SigningAlgorithm, SigningKeyProvisioner,
    };
    use owlauth_types::control::ProviderKind;
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicI64, Ordering};
    use time::{
        Duration as SessionDuration, OffsetDateTime, format_description::well_known::Rfc3339,
    };
    use tower::ServiceExt;
    use url::Url;

    use crate::{
        ProviderRegistrations,
        crypto::{SoftwareCustodyProvider, VersionedKeyRing},
        db::sessions::tests::{app, keys, pg},
        providers::{
            Clock, SystemClock, UpstreamAuthRequest, UpstreamIdentity, UpstreamProof,
            UpstreamProviderClient, egress::EgressPolicy,
        },
    };

    #[derive(Default)]
    struct ProofGate {
        entered: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    #[derive(Default)]
    struct Upstream(Option<Arc<ProofGate>>);

    #[async_trait]
    impl UpstreamProviderClient for Upstream {
        async fn preflight(
            &self,
            _: ProviderKind,
            _issuer: &Url,
            _: crate::providers::OidcOptions,
            _: &EgressPolicy,
        ) -> Result<owlauth_types::control::ProviderPreflightResult, AppError> {
            Ok(owlauth_types::control::ProviderPreflightResult {
                issuer: String::new(),
                allowed: true,
                oidc: None,
                diagnostics: Vec::new(),
            })
        }
        async fn authorization_url(
            &self,
            request: UpstreamAuthRequest,
            _: &EgressPolicy,
        ) -> Result<Url, AppError> {
            if request.client_id == "unavailable-client" {
                return Err(AppError::new(
                    ErrorKind::Unavailable,
                    "fixture discovery failed",
                ));
            }
            let mut url = Url::parse("https://upstream.example/authorize").unwrap();
            url.query_pairs_mut().append_pair("state", &request.state);
            Ok(url)
        }
        async fn verify(
            &self,
            proof: UpstreamProof,
            _: &EgressPolicy,
        ) -> Result<UpstreamIdentity, AppError> {
            assert_eq!(proof.client_secret.as_str(), "mock-secret");
            if let Some(gate) = &self.0 {
                gate.entered.notify_one();
                gate.resume.notified().await;
            }
            match proof.code.as_str() {
                "unavailable-code" => {
                    return Err(AppError::new(
                        ErrorKind::Unavailable,
                        "fixture upstream unavailable",
                    ));
                }
                "invalid-code" => return Err(unauthorized()),
                "mock-code" => (),
                code => panic!("unexpected fixture code: {code}"),
            }
            Ok(UpstreamIdentity {
                issuer: "https://github.com".into(),
                subject: "mock-account".into(),
                name: None,
                avatar_url: None,
                locale: None,
                verified_email: None,
                preserve_missing_profile: false,
            })
        }
    }

    fn runtime(pool: &PgPool, keys: VersionedKeyRing, custody: ProviderRegistrations) -> Router {
        runtime_with_clock(pool, keys, custody, Arc::new(SystemClock))
    }

    fn runtime_with_clock(
        pool: &PgPool,
        keys: VersionedKeyRing,
        custody: ProviderRegistrations,
        clock: Arc<dyn Clock>,
    ) -> Router {
        runtime_with_upstream(pool, keys, custody, clock, Upstream::default())
    }

    fn runtime_with_upstream(
        pool: &PgPool,
        keys: VersionedKeyRing,
        custody: ProviderRegistrations,
        clock: Arc<dyn Clock>,
        upstream: Upstream,
    ) -> Router {
        let origin = Url::parse("https://auth.example").unwrap();
        full_router(
            Runtime {
                pool: pool.clone(),
                wake: crate::workers::WorkerWake::default(),
                keys: keys.clone(),
                clock,
                upstream: Arc::new(upstream),
                custody: Arc::new(custody),
                deployment: DeploymentId::new("test").unwrap(),
                origin: origin.clone(),
            },
            ServerService {
                pool: pool.clone(),
                key_ring: keys.clone(),
                email: crate::service::server_api::EmailData(keys),
                auth_url: origin,
            },
            Duration::from_secs(5),
            None,
        )
    }

    async fn request(
        router: &Router,
        method: Method,
        uri: &str,
        cookie: Option<&str>,
        json: Option<Value>,
    ) -> Response {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(value) = cookie {
            req = req.header(header::COOKIE, value);
        }
        let body = if let Some(json) = json {
            req = req
                .header(header::ORIGIN, "https://auth.example")
                .header(header::CONTENT_TYPE, "application/json");
            Body::from(json.to_string())
        } else {
            Body::empty()
        };
        router
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn body(response: Response) -> Value {
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or_else(|error| {
            panic!("{status}: {error}: {}", String::from_utf8_lossy(&bytes))
        })
    }

    fn cookies(resp: &Response) -> impl Iterator<Item = &str> {
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap())
    }

    const TEST_HINT_COOKIE: &str = "owl_lu_08c9b09c4412e78c";

    fn assert_hint_cookie(response: &Response, value: &str) -> String {
        let pair = format!("{TEST_HINT_COOKIE}={value}");
        assert_eq!(
            cookies(response)
                .filter(|cookie| cookie.starts_with("owl_lu_"))
                .collect::<Vec<_>>(),
            [format!(
                "{pair}; Path=/auth/interactions; HttpOnly; SameSite=Lax; Max-Age=7776000; Secure"
            )]
        );
        pair
    }

    fn assert_no_hint_update(response: &Response) {
        assert!(cookies(response).all(|cookie| !cookie.starts_with("owl_lu_")));
    }

    async fn login_with_hint(router: &Router, cookie: &str) -> Value {
        let hosted = start_login(router).await;
        let reply = request(router, Method::GET, hosted.path(), Some(cookie), None).await;
        assert_eq!(reply.status(), StatusCode::OK);
        body(reply).await
    }

    async fn start_login(router: &Router) -> Url {
        start_project_login(router, "prj_test", "pk_test").await
    }

    async fn start_project_login(router: &Router, project: &str, key: &str) -> Url {
        let started = request(router, Method::POST, &format!("/v1/projects/{project}/auth/login/start"), None,
            Some(json!({"application_id":"app_test","publishable_key":key,"redirect_uri":"https://app.example/cb",
                "pkce_challenge":URL_SAFE_NO_PAD.encode(Sha256::digest("v".repeat(43))),"state":"state"}))).await;
        assert_eq!(started.status(), StatusCode::CREATED);
        Url::parse(body(started).await["hosted_url"].as_str().unwrap()).unwrap()
    }

    async fn start_and_bootstrap(router: &Router) -> (String, String, String) {
        let hosted = start_login(router).await;
        let stale = format!("{BROWSER}=99.{}", "A".repeat(43));
        let head = request(router, Method::HEAD, hosted.path(), Some(&stale), None).await;
        assert_eq!(head.status(), StatusCode::BAD_REQUEST);
        let boot = request(router, Method::GET, hosted.path(), Some(&stale), None).await;
        assert_eq!(boot.status(), StatusCode::OK);
        assert!(
            cookies(&boot)
                .any(|value| value.starts_with("owl_browser=;") && value.contains("Max-Age=0"))
        );
        let binding = cookies(&boot)
            .find(|value| value.starts_with("owl_interaction="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        assert_eq!(boot.headers()[header::VARY], "Accept");
        let dto = body(boot).await;
        assert_eq!(dto["session_reuse_available"], false);
        assert_eq!(dto["project_public_id"], "prj_test");
        assert_eq!(dto["project_name"], "Test");
        let html = document(router, hosted.path(), &binding).await;
        assert_eq!(html.headers()[header::VARY], "Accept");
        assert_eq!(parse_hosted_bootstrap(html, "interaction").await, dto);
        (
            format!(
                "/v1/projects/prj_test/auth/interactions/{}",
                dto["interaction_id"].as_str().unwrap()
            ),
            dto["csrf"].as_str().unwrap().into(),
            format!("{binding}; {stale}"),
        )
    }

    async fn add_github(pool: &PgPool, project: Uuid, app: Uuid) -> ProviderRegistrations {
        let provider = Uuid::new_v4();
        let id = ProviderId::new("software").unwrap();
        let software = Arc::new(SoftwareCustodyProvider::new(id.clone(), keys("custody", 1)));
        let context = ProtectionContext::new(ProtectionContextParts {
            version: ContextVersion::V1,
            deployment_id: DeploymentId::new("test").unwrap(),
            scope: Scope::Project(ProjectId::new(project.to_string()).unwrap()),
            material_id: MaterialId::new(provider.to_string()).unwrap(),
            material_kind: MaterialKind::ConfigurationSecret,
            owner_kind: OwnerKind::new("provider-configuration").unwrap(),
            owner_id: OwnerId::new(provider.to_string()).unwrap(),
            generation: 1,
            field_purpose: FieldPurpose::new("client-secret").unwrap(),
            provider_id: id.clone(),
            provider_format_version: ProviderFormatVersion::new(1).unwrap(),
        })
        .unwrap();
        let sealed = software
            .seal(SealSecretRequest {
                context,
                plaintext: SecretPlaintext::new(b"mock-secret").unwrap(),
            })
            .await
            .unwrap();
        sqlx::query("INSERT INTO provider_configurations(project_id,id,provider_key,kind,display_name,issuer,client_id,secret_envelope,
            secret_provider_id,secret_format_version) VALUES($1,$2,'github','github','GitHub','https://github.com','client',$3,'software',1)")
            .bind(project).bind(provider).bind(sealed.envelope.expose(<[u8]>::to_vec)).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO application_provider_assignments(project_id,application_id,provider_id) VALUES($1,$2,$3)")
            .bind(project).bind(app).bind(provider).execute(pool).await.unwrap();
        let mut registrations = ProviderRegistrations::new();
        registrations
            .register_secret_opener(id.clone(), software.clone())
            .unwrap();
        add_signer(pool, project, id, &software).await;
        registrations
            .register_runtime_signer(ProviderId::new("software").unwrap(), software)
            .unwrap();
        registrations
    }

    async fn add_signer(
        pool: &PgPool,
        project: Uuid,
        id: ProviderId,
        software: &SoftwareCustodyProvider,
    ) {
        let key_row = Uuid::new_v4();
        let context = ProtectionContext::new(ProtectionContextParts {
            version: ContextVersion::V1,
            deployment_id: DeploymentId::new("test").unwrap(),
            scope: Scope::Project(ProjectId::new(project.to_string()).unwrap()),
            material_id: MaterialId::new(key_row.to_string()).unwrap(),
            material_kind: MaterialKind::SigningKey,
            owner_kind: OwnerKind::new("project-signing-key").unwrap(),
            owner_id: OwnerId::new("test-key").unwrap(),
            generation: 1,
            field_purpose: FieldPurpose::new("signing-key").unwrap(),
            provider_id: id,
            provider_format_version: ProviderFormatVersion::new(1).unwrap(),
        })
        .unwrap();
        let result = software
            .provision(ProvisionSigningKeyRequest {
                operation_id: OperationId::new(key_row.to_string()).unwrap(),
                algorithm: SigningAlgorithm::Ed25519,
                context,
            })
            .await
            .unwrap();
        sqlx::query("INSERT INTO project_signing_keys(project_id,id,key_id,provider_id,provider_format_version,signing_handle,public_key,status)
            VALUES ($1,$2,'test-key','software',1,$3,$4,'active')").bind(project).bind(key_row).bind(result.handle.expose(<[u8]>::to_vec))
            .bind(result.public_key.as_bytes()).execute(pool).await.unwrap();
    }

    async fn exchange_and_refresh(router: &Router, destination: &str, pool: &PgPool) {
        let url = Url::parse(destination).unwrap();
        let (_, handoff) = url
            .query_pairs()
            .find(|(key, _)| key == "handoff_code")
            .unwrap();
        let before: i64 = sqlx::query_scalar("SELECT count(*) FROM application_user_bindings")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(before, 0);
        let base = "/v1/projects/prj_test/auth";
        let wrong = request(router,Method::POST,&format!("{base}/handoff/exchange"),None,
            Some(json!({"application_id":"app_test","handoff_code":handoff,"pkce_verifier":"w".repeat(43)}))).await;
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        let tokens = request(router,Method::POST,&format!("{base}/handoff/exchange"),None,
            Some(json!({"application_id":"app_test","handoff_code":handoff,"pkce_verifier":"v".repeat(43)}))).await;
        assert_eq!(tokens.status(), StatusCode::OK);
        let tokens = body(tokens).await;
        let current = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{base}/users/me"))
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(current.status(), StatusCode::OK);
        let current = body(current).await;
        assert_eq!(current["project_id"], "prj_test");
        assert_eq!(current["application_id"], "app_test");
        let next = request(
            router,
            Method::POST,
            &format!("{base}/sessions/refresh"),
            None,
            Some(json!({"application_id":"app_test","refresh_token":tokens["refresh_token"]})),
        )
        .await;
        assert_eq!(next.status(), StatusCode::OK);
        assert_ne!(body(next).await["refresh_token"], tokens["refresh_token"]);
    }

    struct SessionClock(AtomicI64);

    impl SessionClock {
        fn new() -> Arc<Self> {
            Arc::new(Self(AtomicI64::new(
                OffsetDateTime::now_utc().unix_timestamp(),
            )))
        }

        fn advance(&self, duration: SessionDuration) {
            self.0.fetch_add(duration.whole_seconds(), Ordering::SeqCst);
        }
    }

    impl Clock for SessionClock {
        fn now(&self) -> OffsetDateTime {
            OffsetDateTime::from_unix_timestamp(self.0.load(Ordering::SeqCst)).unwrap()
        }
    }

    const AUTH: &str = "/v1/projects/prj_test/auth";

    async fn login_grant(router: &Router) -> (Value, String) {
        let (interaction, csrf, cookies) = start_and_bootstrap(router).await;
        let launch = request(
            router,
            Method::POST,
            &format!("{interaction}/provider"),
            Some(&cookies),
            Some(json!({"provider_key":"github","csrf":csrf})),
        )
        .await;
        assert_eq!(launch.status(), StatusCode::OK);
        let url = Url::parse(body(launch).await["url"].as_str().unwrap()).unwrap();
        let state = url.query_pairs().find(|(key, _)| key == "state").unwrap().1;
        let callback = request(
            router,
            Method::GET,
            &format!("/projects/prj_test/auth/callback/github?state={state}&code=mock-code"),
            Some(&cookies),
            None,
        )
        .await;
        assert_eq!(callback.status(), StatusCode::SEE_OTHER);
        let browser_cookie = self::cookies(&callback)
            .find(|value| value.starts_with("owl_browser=1."))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let redirect = Url::parse(callback.headers()[header::LOCATION].to_str().unwrap()).unwrap();
        let code = redirect
            .query_pairs()
            .find(|(key, _)| key == "handoff_code")
            .unwrap()
            .1;
        let result = request(router, Method::POST, &format!("{AUTH}/handoff/exchange"), None,
            Some(json!({"application_id":"app_test","handoff_code":code,"pkce_verifier":"v".repeat(43)}))).await;
        assert_eq!(result.status(), StatusCode::OK);
        (body(result).await, browser_cookie)
    }

    async fn rotate(router: &Router, action: &str, grant: &Value, expected: StatusCode) -> Value {
        let result = request(
            router,
            Method::POST,
            &format!("{AUTH}/sessions/{action}"),
            None,
            Some(json!({"application_id":"app_test","refresh_token":grant["refresh_token"]})),
        )
        .await;
        assert_eq!(result.status(), expected);
        assert!(!result.headers().contains_key(header::SET_COOKIE));
        body(result).await
    }

    fn session_id(grant: &Value) -> Uuid {
        grant["refresh_token"]
            .as_str()
            .unwrap()
            .split('.')
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    fn session_expiry(grant: &Value) -> OffsetDateTime {
        OffsetDateTime::parse(grant["session_expires_at"].as_str().unwrap(), &Rfc3339).unwrap()
    }

    async fn authenticated(
        router: &Router,
        method: Method,
        path: &str,
        grant: &Value,
        input: Option<Value>,
    ) -> Response {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("{AUTH}{path}"))
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", grant["access_token"].as_str().unwrap()),
            );
        let payload = if let Some(input) = input {
            builder = builder
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ORIGIN, "https://app.example");
            Body::from(input.to_string())
        } else {
            Body::empty()
        };
        router
            .clone()
            .oneshot(builder.body(payload).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn renewal_cannot_revive_a_grant_that_expires_waiting_for_its_proof_lock() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        let custody = add_github(&pool, project, application).await;
        sqlx::query(
            "UPDATE applications SET session_idle_seconds=604800, session_unbounded=true
            WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(application)
        .execute(&pool)
        .await
        .unwrap();
        let clock = SessionClock::new();
        let router = runtime_with_clock(&pool, keys("runtime", 1), custody, clock.clone());
        let (grant, _) = login_grant(&router).await;
        let id = session_id(&grant);
        let deadline = session_expiry(&grant);
        clock.advance(SessionDuration::days(6));
        assert!(clock.now() < deadline);

        let mut lock = pool.begin().await.unwrap();
        let blocker: i32 = sqlx::query_scalar(
            "SELECT pg_backend_pid() FROM refresh_token_generations
            WHERE project_id=$1 AND session_id=$2 AND generation=1 FOR UPDATE",
        )
        .bind(project)
        .bind(id)
        .fetch_one(&mut *lock)
        .await
        .unwrap();
        let release_after_deadline = async {
            loop {
                let waiting: bool = sqlx::query_scalar("SELECT EXISTS (
                    SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid))
                )")
                    .bind(blocker).fetch_one(&pool).await.unwrap();
                if waiting {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            clock.advance(SessionDuration::days(1));
            assert_eq!(clock.now(), deadline);
            lock.rollback().await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                rotate(&router, "renew", &grant, StatusCode::UNAUTHORIZED),
                release_after_deadline
            );
        })
        .await
        .expect("renewal reached the locked proof before the clock advanced");

        let (expires, refresh_expires, generation, consumed): (_, _, i32, bool) = sqlx::query_as(
            "SELECT s.expires_at,s.refresh_expires_at,s.refresh_generation,g.consumed_at IS NOT NULL
            FROM application_sessions s JOIN refresh_token_generations g
            ON g.project_id=s.project_id AND g.session_id=s.id AND g.generation=1
            WHERE s.project_id=$1 AND s.id=$2",
        )
        .bind(project)
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (expires, refresh_expires, generation, consumed),
            (deadline, deadline, 1, false)
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "follow the same session through day 0, day 3 and day 8"
    )]
    async fn explicit_renewal_slides_with_activity_and_preserves_the_expired_browser_anchor() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        let custody = add_github(&pool, project, application).await;
        let clock = SessionClock::new();
        let start = clock.now();
        let router = runtime_with_clock(&pool, keys("runtime", 1), custody, clock.clone());

        let (fixed, _) = login_grant(&router).await;
        assert!(fixed.get("idle_renewal_available").is_none());
        sqlx::query("UPDATE applications SET session_policy_revision=2, session_idle_seconds=604800, session_unbounded=true
            WHERE project_id=$1 AND id=$2")
            .bind(project).bind(application).execute(&pool).await.unwrap();
        rotate(&router, "renew", &fixed, StatusCode::CONFLICT).await;
        let fixed_refresh = rotate(&router, "refresh", &fixed, StatusCode::OK).await;
        assert_eq!(session_expiry(&fixed_refresh), session_expiry(&fixed));
        assert!(fixed_refresh.get("idle_renewal_available").is_none());

        let (first, browser_cookie) = login_grant(&router).await;
        assert_eq!(first["idle_renewal_available"], true);
        assert_eq!(session_expiry(&first), start + SessionDuration::days(7));
        let original =
            body(authenticated(&router, Method::GET, "/users/me", &first, None).await).await;
        let id = session_id(&first);
        let (browser, user): (Uuid, Uuid) = sqlx::query_as("SELECT browser_session_id,user_id FROM application_sessions WHERE project_id=$1 AND id=$2")
            .bind(project).bind(id).fetch_one(&pool).await.unwrap();
        let expired_browser: OffsetDateTime = sqlx::query_scalar("UPDATE project_browser_sessions
            SET expires_at=now()-interval '2 days' WHERE project_id=$1 AND id=$2 RETURNING expires_at")
            .bind(project).bind(browser).fetch_one(&pool).await.unwrap();
        let hosted = start_login(&router).await;
        let bootstrap = request(
            &router,
            Method::GET,
            hosted.path(),
            Some(&browser_cookie),
            None,
        )
        .await;
        assert_eq!(body(bootstrap).await["session_reuse_available"], false);

        clock.advance(SessionDuration::days(3));
        let refresh = rotate(&router, "refresh", &first, StatusCode::OK).await;
        assert_eq!(session_expiry(&refresh), session_expiry(&first));
        let renewed = rotate(&router, "renew", &refresh, StatusCode::OK).await;
        assert_eq!(session_expiry(&renewed), start + SessionDuration::days(10));
        assert_eq!(session_id(&renewed), id);
        // Expiring old replay evidence must neither accept that proof nor remove the live anchor.
        sqlx::query(
            "UPDATE refresh_token_generations SET retain_until=now()-interval '1 second'
            WHERE project_id=$1 AND session_id=$2 AND generation=1",
        )
        .bind(project)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
        let report = crate::maintenance::prune(
            &pool,
            crate::maintenance::PruneOptions::default(),
            &Metrics::default(),
        )
        .await
        .unwrap();
        assert_eq!(report.refresh_token_generations, 1);
        assert_eq!(report.project_browser_sessions, 0);
        rotate(&router, "refresh", &first, StatusCode::UNAUTHORIZED).await;
        clock.advance(SessionDuration::days(5));
        let day_eight = rotate(&router, "renew", &renewed, StatusCode::OK).await;
        assert_eq!(
            session_expiry(&day_eight),
            start + SessionDuration::days(15)
        );
        let current = authenticated(&router, Method::GET, "/users/me", &day_eight, None).await;
        assert_eq!(current.status(), StatusCode::OK);
        assert_eq!(
            body(current).await["authenticated_at"],
            original["authenticated_at"]
        );
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            crate::db::server_api::active_session(&mut conn, project, id, user, "app_test")
                .await
                .unwrap(),
            Some(application)
        );
        drop(conn);
        let unchanged: OffsetDateTime = sqlx::query_scalar(
            "SELECT expires_at FROM project_browser_sessions WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(browser)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unchanged, expired_browser);
        let hosted_logout = authenticated(
            &router,
            Method::POST,
            "/browser-logout/prepare",
            &day_eight,
            Some(json!({"redirect_uri":"https://app.example/cb"})),
        )
        .await;
        assert_eq!(hosted_logout.status(), StatusCode::UNAUTHORIZED);
        let app_logout =
            authenticated(&router, Method::POST, "/sessions/logout", &day_eight, None).await;
        assert_eq!(app_logout.status(), StatusCode::NO_CONTENT);
        rotate(&router, "renew", &day_eight, StatusCode::UNAUTHORIZED).await;
    }

    #[tokio::test]
    async fn renewal_respects_absolute_and_idle_boundaries_and_retains_finite_replay_evidence() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        let custody = add_github(&pool, project, application).await;
        let clock = SessionClock::new();
        let start = clock.now();
        let router = runtime_with_clock(&pool, keys("runtime", 1), custody, clock.clone());
        sqlx::query("UPDATE applications SET session_idle_seconds=604800, session_max_seconds=864000 WHERE project_id=$1 AND id=$2")
            .bind(project).bind(application).execute(&pool).await.unwrap();
        let (first, _) = login_grant(&router).await;
        let (unattended, _) = login_grant(&router).await;
        let (replayable, _) = login_grant(&router).await;
        clock.advance(SessionDuration::days(4));
        let cap = rotate(&router, "renew", &first, StatusCode::OK).await;
        assert_eq!(session_expiry(&cap), start + SessionDuration::days(10));
        assert!(cap.get("idle_renewal_available").is_none());
        rotate(&router, "renew", &cap, StatusCode::CONFLICT).await;
        let next = rotate(&router, "renew", &replayable, StatusCode::OK).await;
        let retained: bool = sqlx::query_scalar(
            "SELECT retain_until=consumed_at+interval '24 hours' FROM refresh_token_generations
            WHERE project_id=$1 AND session_id=$2 AND generation=1",
        )
        .bind(project)
        .bind(session_id(&next))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(retained);
        rotate(&router, "refresh", &replayable, StatusCode::UNAUTHORIZED).await;
        rotate(&router, "renew", &next, StatusCode::UNAUTHORIZED).await;
        clock.advance(SessionDuration::days(3));
        rotate(&router, "renew", &unattended, StatusCode::UNAUTHORIZED).await;
        let refresh = rotate(&router, "refresh", &cap, StatusCode::OK).await;
        assert_eq!(session_expiry(&refresh), start + SessionDuration::days(10));
        clock.advance(SessionDuration::days(3));
        rotate(&router, "refresh", &refresh, StatusCode::UNAUTHORIZED).await;
    }

    #[tokio::test]
    async fn expired_browser_anchor_and_policy_remain_revocation_fences_in_both_auth_planes() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        let custody = add_github(&pool, project, application).await;
        let router = runtime(&pool, keys("runtime", 1), custody);
        let (fixed, _) = login_grant(&router).await;
        sqlx::query("UPDATE applications SET session_idle_seconds=604800, session_unbounded=true, session_policy_revision=2
            WHERE project_id=$1 AND id=$2").bind(project).bind(application).execute(&pool).await.unwrap();
        let (revoked, _) = login_grant(&router).await;
        let (edited, _) = login_grant(&router).await;
        let id = session_id(&revoked);
        let (anchor, user): (Uuid, Uuid) = sqlx::query_as("SELECT browser_session_id,user_id FROM application_sessions WHERE project_id=$1 AND id=$2")
            .bind(project).bind(id).fetch_one(&pool).await.unwrap();
        sqlx::query("UPDATE project_browser_sessions SET expires_at=now()-interval '1 second' WHERE project_id=$1 AND id=$2")
            .bind(project).bind(anchor).execute(&pool).await.unwrap();
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            crate::db::server_api::active_session(&mut conn, project, id, user, "app_test")
                .await
                .unwrap(),
            Some(application)
        );
        crate::db::control::revoke_session(&mut conn, project, user, anchor, true)
            .await
            .unwrap();
        for entry in [&revoked, &edited] {
            if entry == &edited {
                sqlx::query("UPDATE applications SET session_policy_revision=3 WHERE project_id=$1 AND id=$2")
                    .bind(project).bind(application).execute(&pool).await.unwrap();
            }
            let id = session_id(entry);
            assert!(
                crate::db::server_api::active_session(&mut conn, project, id, user, "app_test")
                    .await
                    .unwrap()
                    .is_none()
            );
            let runtime = authenticated(&router, Method::GET, "/users/me", entry, None).await;
            assert_eq!(runtime.status(), StatusCode::UNAUTHORIZED);
            rotate(&router, "renew", entry, StatusCode::UNAUTHORIZED).await;
        }
        rotate(&router, "refresh", &fixed, StatusCode::OK).await;
    }

    #[tokio::test]
    async fn provider_pin_requires_an_assigned_method_and_preserves_browser_proof() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, app) = app(&pool).await;
        let custody = add_github(&pool, project, app).await;
        let router = runtime(&pool, keys("runtime", 1), custody);
        let start = "/v1/projects/prj_test/auth/login/start";
        let mut input = json!({"application_id":"app_test","publishable_key":"pk_test","redirect_uri":"https://app.example/cb",
            "pkce_challenge":URL_SAFE_NO_PAD.encode(Sha256::digest("v".repeat(43))),"state":"state","ui_locale":"pt-PT","provider_key":"missing"});
        assert_eq!(
            request(&router, Method::POST, start, None, Some(input.clone()))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
        input["provider_key"] = json!("github");
        let started = request(&router, Method::POST, start, None, Some(input)).await;
        assert_eq!(started.status(), StatusCode::CREATED);
        let hosted = Url::parse(body(started).await["hosted_url"].as_str().unwrap()).unwrap();
        let boot = request(&router, Method::GET, hosted.path(), None, None).await;
        assert_eq!(boot.status(), StatusCode::OK);
        let cookie = first_cookie_pair(&boot);
        let dto = body(boot).await;
        assert_eq!(dto["ui_locale"], "pt-BR");
        assert_eq!(dto["selected_provider_key"], "github");
        assert_eq!(dto["session_reuse_available"], false);
        assert_eq!(dto["email_proof_modes"], json!([]));
        let memo: String =
            sqlx::query_scalar("SELECT client_state FROM auth_interactions WHERE project_id=$1")
                .bind(project)
                .fetch_one(&pool)
                .await
                .unwrap();
        // A reader predating the pin cannot decode this as an ordinary login memo.
        assert!(URL_SAFE_NO_PAD.decode(memo).is_err());
        let prefix = format!(
            "/v1/projects/prj_test/auth/interactions/{}",
            dto["interaction_id"].as_str().unwrap()
        );
        let path = format!("{prefix}/provider");
        let valid = json!({"provider_key":"github","csrf":dto["csrf"]});
        for (binding, action) in [
            (None, valid.clone()),
            (
                Some(cookie.as_str()),
                json!({"provider_key":"github","csrf":"invalid"}),
            ),
        ] {
            assert!(
                request(&router, Method::POST, &path, binding, Some(action))
                    .await
                    .status()
                    .is_client_error()
            );
        }
        let selected = request(
            &router,
            Method::POST,
            &path,
            Some(&cookie),
            Some(valid.clone()),
        )
        .await;
        assert_eq!(
            selected.status(),
            StatusCode::OK,
            "{}",
            body(selected).await
        );
        sqlx::query("UPDATE provider_configurations SET security_revision=security_revision+1 WHERE project_id=$1 AND provider_key='github'")
            .bind(project).execute(&pool).await.unwrap();
        assert!(
            request(&router, Method::POST, &path, Some(&cookie), Some(valid))
                .await
                .status()
                .is_client_error()
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "observe provider login, browser reuse, and later bootstraps"
    )]
    async fn provider_callback_sets_last_used_hint_and_retires_old_browser_cookie() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, app) = app(&pool).await;
        let custody = add_github(&pool, project, app).await;
        let router = runtime(&pool, keys("runtime", 2), custody);
        let (prefix, csrf, cookie) = start_and_bootstrap(&router).await;
        let selected = request(
            &router,
            Method::POST,
            &format!("{prefix}/provider"),
            Some(&cookie),
            Some(json!({"provider_key":"github","csrf":csrf})),
        )
        .await;
        assert_eq!(selected.status(), StatusCode::OK);
        let chosen = Url::parse(body(selected).await["url"].as_str().unwrap()).unwrap();
        let state = chosen
            .query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1;
        let callback_path =
            format!("/projects/prj_test/auth/callback/github?state={state}&code=mock-code");
        let head = request(&router, Method::HEAD, &callback_path, Some(&cookie), None).await;
        assert_eq!(head.status(), StatusCode::BAD_REQUEST);
        let mut other_user = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO project_users(project_id,id) VALUES($1,$2)")
            .bind(project)
            .bind(Uuid::new_v4())
            .execute(&mut *other_user)
            .await
            .unwrap();
        let callback = tokio::time::timeout(
            Duration::from_secs(2),
            request(&router, Method::GET, &callback_path, Some(&cookie), None),
        )
        .await
        .unwrap();
        other_user.rollback().await.unwrap();
        assert_eq!(callback.status(), StatusCode::SEE_OTHER);
        assert!(
            callback.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .starts_with("https://app.example/cb?handoff_code=")
        );
        assert!(
            cookies(&callback)
                .any(|value| value.starts_with("owl_browser=;") && value.contains("Max-Age=0"))
        );
        let browser = cookies(&callback)
            .find(|value| value.starts_with("owl_browser=2."))
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let hint = assert_hint_cookie(&callback, "provider:github");
        let hosted = start_login(&router).await;
        let boot = request(
            &router,
            Method::GET,
            hosted.path(),
            Some(&format!("{hint}; {browser}")),
            None,
        )
        .await;
        let binding = first_cookie_pair(&boot);
        let dto = body(boot).await;
        assert_eq!(
            dto["last_used_method"],
            json!({"kind":"provider","provider_key":"github"})
        );
        assert_eq!(dto["session_reuse_available"], true);
        let html = document(
            &router,
            hosted.path(),
            &format!("{hint}; {browser}; {binding}"),
        )
        .await;
        assert_eq!(parse_hosted_bootstrap(html, "interaction").await, dto);
        let reuse = request(
            &router,
            Method::POST,
            &format!(
                "/v1/projects/prj_test/auth/interactions/{}/session/reuse",
                dto["interaction_id"].as_str().unwrap()
            ),
            Some(&format!("{browser}; {binding}")),
            Some(json!({"csrf":dto["csrf"]})),
        )
        .await;
        assert_eq!(reuse.status(), StatusCode::OK);
        assert_no_hint_update(&reuse);
        exchange_and_refresh(
            &router,
            callback.headers()[header::LOCATION].to_str().unwrap(),
            &pool,
        )
        .await;
        for malformed in [
            "provider:",
            "provider:bad@key",
            "provider:elsewhere",
            "email:invalid",
        ] {
            let dto = login_with_hint(&router, &format!("{TEST_HINT_COOKIE}={malformed}")).await;
            assert!(dto.get("last_used_method").is_none(), "{malformed}");
        }
        sqlx::query("UPDATE provider_configurations SET status='disabled' WHERE project_id=$1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            login_with_hint(&router, &hint)
                .await
                .get("last_used_method")
                .is_none()
        );
        sqlx::query("UPDATE provider_configurations SET status='active' WHERE project_id=$1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM application_provider_assignments WHERE project_id=$1 AND application_id=$2")
            .bind(project).bind(app).execute(&pool).await.unwrap();
        assert!(
            login_with_hint(&router, &hint)
                .await
                .get("last_used_method")
                .is_none()
        );
    }

    #[tokio::test]
    async fn compromised_smtp_invalidates_email_proof_already_in_flight() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, _) = app(&pool).await;
        let relay = Uuid::new_v4();
        sqlx::query("INSERT INTO smtp_configurations(id,project_id,name,host,port,tls_mode,sender_address,status)
            VALUES($1,$2,'Test','smtp.example',465,'implicit_tls','test@example.com','active')")
            .bind(relay).bind(project).execute(&pool).await.unwrap();
        let keys = keys("runtime", 2);
        let router = runtime(&pool, keys.clone(), ProviderRegistrations::new());
        let (prefix, csrf, cookie) = start_and_bootstrap(&router).await;
        let proof = issue_otp(&router, &pool, &keys, project, &prefix, &csrf, &cookie).await;
        sqlx::query("UPDATE smtp_configurations SET status='compromised',security_revision=security_revision+1 WHERE id=$1")
            .bind(relay).execute(&pool).await.unwrap();
        let verify = request(
            &router,
            Method::POST,
            &format!("{prefix}/email/otp/verify"),
            Some(&cookie),
            Some(proof),
        )
        .await;
        assert_eq!(verify.status(), StatusCode::UNAUTHORIZED);
        assert_no_hint_update(&verify);
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM project_users WHERE project_id=$1")
                .bind(project)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0);
    }

    async fn issue_otp(
        router: &Router,
        pool: &PgPool,
        keys: &VersionedKeyRing,
        project: Uuid,
        prefix: &str,
        csrf: &str,
        cookie: &str,
    ) -> Value {
        let sent = request(
            router,
            Method::POST,
            &format!("{prefix}/email/challenges"),
            Some(cookie),
            Some(json!({"email":"User@Example.COM","method":"otp","csrf":csrf})),
        )
        .await;
        assert_eq!(sent.status(), StatusCode::ACCEPTED);
        let dto = body(sent).await;
        let (job,envelope): (Uuid,Vec<u8>) = sqlx::query_as("SELECT id,payload_envelope FROM mail_jobs WHERE project_id=$1 AND smtp_security_revision=1")
            .bind(project).fetch_one(pool).await.unwrap();
        let bytes = keys
            .open(
                b"mail-job-payload",
                &[project.as_bytes(), job.as_bytes()],
                &envelope,
            )
            .unwrap();
        let message: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(message["recipient"], "user@example.com");
        let code = message["text_body"]
            .as_str()
            .unwrap()
            .split_ascii_whitespace()
            .find(|part| {
                part.trim_end_matches('.').len() == 6
                    && part
                        .trim_end_matches('.')
                        .bytes()
                        .all(|c| c.is_ascii_digit())
            })
            .unwrap()
            .trim_end_matches('.');
        json!({"challenge_id":dto["challenge_id"],"code":code,"csrf":csrf})
    }

    #[tokio::test]
    async fn otp_login_hint_is_project_scoped() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, _) = app(&pool).await;
        sqlx::query("INSERT INTO smtp_configurations(id,project_id,name,host,port,tls_mode,sender_address,status)
            VALUES($1,$2,'Test','smtp.example',465,'implicit_tls','test@example.com','active')")
            .bind(Uuid::new_v4()).bind(project).execute(&pool).await.unwrap();
        let keys = keys("runtime", 1);
        let router = runtime(&pool, keys.clone(), ProviderRegistrations::new());
        let (prefix, csrf, cookie) = start_and_bootstrap(&router).await;
        let proof = issue_otp(&router, &pool, &keys, project, &prefix, &csrf, &cookie).await;
        let done = request(
            &router,
            Method::POST,
            &format!("{prefix}/email/otp/verify"),
            Some(&cookie),
            Some(proof),
        )
        .await;
        assert_eq!(done.status(), StatusCode::OK, "{}", body(done).await);
        let hint = assert_hint_cookie(&done, "email:otp");
        let expected = json!({"kind":"email","email_mode":"otp"});
        assert_eq!(
            login_with_hint(&router, &hint).await["last_used_method"],
            expected
        );

        let (other, other_app) = (Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO projects(id,public_id,name,email_enabled) VALUES($1,'prj_other','Other',true)")
            .bind(other).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO applications(project_id,id,public_id,name,allowed_origins,redirect_uris,email_enabled)
            VALUES($1,$2,'app_test','Other',ARRAY['https://app.example'],ARRAY['https://app.example/cb'],true)")
            .bind(other).bind(other_app).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO application_publishable_keys(project_id,application_id,public_key) VALUES($1,$2,'pk_other')")
            .bind(other).bind(other_app).execute(&pool).await.unwrap();
        let hosted = start_project_login(&router, "prj_other", "pk_other").await;
        let boot = request(&router, Method::GET, hosted.path(), Some(&hint), None).await;
        assert_eq!(boot.status(), StatusCode::OK);
        let bound = first_cookie_pair(&boot);
        let dto = body(boot).await;
        assert_eq!(dto["email_proof_modes"], json!(["otp"]));
        assert!(dto.get("last_used_method").is_none());
        let own_hint = format!("{bound}; {}=email:otp", last_used_cookie_name("prj_other"));
        let boot = request(&router, Method::GET, hosted.path(), Some(&own_hint), None).await;
        assert_eq!(body(boot).await["last_used_method"], expected);
    }

    async fn mailed_magic_link(pool: &PgPool, keys: &VersionedKeyRing, project: Uuid) -> Url {
        let (job, envelope): (Uuid, Vec<u8>) =
            sqlx::query_as("SELECT id,payload_envelope FROM mail_jobs WHERE project_id=$1")
                .bind(project)
                .fetch_one(pool)
                .await
                .unwrap();
        let bytes = keys
            .open(
                b"mail-job-payload",
                &[project.as_bytes(), job.as_bytes()],
                &envelope,
            )
            .unwrap();
        let message: Value = serde_json::from_slice(&bytes).unwrap();
        let link = message["text_body"]
            .as_str()
            .unwrap()
            .split_ascii_whitespace()
            .find(|word| word.starts_with("https://auth.example/auth/email/confirm/"))
            .unwrap();
        Url::parse(link).unwrap()
    }

    async fn document(router: &Router, path: &str, cookie: &str) -> Response {
        router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header(header::ACCEPT, "application/xhtml+xml, text/html; q=0.9")
                    .header(header::COOKIE, cookie)
                    .header("sec-fetch-mode", "navigate")
                    .header("sec-fetch-dest", "document")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[test]
    fn accepts_explicit_nonzero_html_not_wildcard_or_disabled_html() {
        for (accept, expected) in [
            ("*/*", false),
            ("application/json", false),
            ("application/json, text/html;q=0", false),
            ("TEXT/HTML;q=0.9, */*", true),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT, accept.parse().unwrap());
            assert_eq!(accepts_html(&headers), expected);
        }
    }

    fn assert_hosted_error_headers(response: &Response, status: StatusCode) {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::VARY], "Accept");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        assert!(!response.headers().contains_key(header::LOCATION));
        if status == StatusCode::UNAUTHORIZED {
            assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        }
    }

    async fn assert_runtime_error(
        response: Response,
        status: StatusCode,
        code: &str,
        message: &str,
    ) {
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
        let id = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(Uuid::parse_str(&id).is_ok());
        assert_eq!(
            body(response).await,
            json!({"code":code,"message":message,"request_id":id})
        );
    }

    #[tokio::test]
    async fn hosted_get_errors_negotiate_without_leaking_callback_input() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        pool.close().await;
        let capture = crate::telemetry::tests::Capture::start().await;
        let router = runtime(&pool, keys("runtime", 1), ProviderRegistrations::new())
            .layer(Extension(capture.metrics()));
        let retired = format!("{BROWSER}=99.{}", "A".repeat(43));
        for (path, status) in [
            ("/auth/interactions/invalid", StatusCode::UNAUTHORIZED),
            ("/auth/interactions/%FF", StatusCode::BAD_REQUEST),
            ("/auth/browser-logout/%FF", StatusCode::BAD_REQUEST),
            ("/auth/identity-mutations/%FF", StatusCode::BAD_REQUEST),
            (
                "/projects/prj_test/auth/callback/%FF",
                StatusCode::BAD_REQUEST,
            ),
            ("/auth/browser-logout/invalid", StatusCode::UNAUTHORIZED),
            ("/auth/identity-mutations/invalid", StatusCode::UNAUTHORIZED),
            ("/auth/email/confirm/invalid", StatusCode::BAD_REQUEST),
            (
                "/auth/identity-mutations/email/confirm/invalid",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/projects/prj_test/auth/callback/github?code=private-upstream",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/projects/prj_test/auth/callback/github?state=bad&code=private-upstream",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/projects/prj_test/auth/callback/github?state=bad&error=private-upstream",
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let html = document(&router, path, &retired).await;
            let json = request(&router, Method::GET, path, Some(&retired), None).await;
            for response in [&html, &json] {
                assert_hosted_error_headers(response, status);
                if path.starts_with("/projects/prj_test/auth/callback/github?") {
                    for suffix in [
                        "/",
                        "/auth",
                        "/v1/projects/prj_test/auth",
                        "/projects/prj_test/auth/callback",
                    ] {
                        assert!(
                            cookies(response).any(|value| value.starts_with("owl_browser=;")
                                && value.contains(&format!("Path={suffix};"))
                                && value.contains("Max-Age=0"))
                        );
                    }
                }
            }
            assert_eq!(
                parse_hosted_meta(html, "error").await,
                json!({"code":"invalid"})
            );
            let (code, message) = if status == StatusCode::UNAUTHORIZED {
                ("unauthorized", "Invalid or missing credentials")
            } else {
                ("invalid_request", "Invalid request")
            };
            assert_runtime_error(json, status, code, message).await;
        }
        assert_callback_metrics(&capture.finish().await);
    }

    fn assert_callback_metrics(snapshot: &crate::telemetry::tests::Snapshot) {
        let route = "/projects/{project}/auth/callback/{provider}";
        assert_eq!(
            snapshot.value(
                "owlauth_http_requests_total",
                &[
                    ("plane", "runtime"),
                    ("route", route),
                    ("method", "GET"),
                    ("status_class", "4xx")
                ]
            ),
            Some(8.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_http_request_duration_seconds_count",
                &[("plane", "runtime"), ("route_group", "auth_callback")]
            ),
            Some(8.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_auth_events_total",
                &[("flow", "provider_callback"), ("outcome", "invalid")]
            ),
            Some(4.0)
        );
        assert_eq!(
            snapshot.value(
                "owlauth_auth_events_total",
                &[("flow", "provider_callback"), ("outcome", "unauthorized")]
            ),
            Some(4.0)
        );
        assert!(!snapshot.has_label_fragment("private-upstream"));
        assert!(!snapshot.has_label_fragment("prj_test"));
    }

    #[tokio::test]
    async fn hosted_login_errors_cover_expired_interaction_and_disabled_project() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, _) = app(&pool).await;
        let router = runtime(&pool, keys("runtime", 1), ProviderRegistrations::new());
        let expired = start_login(&router).await;
        sqlx::query("UPDATE auth_interactions SET expires_at=now() WHERE project_id=$1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
        let response = document(&router, expired.path(), "").await;
        assert_hosted_error_headers(&response, StatusCode::UNAUTHORIZED);
        assert_eq!(
            parse_hosted_meta(response, "error").await,
            json!({"code":"invalid"})
        );

        let disabled = start_login(&router).await;
        sqlx::query("UPDATE projects SET status='disabled' WHERE id=$1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
        let response = document(&router, disabled.path(), "").await;
        assert_hosted_error_headers(&response, StatusCode::UNAUTHORIZED);
        assert_eq!(
            parse_hosted_meta(response, "error").await,
            json!({"code":"invalid"})
        );
    }

    #[tokio::test]
    async fn runtime_extractors_use_the_error_envelope() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        let router = runtime(&pool, keys("runtime", 1), ProviderRegistrations::new());
        for (raw, status) in [
            ("{", StatusCode::BAD_REQUEST),
            ("{}", StatusCode::UNPROCESSABLE_ENTITY),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/v1/projects/prj_test/auth/login/start")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::ACCEPT, "text/html")
                        .body(Body::from(raw))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_runtime_error(response, status, "invalid_request", "Invalid request").await;
        }
        let response = request(
            &router,
            Method::GET,
            "/v1/projects/prj_test/auth/config",
            None,
            None,
        )
        .await;
        assert_runtime_error(
            response,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Invalid request",
        )
        .await;
    }

    async fn parse_hosted_bootstrap(response: Response, flow: &str) -> Value {
        assert_eq!(response.status(), StatusCode::OK);
        parse_hosted_meta(response, flow).await
    }

    async fn parse_hosted_meta(response: Response, flow: &str) -> Value {
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self';") && !csp.contains("nonce-"));
        let html = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let html = std::str::from_utf8(&html).unwrap();
        assert!(html.contains(&format!("name=\"owlauth-runtime-flow\" content=\"{flow}\"")));
        let raw = html
            .split_once("<meta name=\"owlauth-runtime-bootstrap\" content=\"")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0;
        serde_json::from_str(
            &raw.replace("&quot;", "\"")
                .replace("&#39;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&"),
        )
        .unwrap()
    }

    fn first_cookie_pair(response: &Response) -> String {
        cookies(response)
            .next()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "observe the complete magic-link transfer lifecycle"
    )]
    async fn login_magic_link_transfers_without_interaction_cookie_and_cannot_replay() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        sqlx::query("INSERT INTO smtp_configurations(id,project_id,name,host,port,tls_mode,sender_address,status)
            VALUES($1,$2,'Test','smtp.example',465,'implicit_tls','test@example.com','active')")
            .bind(Uuid::new_v4()).bind(project).execute(&pool).await.unwrap();
        let keys = keys("runtime", 1);
        let router = runtime(
            &pool,
            keys.clone(),
            add_github(&pool, project, application).await,
        );
        let (prefix, csrf, interaction_cookie) = start_and_bootstrap(&router).await;
        let sent = request(
            &router,
            Method::POST,
            &format!("{prefix}/email/challenges"),
            Some(&interaction_cookie),
            Some(json!({"email":"transfer@example.com","method":"magic_link","csrf":csrf,"lang":"ar-SA"})),
        )
        .await;
        assert_eq!(sent.status(), StatusCode::ACCEPTED, "{}", body(sent).await);
        let challenge = body(sent).await["challenge_id"].clone();
        let link = mailed_magic_link(&pool, &keys, project).await;
        assert_eq!(link.query(), Some("lang=ar"));
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT lang FROM email_challenges WHERE project_id=$1"
            )
            .bind(project)
            .fetch_one(&pool)
            .await
            .unwrap(),
            "ar"
        );
        let action = format!("{prefix}/email/magic/confirm");

        // A link scanner pre-fetching the URL without executing JS must not lock out the recipient.
        let scanner_get = request(&router, Method::GET, link.path(), None, None).await;
        assert_eq!(scanner_get.status(), StatusCode::OK);
        let scanner_cookie = first_cookie_pair(&scanner_get);

        let get = request(&router, Method::GET, link.path(), None, None).await;
        assert_eq!(get.status(), StatusCode::OK);
        assert!(
            get.headers()[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("script-src 'self';")
        );
        let transfer_cookies: Vec<_> = cookies(&get).collect();
        assert_eq!(transfer_cookies.len(), 2);
        for path in [link.path(), action.as_str()] {
            assert!(transfer_cookies.iter().any(|cookie| {
                cookie.starts_with("owl_email_transfer=")
                    && cookie.contains(&format!("Path={path};"))
                    && cookie.contains("HttpOnly")
                    && cookie.contains("SameSite=Lax")
            }));
        }
        let transfer = first_cookie_pair(&get);
        let page = parse_hosted_bootstrap(get, "email-magic").await;
        assert_eq!(page["project_public_id"], "prj_test");
        assert_eq!(page["project_name"], "Test");
        assert_eq!(page["ui_locale"], "ar");
        assert_eq!(page["mutation"], false);
        assert_eq!(page["action"], action);
        let old = format!("owl_interaction={}; {transfer}", "Z".repeat(43));
        let reload = request(&router, Method::GET, link.path(), Some(&old), None).await;
        assert_eq!(reload.status(), StatusCode::OK);
        assert_eq!(cookies(&reload).count(), 0);

        let proof = json!({"challenge_id":challenge,"csrf":page["csrf"],"transfer_token":link.fragment().unwrap()});
        for bad_cookie in [None, Some(scanner_cookie.as_str())] {
            let rejected = request(
                &router,
                Method::POST,
                &action,
                bad_cookie,
                Some(proof.clone()),
            )
            .await;
            assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
        }
        let done = request(
            &router,
            Method::POST,
            &action,
            Some(&transfer),
            Some(proof.clone()),
        )
        .await;
        assert_eq!(done.status(), StatusCode::OK, "{}", body(done).await);
        assert!(cookies(&done).all(|cookie| !cookie.starts_with("owl_interaction=")));
        let browser = first_cookie_pair(&done);
        let hint = assert_hint_cookie(&done, "email:magic_link");
        let expected = json!({"kind":"email","email_mode":"magic_link"});
        assert_eq!(
            login_with_hint(&router, &hint).await["last_used_method"],
            expected
        );
        let replay = document(&router, link.path(), &transfer).await;
        assert_hosted_error_headers(&replay, StatusCode::UNAUTHORIZED);
        assert_eq!(
            parse_hosted_meta(replay, "error").await,
            json!({"code":"invalid"})
        );
        let next = Url::parse(body(done).await["url"].as_str().unwrap()).unwrap();
        let handoff = next
            .query_pairs()
            .find(|(name, _)| name == "handoff_code")
            .unwrap()
            .1;
        let repeat = request(&router, Method::POST, &action, Some(&transfer), Some(proof)).await;
        assert_eq!(repeat.status(), StatusCode::UNAUTHORIZED);
        let tokens = request(&router, Method::POST, "/v1/projects/prj_test/auth/handoff/exchange", None,
            Some(json!({"application_id":"app_test","handoff_code":handoff,"pkce_verifier":"v".repeat(43)}))).await;
        assert_eq!(tokens.status(), StatusCode::OK, "{}", body(tokens).await);
        let tokens = body(tokens).await;
        verify_browser_logout(&router, tokens["access_token"].as_str().unwrap(), &browser).await;
        let dto = login_with_hint(&router, &format!("{hint}; {browser}")).await;
        assert_eq!(dto["session_reuse_available"], false);
        assert_eq!(dto["last_used_method"], expected);
        sqlx::query("UPDATE projects SET email_magic_link_enabled=false WHERE id=$1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            login_with_hint(&router, &hint).await["last_used_method"],
            json!({"kind":"email","email_mode":"otp"})
        );
        sqlx::query("UPDATE projects SET email_otp_enabled=false WHERE id=$1")
            .bind(project)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            login_with_hint(&router, &hint)
                .await
                .get("last_used_method")
                .is_none()
        );
    }

    async fn verify_browser_logout(router: &Router, access: &str, browser: &str) {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/v1/projects/prj_test/auth/browser-logout/prepare")
                    .header(header::AUTHORIZATION, format!("Bearer {access}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"redirect_uri":"https://app.example/cb"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::CREATED,
            "{}",
            body(response).await
        );
        let url = Url::parse(body(response).await["hosted_url"].as_str().unwrap()).unwrap();
        let response = document(router, url.path(), browser).await;
        assert_eq!(response.headers()[header::VARY], "Accept");
        let bound = first_cookie_pair(&response);
        assert!(bound.starts_with("owl_logout="));
        let dto = parse_hosted_bootstrap(response, "browser-logout").await;
        assert_eq!(dto["project_public_id"], "prj_test");
        assert_eq!(dto["project_name"], "Test");
        let id = Uuid::parse_str(dto["preparation_id"].as_str().unwrap()).unwrap();
        assert!(
            url.path()
                .starts_with(&format!("/auth/browser-logout/{id}."))
        );
        let cookies = format!("{browser}; {bound}");
        let response = request(router, Method::GET, url.path(), Some(&cookies), None).await;
        assert_eq!(response.headers()[header::VARY], "Accept");
        assert_eq!(body(response).await, dto);
        let confirmed = request(
            router,
            Method::POST,
            &format!("/v1/projects/prj_test/auth/browser-logout/{id}/confirm"),
            Some(&cookies),
            Some(json!({"csrf":dto["csrf"]})),
        )
        .await;
        assert_eq!(confirmed.status(), StatusCode::OK);
        assert_no_hint_update(&confirmed);
    }

    #[tokio::test]
    async fn hosted_mutation_confirmation_leaves_identity_and_control_intent_unchanged() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, application) = app(&pool).await;
        let custody = add_github(&pool, project, application).await;
        let user = Uuid::new_v4();
        let identity = Uuid::new_v4();
        let intent = Uuid::new_v4();
        let bootstrap = "B".repeat(43);
        let keys = keys("runtime", 1);
        let digest = keys
            .digest(
                1,
                b"mutation-bootstrap",
                &[project.as_bytes(), intent.as_bytes()],
                bootstrap.as_bytes(),
            )
            .unwrap();
        sqlx::query("INSERT INTO project_users(project_id,id) VALUES ($1,$2)")
            .bind(project)
            .bind(user)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_identities(project_id,id,user_id,provider_issuer,provider_subject,kind,primary_profile)
            VALUES ($1,$2,$3,'https://github.com','mock-account','github',true)").bind(project).bind(identity).bind(user).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO identity_mutation_intents(project_id,id,kind,user_id,identity_id,project_revision,user_revision,bootstrap_digest,bootstrap_digest_version,expires_at)
            VALUES ($1,$2,'unlink',$3,$4,1,1,$5,1,now()+interval '1 minute')").bind(project).bind(intent).bind(user).bind(identity).bind(digest.as_slice()).execute(&pool).await.unwrap();
        let slot = Uuid::new_v4();
        sqlx::query("INSERT INTO identity_mutation_slots(project_id,id,intent_id,ordinal,purpose,expected_user_id,expected_identity_id,expected_identity_revision)
            VALUES($1,$2,$3,1,'existing_identity',$4,$5,1)").bind(project).bind(slot).bind(intent).bind(user).bind(identity).execute(&pool).await.unwrap();
        let router = runtime(&pool, keys, custody);
        let boot = request(
            &router,
            Method::GET,
            &format!("/auth/identity-mutations/{intent}.{bootstrap}"),
            None,
            None,
        )
        .await;
        assert_eq!(boot.status(), StatusCode::OK);
        let browser = cookies(&boot)
            .find(|h| h.starts_with("owl_identity_proof="))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let csrf = body(boot).await["csrf"].clone();
        let confirm = format!("/v1/projects/prj_test/auth/identity-mutations/{intent}/confirm");
        let pending = request(
            &router,
            Method::POST,
            &confirm,
            Some(&browser),
            Some(json!({"csrf":csrf})),
        )
        .await;
        assert_eq!(pending.status(), StatusCode::CONFLICT);
        complete_mutation_provider_proof(&router, intent, slot, &browser, &csrf).await;
        let ready = request(
            &router,
            Method::POST,
            &confirm,
            Some(&browser),
            Some(json!({"csrf":csrf})),
        )
        .await;
        assert_eq!(ready.status(), StatusCode::OK);
        assert_eq!(
            body(ready).await,
            json!({"intent_id":intent.to_string(),"status":"pending","surviving_user_id":null})
        );
        let unchanged: (String, bool, bool) = sqlx::query_as(
            "SELECT status,ready_at IS NOT NULL,EXISTS(SELECT 1 FROM user_identities WHERE project_id=$1 AND id=$3)
            FROM identity_mutation_intents WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(intent)
        .bind(identity)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(unchanged, ("pending".into(), true, true));
    }
    async fn complete_mutation_provider_proof(
        router: &Router,
        intent: Uuid,
        slot: Uuid,
        browser: &str,
        csrf: &Value,
    ) {
        let selected = request(
            router,
            Method::POST,
            &format!(
                "/v1/projects/prj_test/auth/identity-mutations/{intent}/slots/{slot}/provider"
            ),
            Some(browser),
            Some(json!({"provider_key":"github","csrf":csrf})),
        )
        .await;
        assert_eq!(
            selected.status(),
            StatusCode::OK,
            "{}",
            body(selected).await
        );
        let chosen = Url::parse(body(selected).await["url"].as_str().unwrap()).unwrap();
        let state = chosen
            .query_pairs()
            .find(|(key, _)| key == "state")
            .unwrap()
            .1;
        let callback = request(
            router,
            Method::GET,
            &format!("/projects/prj_test/auth/callback/github?state={state}&code=mock-code"),
            Some(browser),
            None,
        )
        .await;
        assert_eq!(
            callback.status(),
            StatusCode::SEE_OTHER,
            "{}",
            body(callback).await
        );
        assert_eq!(
            callback.headers()[header::LOCATION],
            format!("https://auth.example/auth/identity-mutations/{intent}")
        );
        assert_no_hint_update(&callback);
    }
}

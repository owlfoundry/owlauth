use std::{net::SocketAddr, sync::Arc, time::SystemTime};

use axum::{Extension, Router};
use owlauth_key_provider::{DeploymentId, ProviderFormatVersion, ProviderId};
use owlauth_types::control::ServiceDescriptor;
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::watch};

use crate::{
    ActiveProvider, ProviderCompositionError, ProviderRegistrations,
    config::{Config, MaintenanceConfig},
    crypto::SoftwareCustodyProvider,
    db::{
        migrate::{MigrationMode, migrate},
        pool::{DatabasePools, connect_pool},
    },
    error::{AppError, ErrorKind},
    http,
    maintenance::{self, PruneOptions, PruneReport},
    providers::{
        Clock, MailTransport, SystemClock, UpstreamProviderClient, egress::EgressGuard,
        oidc::UpstreamRouter, smtp::SmtpTransport, webhook_http::WebhookHttpTransport,
    },
    service::{
        auth::Runtime,
        control::ControlService,
        server_api::{EmailData, ServerService},
    },
    telemetry::Telemetry,
    workers::{ControlQueues, DrainService, RuntimeQueues},
};

pub(crate) async fn run(
    config: Config,
    custom: Option<ProviderRegistrations>,
) -> Result<(), AppError> {
    let started = SystemTime::now();
    let telemetry = Telemetry::start(&config.telemetry, Some(config.deployment_id.as_str()))?;
    let result = run_instrumented(&config, custom, &telemetry, started).await;
    telemetry.shutdown().await;
    result
}

async fn run_instrumented(
    config: &Config,
    custom: Option<ProviderRegistrations>,
    telemetry: &Telemetry,
    started: SystemTime,
) -> Result<(), AppError> {
    crate::web_assets::initialize();
    let registrations = Arc::new(
        custom
            .map_or_else(|| bundled(config), Ok)
            .map_err(provider_error)?,
    );
    registrations
        .validate_for_mode(config.mode)
        .map_err(provider_error)?;
    let extra_ca = config
        .egress_ca_path
        .as_ref()
        .map(std::fs::read)
        .transpose()
        .map_err(|cause| {
            AppError::new(ErrorKind::Invalid, "read egress CA file").with_cause(cause)
        })?;
    let egress = EgressGuard::new(
        config.egress_timeout,
        extra_ca.as_deref(),
        config.allow_http_loopback_providers,
    )?;
    prepare_database(config).await?;
    let pools = DatabasePools::connect(&config.pg).await?;
    telemetry.observe_server(
        config.mode,
        config.worker_mode,
        started,
        [
            (
                "runtime",
                pools
                    .runtime
                    .as_ref()
                    .map(|pool| (pool, config.pg.runtime_max)),
            ),
            (
                "server",
                pools
                    .server
                    .as_ref()
                    .map(|pool| (pool, config.pg.server_max)),
            ),
            (
                "control",
                pools
                    .control
                    .as_ref()
                    .map(|pool| (pool, config.pg.control_max)),
            ),
        ],
    );
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let upstream: Arc<dyn UpstreamProviderClient> = Arc::new(UpstreamRouter::new(
        egress.clone(),
        clock.clone(),
        telemetry.metrics.clone(),
    ));
    let mail: Arc<dyn MailTransport> =
        Arc::new(SmtpTransport::new(egress.clone(), config.egress_timeout));
    let drain = DrainService::new(
        pools.runtime.as_ref().map(|pool| RuntimeQueues {
            pool: pool.clone(),
            keys: config.runtime_root_keys.clone(),
            registrations: registrations.clone(),
            deployment: config.deployment_id.clone(),
            mail: mail.clone(),
            webhook: Arc::new(WebhookHttpTransport::new(egress)),
        }),
        pools.control.as_ref().map(|pool| ControlQueues {
            pool: pool.clone(),
            registrations: registrations.clone(),
            deployment: config.deployment_id.clone(),
        }),
        telemetry.metrics.clone(),
    );
    let auth = bind_auth(
        config,
        pools.runtime,
        pools.server,
        clock,
        upstream.clone(),
        registrations.clone(),
        drain.runtime_only(),
    )
    .await?;
    let control = bind_control(
        config,
        pools.control,
        registrations,
        upstream,
        mail,
        drain.clone(),
    )
    .await?;

    run_listeners(config, auth, control, &drain).await
}

async fn run_listeners(
    config: &Config,
    auth: Option<(TcpListener, Router)>,
    control: Option<(TcpListener, Router)>,
    drain: &DrainService,
) -> Result<(), AppError> {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown().await;
        let _ = signal_tx.send(true);
    });
    let worker_handles = drain.spawn(config.worker_mode, config.worker_idle_poll, &shutdown_rx);
    tracing::info!(
        mode = ?config.mode,
        auth_url = %config.auth_url,
        control_url = %config.control_url,
        mcp_enabled = config.control_mcp_enabled,
        workers = worker_handles.len(),
        "OwlAuth listeners ready"
    );
    let served = tokio::try_join!(
        serve(auth, shutdown_rx.clone()),
        serve(control, shutdown_rx),
    );
    let _ = shutdown_tx.send(true);
    for handle in worker_handles {
        if let Err(error) = handle.await {
            tracing::error!(?error, "background worker terminated unexpectedly");
        }
    }
    drain.wait_for_manual_drain().await;
    served?;
    Ok(())
}

async fn prepare_database(config: &Config) -> Result<(), AppError> {
    let mut limits = config.pg.limits;
    limits.statement = config.pg.migration_statement_timeout;
    if let Some(options) = &config.pg.migration {
        migrate(options, limits, MigrationMode::Auto).await?;
    }
    // Verify history using all active serving credentials. These connections are read-only here.
    for options in [&config.pg.runtime, &config.pg.server, &config.pg.control]
        .into_iter()
        .flatten()
    {
        migrate(options, config.pg.limits, MigrationMode::Verify).await?;
    }
    Ok(())
}

async fn bind_auth(
    config: &Config,
    runtime: Option<PgPool>,
    server: Option<PgPool>,
    clock: Arc<dyn Clock>,
    upstream: Arc<dyn UpstreamProviderClient>,
    custody: Arc<ProviderRegistrations>,
    drain: DrainService,
) -> Result<Option<(TcpListener, Router)>, AppError> {
    let (Some(runtime_pool), Some(server_pool)) = (runtime, server) else {
        return Ok(None);
    };
    let listener = bind(config.auth_listen).await?;
    let metrics = drain.metrics().clone();
    let runtime = Runtime {
        pool: runtime_pool,
        wake: drain.wake(),
        keys: config.runtime_root_keys.clone(),
        clock,
        upstream,
        custody,
        deployment: config.deployment_id.clone(),
        origin: config.auth_url.clone(),
    };
    let server = ServerService {
        pool: server_pool,
        key_ring: config.server_key_digest_keys.clone(),
        email: EmailData(config.runtime_root_keys.clone()),
        auth_url: config.auth_url.clone(),
    };
    Ok(Some((
        listener,
        http::runtime::full_router(
            runtime,
            server,
            config.request_timeout,
            config.drain_api_key.clone().map(|key| (key, drain)),
        )
        .layer(Extension(metrics)),
    )))
}

async fn bind_control(
    config: &Config,
    control: Option<PgPool>,
    registrations: Arc<ProviderRegistrations>,
    upstream: Arc<dyn UpstreamProviderClient>,
    mail: Arc<dyn MailTransport>,
    drain: DrainService,
) -> Result<Option<(TcpListener, Router)>, AppError> {
    let (Some(control_pool), Some(key)) = (control, config.control_api_key.clone()) else {
        return Ok(None);
    };
    let listener = bind(config.control_listen).await?;
    let metrics = drain.metrics().clone();
    let descriptor = ServiceDescriptor {
        schema_version: "1".into(),
        product: "owlauth-server".into(),
        instance_id: config.deployment_id.as_str().into(),
        api_base_url: config
            .control_url
            .join("v1/")
            .expect("validated Control origin")
            .to_string(),
        api_versions: vec!["v1".into()],
        credential_class: "operator-api-key".into(),
        mcp_url: None,
    };
    let service = ControlService {
        pool: control_pool,
        wake: drain.wake(),
        drain,
        registrations,
        deployment_id: config.deployment_id.clone(),
        auth_url: config.auth_url.clone(),
        server_keys: config.server_key_digest_keys.clone(),
        email: EmailData(config.runtime_root_keys.clone()),
        upstream,
        mail,
    };
    Ok(Some((
        listener,
        http::control::full_router(
            service,
            key,
            descriptor,
            &config.control_url,
            config.control_mcp_enabled,
            config.request_timeout,
        )
        .layer(Extension(metrics)),
    )))
}

pub(crate) async fn prune(
    config: MaintenanceConfig,
    options: PruneOptions,
) -> Result<PruneReport, AppError> {
    migrate(&config.db, config.limits, MigrationMode::Verify).await?;
    let pool = connect_pool(&config.db, 1, config.limits, "owlauth-maintenance").await?;
    let telemetry = Telemetry::start(
        &config.telemetry,
        config.deployment_id.as_ref().map(DeploymentId::as_str),
    )?;
    let result = maintenance::prune(&pool, options, &telemetry.metrics).await;
    telemetry.shutdown().await;
    result
}

async fn bind(address: SocketAddr) -> Result<TcpListener, AppError> {
    TcpListener::bind(address)
        .await
        .map_err(|cause| AppError::new(ErrorKind::Unavailable, "bind listener").with_cause(cause))
}

async fn serve(
    listener: Option<(TcpListener, Router)>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), AppError> {
    if let Some((listener, router)) = listener {
        axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown.wait_for(|done| *done).await;
            })
            .await
            .map_err(|cause| {
                AppError::new(ErrorKind::Unavailable, "serve listener").with_cause(cause)
            })?;
    }
    Ok(())
}

async fn shutdown() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! { _ = ctrl_c => {}, _ = terminate.recv() => {} }
        return;
    }
    let _ = ctrl_c.await;
}

fn bundled(config: &Config) -> Result<ProviderRegistrations, ProviderCompositionError> {
    let id = ProviderId::new("software").expect("fixed software provider ID");
    let version = ProviderFormatVersion::new(1).expect("fixed envelope format");
    let provider = Arc::new(SoftwareCustodyProvider::new(
        id.clone(),
        config.custody_root_keys.clone(),
    ));
    let mut registry = ProviderRegistrations::new();
    if config.mode.has_auth() {
        registry.register_runtime_signer(id.clone(), provider.clone())?;
    }
    if config.mode.has_auth() || config.mode.has_control() {
        registry.register_secret_opener(id.clone(), provider.clone())?;
    }
    if config.mode.has_control() {
        registry.register_signing_provisioner(id.clone(), provider.clone())?;
        registry.register_secret_sealer(id.clone(), provider)?;
        registry.select_active_signing_provider(ActiveProvider::new(id.clone(), version));
        registry.select_active_secret_provider(ActiveProvider::new(id, version));
    }
    Ok(registry)
}

fn provider_error(cause: ProviderCompositionError) -> AppError {
    AppError::new(ErrorKind::Invalid, "compose custody providers")
        .with_detail(cause.to_string())
        .with_cause(cause)
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use async_trait::async_trait;
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{HeaderMap, Method, Request, StatusCode, header},
    };
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use hmac::{Hmac, KeyInit, Mac};
    use owlauth_types::control::{ProviderKind, ServiceDescriptor};
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256};
    use tower::ServiceExt as _;
    use url::Url;
    use uuid::Uuid;

    use super::*;
    use crate::{
        crypto::VersionedKeyRing,
        db::outbox,
        providers::{
            MailOutcome, SmtpTarget, UpstreamAuthRequest, UpstreamIdentity, UpstreamProof,
            WebhookOutcome, WebhookTransport, egress::EgressPolicy,
        },
        service::webhooks,
    };

    struct E2eUpstream;

    #[async_trait]
    impl UpstreamProviderClient for E2eUpstream {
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
            let mut url = Url::parse("https://upstream.example/authorize").unwrap();
            url.query_pairs_mut()
                .append_pair("state", &request.state)
                .append_pair("client_id", &request.client_id);
            Ok(url)
        }

        async fn verify(
            &self,
            proof: UpstreamProof,
            _: &EgressPolicy,
        ) -> Result<UpstreamIdentity, AppError> {
            assert_eq!(proof.client_secret.as_str(), "provider-client-secret");
            let (subject, name, email) = match proof.code.as_str() {
                "code-alice" => ("gh-alice", "Alice", "alice@example.com"),
                "code-alice-2" => ("gh-alice", "Alice Updated", "new-alice@example.com"),
                "code-bob" => ("gh-bob", "Bob", "bob@example.com"),
                other => panic!("unexpected mock auth code: {other}"),
            };
            Ok(UpstreamIdentity {
                issuer: "https://github.com".into(),
                subject: subject.into(),
                name: Some(name.into()),
                avatar_url: None,
                locale: Some("en-US".into()),
                verified_email: Some(email.into()),
                preserve_missing_profile: false,
            })
        }
    }

    struct E2eMail;

    #[async_trait]
    impl MailTransport for E2eMail {
        async fn send(
            &self,
            _: SmtpTarget,
            _: lettre::Message,
            _: &EgressPolicy,
        ) -> Result<MailOutcome, AppError> {
            Ok(MailOutcome::Sent)
        }
    }

    #[derive(Default)]
    struct CapturedWebhook(Mutex<Vec<(HeaderMap, Vec<u8>)>>);

    #[async_trait]
    impl WebhookTransport for CapturedWebhook {
        async fn deliver(
            &self,
            _: Url,
            headers: reqwest::header::HeaderMap,
            body: Vec<u8>,
            _: &EgressPolicy,
        ) -> Result<WebhookOutcome, AppError> {
            self.0.lock().unwrap().push((headers, body));
            Ok(WebhookOutcome::Delivered(200))
        }
    }

    async fn call(
        router: &Router,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let body = match body {
            Some(value) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(value.to_string())
            }
            None => Body::empty(),
        };
        let response = router
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, headers, json)
    }

    fn cookie_pair(headers: &HeaderMap, name: &str) -> String {
        headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|raw| raw.split(';').next())
            .find(|pair| pair.starts_with(&format!("{name}=")))
            .expect("expected cookie")
            .to_owned()
    }

    fn query_param(url: &str, key: &str) -> String {
        Url::parse(url)
            .unwrap()
            .query_pairs()
            .find_map(|(k, v)| (k == key).then(|| v.into_owned()))
            .expect("expected query parameter")
    }

    async fn sign_in_github(
        auth: &Router,
        project_public: &str,
        app_public: &str,
        publishable_key: &str,
        code: &str,
    ) -> Value {
        let verifier = "v".repeat(48);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let (status, _, started) = call(
            auth,
            Method::POST,
            &format!("/v1/projects/{project_public}/auth/login/start"),
            &[("origin", "https://app.example")],
            Some(json!({
                "application_id": app_public,
                "publishable_key": publishable_key,
                "redirect_uri": "https://app.example/callback",
                "state": "client-state",
                "pkce_challenge": challenge,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{started}");
        let hosted_path = Url::parse(started["hosted_url"].as_str().unwrap())
            .unwrap()
            .path()
            .to_owned();
        let (status, headers, boot) = call(auth, Method::GET, &hosted_path, &[], None).await;
        assert_eq!(status, StatusCode::OK, "{boot}");
        let cookie = cookie_pair(&headers, "owl_interaction");
        let interaction = boot["interaction_id"].as_str().unwrap();
        let csrf = boot["csrf"].as_str().unwrap();
        let (status, _, nav) = call(
            auth,
            Method::POST,
            &format!("/v1/projects/{project_public}/auth/interactions/{interaction}/provider"),
            &[
                ("origin", "https://auth.example"),
                ("sec-fetch-site", "same-origin"),
                ("cookie", &cookie),
            ],
            Some(json!({"provider_key": "github", "csrf": csrf})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{nav}");
        let state = query_param(nav["url"].as_str().unwrap(), "state");
        let (status, headers, _) = call(
            auth,
            Method::GET,
            &format!("/projects/{project_public}/auth/callback/github?state={state}&code={code}"),
            &[("cookie", &cookie)],
            None,
        )
        .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let handoff = query_param(headers[header::LOCATION].to_str().unwrap(), "handoff_code");
        let (status, _, tokens) = call(
            auth,
            Method::POST,
            &format!("/v1/projects/{project_public}/auth/handoff/exchange"),
            &[("origin", "https://app.example")],
            Some(json!({
                "application_id": app_public,
                "handoff_code": handoff,
                "pkce_verifier": verifier,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{tokens}");
        tokens
    }

    struct E2eContext {
        pool: PgPool,
        auth: Router,
        control: Router,
        ctrl_auth: String,
        runtime_keys: VersionedKeyRing,
        registrations: Arc<ProviderRegistrations>,
        deployment: owlauth_key_provider::DeploymentId,
    }

    struct Provisioned {
        project_id: String,
        project_public: String,
        app_id: String,
        app_public: String,
        publishable_key: String,
        server_auth: String,
    }

    fn e2e_env(mode: &str, operator: &str) -> HashMap<String, String> {
        HashMap::from([
            ("OWLAUTH_MODE".into(), mode.into()),
            ("OWLAUTH_AUTH_URL".into(), "https://auth.example".into()),
            (
                "OWLAUTH_CONTROL_URL".into(),
                "https://control.example".into(),
            ),
            ("OWLAUTH_DEPLOYMENT_ID".into(), "e2e-deployment".into()),
            (
                "OWLAUTH_DATABASE_URL".into(),
                "postgres://u:p@127.0.0.1:5432/db".into(),
            ),
            (
                "OWLAUTH_RUNTIME_ROOT_KEYS".into(),
                format!("1:{}", URL_SAFE_NO_PAD.encode([1; 32])),
            ),
            (
                "OWLAUTH_CUSTODY_ROOT_KEYS".into(),
                format!("1:{}", URL_SAFE_NO_PAD.encode([2; 32])),
            ),
            (
                "OWLAUTH_SERVER_KEY_DIGEST_KEYS".into(),
                format!("1:{}", URL_SAFE_NO_PAD.encode([3; 32])),
            ),
            ("OWLAUTH_CONTROL_API_KEY".into(), operator.to_owned()),
        ])
    }

    fn operator_key() -> String {
        format!("owl_ctrl_v1_{}", URL_SAFE_NO_PAD.encode([4; 32]))
    }

    fn build_e2e_context(pool: PgPool) -> E2eContext {
        let operator = operator_key();
        let env = e2e_env("all", &operator);
        let config = Config::load(|key| env.get(key).cloned()).unwrap();
        let registrations = Arc::new(bundled(&config).unwrap());
        registrations.validate_for_mode(config.mode).unwrap();
        let drain = DrainService::new(
            Some(runtime_queues(&config, &pool, &registrations)),
            Some(control_queues(&config, &pool, &registrations)),
            crate::telemetry::Metrics::default(),
        );
        let upstream: Arc<dyn UpstreamProviderClient> = Arc::new(E2eUpstream);
        let auth = http::runtime::full_router(
            Runtime {
                pool: pool.clone(),
                wake: drain.wake(),
                keys: config.runtime_root_keys.clone(),
                clock: Arc::new(SystemClock),
                upstream: upstream.clone(),
                custody: registrations.clone(),
                deployment: config.deployment_id.clone(),
                origin: config.auth_url.clone(),
            },
            ServerService {
                pool: pool.clone(),
                key_ring: config.server_key_digest_keys.clone(),
                email: EmailData(config.runtime_root_keys.clone()),
                auth_url: config.auth_url.clone(),
            },
            Duration::from_secs(5),
            None,
        );
        let control = http::control::full_router(
            ControlService {
                pool: pool.clone(),
                wake: drain.wake(),
                drain,
                registrations: registrations.clone(),
                deployment_id: config.deployment_id.clone(),
                auth_url: config.auth_url.clone(),
                server_keys: config.server_key_digest_keys.clone(),
                email: EmailData(config.runtime_root_keys.clone()),
                upstream,
                mail: Arc::new(E2eMail),
            },
            config.control_api_key.clone().unwrap(),
            ServiceDescriptor {
                schema_version: "1".into(),
                product: "owlauth-server".into(),
                instance_id: config.deployment_id.as_str().into(),
                api_base_url: "https://control.example/v1/".into(),
                api_versions: vec!["v1".into()],
                credential_class: "operator-api-key".into(),
                mcp_url: None,
            },
            &config.control_url,
            false,
            Duration::from_secs(5),
        );
        E2eContext {
            pool,
            auth,
            control,
            ctrl_auth: format!("Bearer {operator}"),
            runtime_keys: config.runtime_root_keys,
            registrations,
            deployment: config.deployment_id,
        }
    }

    struct RetryWebhook(AtomicBool);

    #[async_trait]
    impl WebhookTransport for RetryWebhook {
        async fn deliver(
            &self,
            _: Url,
            _: HeaderMap,
            _: Vec<u8>,
            _: &EgressPolicy,
        ) -> Result<WebhookOutcome, AppError> {
            std::future::ready(Ok(if self.0.swap(false, Ordering::Relaxed) {
                WebhookOutcome::Transient(Some(503))
            } else {
                WebhookOutcome::Delivered(200)
            }))
            .await
        }
    }

    fn runtime_queues(
        config: &Config,
        pool: &PgPool,
        registrations: &Arc<ProviderRegistrations>,
    ) -> RuntimeQueues {
        RuntimeQueues {
            pool: pool.clone(),
            keys: config.runtime_root_keys.clone(),
            registrations: registrations.clone(),
            deployment: config.deployment_id.clone(),
            mail: Arc::new(E2eMail),
            webhook: Arc::new(RetryWebhook(AtomicBool::new(true))),
        }
    }

    fn control_queues(
        config: &Config,
        pool: &PgPool,
        registrations: &Arc<ProviderRegistrations>,
    ) -> ControlQueues {
        ControlQueues {
            pool: pool.clone(),
            registrations: registrations.clone(),
            deployment: config.deployment_id.clone(),
        }
    }

    #[tokio::test]
    async fn all_control_drain_counts_due_attempts_and_reports_webhook_retry() {
        use crate::{db::outbox::tests::smtp, workers::tests::enqueue};
        use owlauth_types::control::MaintenanceDrainReport;
        use time::{OffsetDateTime, format_description::well_known::Rfc3339};

        let Some((_container, pool)) = outbox::tests::postgres().await else {
            return;
        };
        let ctx = build_e2e_context(pool);
        let app = provision_project(&ctx).await;
        let project = Uuid::parse_str(&app.project_id).unwrap();
        let relay = smtp(&ctx.pool, project).await;
        for _ in 0..2 {
            enqueue(
                &ctx.pool,
                &ctx.runtime_keys,
                project,
                relay,
                "inbox@example.com",
            )
            .await;
        }
        let ctrl = [("authorization", ctx.ctrl_auth.as_str())];
        let webhook = format!(
            "/v1/projects/{project}/applications/{}/webhook-endpoints",
            app.app_id
        );
        let (status, _, created) = call(&ctx.control, Method::POST, &webhook, &ctrl,
            Some(json!({"url": "https://webhook.example/hook", "event_types": ["user.projection.created"]}))).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        let endpoint = created["endpoint"]["id"].as_str().unwrap();
        let (status, _, tested) = call(
            &ctx.control,
            Method::POST,
            &format!("{webhook}/{endpoint}/test"),
            &ctrl,
            Some(json!({"expected_revision": 1})),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{tested}");

        let drain = "/v1/maintenance/drain";
        let (status, _, body) = call(
            &ctx.control,
            Method::POST,
            drain,
            &ctrl,
            Some(json!({"max_items": 1001})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, _, body) = call(
            &ctx.control,
            Method::POST,
            drain,
            &ctrl,
            Some(json!({"max_items": 1})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let first: MaintenanceDrainReport = serde_json::from_value(body).unwrap();
        assert_eq!((first.mail_processed, first.webhooks_processed), (1, 1));
        assert_eq!(
            (
                first.signing_key_operations_processed,
                first.deleting_projects_processed
            ),
            (0, 0)
        );
        assert!(first.next_due_at.is_some());

        let (status, _, body) =
            call(&ctx.control, Method::POST, drain, &ctrl, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let retry: MaintenanceDrainReport = serde_json::from_value(body).unwrap();
        assert_eq!((retry.mail_processed, retry.webhooks_processed), (1, 0));
        let due = OffsetDateTime::parse(retry.next_due_at.as_deref().unwrap(), &Rfc3339).unwrap();
        let stored: OffsetDateTime = sqlx::query_scalar(
            "SELECT next_attempt_at FROM webhook_deliveries WHERE status = 'pending'",
        )
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert_eq!(due, stored);
        assert!(due > OffsetDateTime::now_utc());

        sqlx::query(
            "UPDATE webhook_deliveries SET next_attempt_at = now() WHERE status = 'pending'",
        )
        .execute(&ctx.pool)
        .await
        .unwrap();
        let (status, _, body) =
            call(&ctx.control, Method::POST, drain, &ctrl, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let done: MaintenanceDrainReport = serde_json::from_value(body).unwrap();
        assert_eq!(
            (
                done.mail_processed,
                done.webhooks_processed,
                done.next_due_at
            ),
            (0, 1, None)
        );
    }

    #[tokio::test]
    async fn control_prune_reports_expired_rows_and_checks_batch_size() {
        use owlauth_types::control::MaintenancePruneReport;
        let Some((_container, pool)) = outbox::tests::postgres().await else {
            return;
        };
        let ctx = build_e2e_context(pool);
        sqlx::query("INSERT INTO control_idempotency_records (id,operation,idempotency_key,request_fingerprint,fingerprint_version,response_status,expires_at)
            VALUES ($1,'fixture','old',decode(repeat('aa',32),'hex'),1,200,now()-interval '1 hour'),
                   ($2,'fixture','live',decode(repeat('aa',32),'hex'),1,200,now()+interval '1 hour')")
            .bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&ctx.pool).await.unwrap();
        let path = "/v1/maintenance/prune";
        let headers = [("authorization", ctx.ctrl_auth.as_str())];
        for batch in [0, 10_001] {
            let (status, _, body) = call(
                &ctx.control,
                Method::POST,
                path,
                &headers,
                Some(json!({"batch_size": batch})),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        let (status, _, body) =
            call(&ctx.control, Method::POST, path, &headers, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let report: MaintenancePruneReport = serde_json::from_value(body).unwrap();
        assert_eq!(report.control_idempotency_records, 1);
        let left: String =
            sqlx::query_scalar("SELECT idempotency_key FROM control_idempotency_records")
                .fetch_one(&ctx.pool)
                .await
                .unwrap();
        assert_eq!(left, "live");
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "the same persisted job demonstrates both sides of the split boundary"
    )]
    async fn split_maintenance_routes_use_separate_authority_and_queues() {
        use crate::{
            db::outbox::tests::{project, smtp},
            workers::tests::enqueue,
        };
        use owlauth_types::control::MaintenanceDrainReport;

        let Some((_container, pool)) = outbox::tests::postgres().await else {
            return;
        };
        let operator = operator_key();
        let internal = format!("owl_drain_v1_{}", URL_SAFE_NO_PAD.encode([5; 32]));
        let mut auth_env = e2e_env("auth", &operator);
        auth_env.remove("OWLAUTH_CONTROL_API_KEY");
        auth_env.insert("OWLAUTH_AUTH_LISTEN".into(), "127.0.0.1:0".into());
        let off = Config::load(|key| auth_env.get(key).cloned()).unwrap();
        auth_env.insert("OWLAUTH_DRAIN_API_KEY".into(), internal.clone());
        let auth = Config::load(|key| auth_env.get(key).cloned()).unwrap();
        let mut control_env = e2e_env("control", &operator);
        control_env.insert("OWLAUTH_CONTROL_LISTEN".into(), "127.0.0.1:0".into());
        let control = Config::load(|key| control_env.get(key).cloned()).unwrap();
        let auth_providers = Arc::new(bundled(&auth).unwrap());
        let ctrl_providers = Arc::new(bundled(&control).unwrap());
        let auth_drain = DrainService::new(
            Some(runtime_queues(&auth, &pool, &auth_providers)),
            None,
            crate::telemetry::Metrics::default(),
        );
        let ctrl_drain = DrainService::new(
            None,
            Some(control_queues(&control, &pool, &ctrl_providers)),
            crate::telemetry::Metrics::default(),
        );
        let auth_router = async |config: &Config| {
            bind_auth(
                config,
                Some(pool.clone()),
                Some(pool.clone()),
                Arc::new(SystemClock),
                Arc::new(E2eUpstream),
                auth_providers.clone(),
                auth_drain.clone(),
            )
            .await
            .unwrap()
            .unwrap()
            .1
        };
        let control_router = bind_control(
            &control,
            Some(pool.clone()),
            ctrl_providers,
            Arc::new(E2eUpstream),
            Arc::new(E2eMail),
            ctrl_drain,
        )
        .await
        .unwrap()
        .unwrap()
        .1;
        let disabled = auth_router(&off).await;
        let enabled = auth_router(&auth).await;
        let path = "/internal/maintenance/drain";
        let runtime_openapi = owlauth_types::runtime::openapi();
        assert!(!runtime_openapi.paths.paths.contains_key(path));
        let auth_header = format!("Bearer {internal}");
        let ctrl_header = format!("Bearer {operator}");
        let correct = [("authorization", auth_header.as_str())];
        let wrong = [("authorization", ctrl_header.as_str())];
        let (status, _, _) = call(&disabled, Method::POST, path, &correct, Some(json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        for headers in [&wrong[..], &[]] {
            let (status, _, _) = call(&enabled, Method::POST, path, headers, Some(json!({}))).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let active = project(&pool).await;
        let relay = smtp(&pool, active).await;
        let mail = enqueue(
            &pool,
            &auth.runtime_root_keys,
            active,
            relay,
            "inbox@example.com",
        )
        .await;
        let deleting = project(&pool).await;
        sqlx::query(
            "UPDATE projects SET status = 'deleting', deletion_requested_at = now() WHERE id = $1",
        )
        .bind(deleting)
        .execute(&pool)
        .await
        .unwrap();

        let (status, _, body) = call(
            &control_router,
            Method::POST,
            "/v1/maintenance/drain",
            &wrong,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let report: MaintenanceDrainReport = serde_json::from_value(body).unwrap();
        assert_eq!(
            (
                report.mail_processed,
                report.webhooks_processed,
                report.deleting_projects_processed,
                report.next_due_at
            ),
            (0, 0, 1, None)
        );
        let state: String =
            sqlx::query_scalar("SELECT status FROM mail_jobs WHERE project_id = $1 AND id = $2")
                .bind(active)
                .bind(mail)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state, "pending");
        let (status, _, body) = call(&enabled, Method::POST, path, &correct, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let report: MaintenanceDrainReport = serde_json::from_value(body).unwrap();
        assert_eq!(
            (
                report.mail_processed,
                report.webhooks_processed,
                report.signing_key_operations_processed,
                report.deleting_projects_processed,
                report.next_due_at
            ),
            (1, 0, 0, 0, None)
        );
    }

    async fn provision_project(ctx: &E2eContext) -> Provisioned {
        let ctrl = [("authorization", ctx.ctrl_auth.as_str())];
        let (st, _, project) = call(
            &ctx.control,
            Method::POST,
            "/v1/projects",
            &ctrl,
            Some(json!({"name": "Acme"})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{project}");
        let project_id = project["id"].as_str().unwrap().to_owned();
        let project_public = project["public_id"].as_str().unwrap().to_owned();

        let (st, _, app) = call(
            &ctx.control,
            Method::POST,
            &format!("/v1/projects/{project_id}/applications"),
            &ctrl,
            Some(json!({
                "name": "Web",
                "allowed_origins": ["https://app.example"],
                "redirect_uris": ["https://app.example/callback"],
                "projection_fields": ["display_name", "verified_email"],
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{app}");
        let app_id = app["id"].as_str().unwrap().to_owned();
        let app_public = app["public_id"].as_str().unwrap().to_owned();
        let publishable_key = app["publishable_keys"][0].as_str().unwrap().to_owned();

        let (st, _, provider) = call(
            &ctx.control,
            Method::POST,
            &format!("/v1/projects/{project_id}/providers"),
            &ctrl,
            Some(json!({
                "key": "github",
                "kind": "github",
                "display_name": "GitHub",
                "issuer": "https://github.com",
                "client_id": "gh-client",
                "client_secret": "provider-client-secret",
                "scopes": ["read:user", "user:email"],
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{provider}");
        let provider_id = provider["id"].as_str().unwrap();
        let (st, _, _) = call(
            &ctx.control,
            Method::PUT,
            &format!("/v1/projects/{project_id}/applications/{app_id}/providers/{provider_id}"),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, assigned) = call(
            &ctx.control,
            Method::GET,
            &format!("/v1/projects/{project_id}/applications/{app_id}/providers"),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{assigned}");
        assert_eq!(
            assigned,
            json!({"items": [{"application_id": app_id, "provider_id": provider_id}]})
        );
        let (st, _, _) = call(
            &ctx.control,
            Method::GET,
            &format!(
                "/v1/projects/{}/applications/{app_id}/providers",
                Uuid::new_v4()
            ),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND);

        let (st, _, key) = call(
            &ctx.control,
            Method::POST,
            &format!("/v1/projects/{project_id}/server-keys"),
            &ctrl,
            Some(json!({"name": "backend"})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{key}");
        Provisioned {
            project_id,
            project_public,
            app_id,
            app_public,
            publishable_key,
            server_auth: format!("Bearer {}", key["credential"].as_str().unwrap()),
        }
    }

    async fn verify_merge_flow(ctx: &E2eContext, prov: &Provisioned, alice_id: &str, bob_id: &str) {
        let ctrl = [("authorization", ctx.ctrl_auth.as_str())];
        let srv = [("authorization", prov.server_auth.as_str())];
        let (st, _, created_intent) = call(
            &ctx.control,
            Method::POST,
            &format!("/v1/projects/{}/identity-mutation-intents", prov.project_id),
            &ctrl,
            Some(json!({"kind": "merge", "user_id": alice_id, "other_user_id": bob_id})),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{created_intent}");
        assert!(created_intent["intent"].get("ready_at").unwrap().is_null());
        let intent_id = created_intent["intent"]["id"].as_str().unwrap();
        let mutation_path = Url::parse(created_intent["hosted_url"].as_str().unwrap())
            .unwrap()
            .path()
            .to_owned();
        let (st, headers, mboot) = call(&ctx.auth, Method::GET, &mutation_path, &[], None).await;
        assert_eq!(st, StatusCode::OK, "{mboot}");
        let mcookie = cookie_pair(&headers, "owl_identity_proof");
        assert_eq!(mboot["project_public_id"], prov.project_public);
        assert_eq!(mboot["project_name"], "Acme");
        let mcsrf = mboot["csrf"].as_str().unwrap();
        let slots = mboot["slots"].as_array().unwrap();
        assert_eq!(slots.len(), 2);
        for (slot, code) in [
            (slots[0]["id"].as_str().unwrap(), "code-alice"),
            (slots[1]["id"].as_str().unwrap(), "code-bob"),
        ] {
            let (st, _, nav) = call(
                &ctx.auth,
                Method::POST,
                &format!(
                    "/v1/projects/{}/auth/identity-mutations/{intent_id}/slots/{slot}/provider",
                    prov.project_public
                ),
                &[
                    ("origin", "https://auth.example"),
                    ("sec-fetch-site", "same-origin"),
                    ("cookie", &mcookie),
                ],
                Some(json!({"provider_key": "github", "csrf": mcsrf})),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{nav}");
            let state = query_param(nav["url"].as_str().unwrap(), "state");
            let (st, _, _) = call(
                &ctx.auth,
                Method::GET,
                &format!(
                    "/projects/{}/auth/callback/github?state={state}&code={code}",
                    prov.project_public
                ),
                &[("cookie", &mcookie)],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::SEE_OTHER);
        }
        let confirm_path = format!(
            "/v1/projects/{}/identity-mutation-intents/{intent_id}/confirm",
            prov.project_id
        );
        let (st, _, premature) = call(&ctx.control, Method::POST, &confirm_path, &ctrl, None).await;
        assert_eq!(st, StatusCode::CONFLICT, "{premature}");
        let (st, _, ready) = call(
            &ctx.auth,
            Method::POST,
            &format!(
                "/v1/projects/{}/auth/identity-mutations/{intent_id}/confirm",
                prov.project_public
            ),
            &[
                ("origin", "https://auth.example"),
                ("sec-fetch-site", "same-origin"),
                ("cookie", &mcookie),
            ],
            Some(json!({"csrf": mcsrf})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{ready}");
        assert_eq!(ready["status"], "pending");

        let persisted: bool = sqlx::query_scalar(
            "SELECT ready_at IS NOT NULL FROM identity_mutation_intents WHERE id=$1::uuid",
        )
        .bind(intent_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert!(persisted);
        verify_ready_intent_reads(ctx, prov, intent_id, bob_id).await;
        let (st, _, confirmed) = call(&ctx.control, Method::POST, &confirm_path, &ctrl, None).await;
        assert_eq!(st, StatusCode::OK, "{confirmed}");
        assert_eq!(confirmed["status"], "confirmed");

        verify_merged_user(ctx, prov, alice_id, bob_id, &srv).await;
    }

    async fn verify_ready_intent_reads(
        ctx: &E2eContext,
        prov: &Provisioned,
        intent: &str,
        other_user: &str,
    ) {
        let ctrl = [("authorization", ctx.ctrl_auth.as_str())];
        let base = format!("/v1/projects/{}/identity-mutation-intents", prov.project_id);
        let (st, _, details) = call(
            &ctx.control,
            Method::GET,
            &format!("{base}/{intent}"),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{details}");
        assert!(details["ready_at"].is_string());
        assert_eq!(details["status"], "pending");
        let (st, _, page) = call(
            &ctx.control,
            Method::GET,
            &format!("{base}?user_id={other_user}&limit=1"),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{page}");
        assert_eq!(page["items"], json!([details]));
        let (st, _, page) = call(
            &ctx.control,
            Method::GET,
            &format!("{base}?user_id={}", Uuid::new_v4()),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{page}");
        assert_eq!(page["items"], json!([]));
    }

    async fn verify_merged_user(
        ctx: &E2eContext,
        prov: &Provisioned,
        alice_id: &str,
        bob_id: &str,
        srv: &[(&str, &str)],
    ) {
        let (st, _, merged_bob) = call(
            &ctx.auth,
            Method::GET,
            &format!("/v1/projects/{}/users/{bob_id}", prov.project_id),
            srv,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{merged_bob}");
        assert_eq!(merged_bob["status"], "merged");
        assert_eq!(merged_bob["merged_into_user_id"], alice_id);
    }

    async fn activate_webhook(ctx: &E2eContext, prov: &Provisioned) -> [u8; 32] {
        let ctrl = [("authorization", ctx.ctrl_auth.as_str())];
        let (st, _, created_wh) = call(
            &ctx.control,
            Method::POST,
            &format!(
                "/v1/projects/{}/applications/{}/webhook-endpoints",
                prov.project_id, prov.app_id
            ),
            &ctrl,
            Some(json!({
                "url": "https://webhook.example/hook",
                "event_types": ["user.projection.created", "user.projection.updated", "user.projection.disabled"],
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{created_wh}");
        let wh_id = created_wh["endpoint"]["id"].as_str().unwrap();
        let wh_secret: [u8; 32] = URL_SAFE_NO_PAD
            .decode(created_wh["secret"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let (st, _, test_del) = call(
            &ctx.control,
            Method::POST,
            &format!(
                "/v1/projects/{}/applications/{}/webhook-endpoints/{wh_id}/test",
                prov.project_id, prov.app_id
            ),
            &ctrl,
            Some(json!({"expected_revision": 1})),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{test_del}");

        let test_event = receive_webhook(ctx, &wh_secret).await;
        assert_eq!(test_event["event_type"], "webhook.test");

        let (st, _, wh_after) = call(
            &ctx.control,
            Method::GET,
            &format!(
                "/v1/projects/{}/applications/{}/webhook-endpoints/{wh_id}",
                prov.project_id, prov.app_id
            ),
            &ctrl,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{wh_after}");
        assert!(wh_after["last_test_at"].is_string());
        let (st, _, activated) = call(
            &ctx.control,
            Method::POST,
            &format!(
                "/v1/projects/{}/applications/{}/webhook-endpoints/{wh_id}/activate",
                prov.project_id, prov.app_id
            ),
            &ctrl,
            Some(json!({"expected_revision": wh_after["revision"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{activated}; {wh_after}");
        wh_secret
    }

    async fn receive_webhook(ctx: &E2eContext, wh_secret: &[u8; 32]) -> Value {
        let claim = outbox::claim_webhook(&ctx.pool)
            .await
            .unwrap()
            .expect("claimed webhook");
        let receiver = CapturedWebhook::default();
        webhooks::deliver(
            &ctx.pool,
            &claim,
            &ctx.runtime_keys,
            &ctx.registrations,
            &ctx.deployment,
            &receiver,
            &crate::telemetry::Metrics::default(),
        )
        .await
        .unwrap();
        let (wh_headers, wh_body) = {
            let mut delivered = receiver.0.lock().unwrap();
            assert_eq!(delivered.len(), 1);
            delivered.pop().unwrap()
        };
        let event: Value = serde_json::from_slice(&wh_body).unwrap();
        let id = wh_headers["owlauth-webhook-id"].to_str().unwrap();
        assert_eq!(event["event_id"], id);
        let ts = wh_headers["owlauth-webhook-timestamp"].to_str().unwrap();
        let mut mac = Hmac::<Sha256>::new_from_slice(wh_secret).unwrap();
        mac.update(format!("{ts}.{id}.").as_bytes());
        mac.update(&wh_body);
        let expected_sig = format!("v1={}", URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()));
        assert_eq!(
            wh_headers["owlauth-webhook-signature"].to_str().unwrap(),
            expected_sig
        );
        event
    }

    async fn seed_merge_users(pool: &PgPool, project: &str) -> (Uuid, Uuid) {
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("UPDATE projects SET email_enabled=true WHERE id=$1::uuid")
            .bind(project)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO project_users(project_id,id) VALUES($1::uuid,$2),($1::uuid,$3)")
            .bind(project)
            .bind(first)
            .bind(second)
            .execute(pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_identities (project_id,id,user_id,kind,provider_issuer,provider_subject,primary_profile)
            SELECT project_id,gen_random_uuid(),id,'email','urn:owlauth:email',id::text,true FROM project_users
            WHERE project_id=$1::uuid AND id IN ($2,$3)")
            .bind(project).bind(first).bind(second).execute(pool).await.unwrap();
        (first, second)
    }

    async fn seed_ready_merge(
        ctx: &E2eContext,
        project: &str,
        first: Uuid,
        second: Uuid,
    ) -> String {
        let (status, _, value) = call(
            &ctx.control,
            Method::POST,
            &format!("/v1/projects/{project}/identity-mutation-intents"),
            &[("authorization", &ctx.ctrl_auth)],
            Some(json!({"kind":"merge","user_id":first.to_string(),"other_user_id":second.to_string()})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let id = value["intent"]["id"].as_str().unwrap();
        sqlx::query("UPDATE identity_mutation_slots s SET verified_at=now(),verified_identity_id=i.id,
            expected_identity_revision=i.security_revision,proof_issuer=i.provider_issuer,proof_subject=i.provider_subject
            FROM user_identities i WHERE s.project_id=$1::uuid AND s.intent_id=$2::uuid
            AND i.project_id=s.project_id AND i.user_id=s.expected_user_id")
            .bind(project).bind(id).execute(&ctx.pool).await.unwrap();
        sqlx::query("UPDATE identity_mutation_intents SET ready_at=now() WHERE project_id=$1::uuid AND id=$2::uuid")
            .bind(project).bind(id).execute(&ctx.pool).await.unwrap();
        id.to_owned()
    }

    async fn confirm_seeded_merge(
        ctx: &E2eContext,
        project: &str,
        id: &str,
    ) -> (StatusCode, Value) {
        let (status, _, value) = call(
            &ctx.control,
            Method::POST,
            &format!("/v1/projects/{project}/identity-mutation-intents/{id}/confirm"),
            &[("authorization", &ctx.ctrl_auth)],
            None,
        )
        .await;
        (status, value)
    }

    #[tokio::test]
    async fn concurrent_reverse_merges_have_one_winner_and_merge_cap_cancels_the_intent() {
        let Some((_container, pool)) = outbox::tests::postgres().await else {
            return;
        };
        let ctx = build_e2e_context(pool);
        let prov = provision_project(&ctx).await;
        let project = prov.project_id.as_str();
        let (alice, bob) = seed_merge_users(&ctx.pool, project).await;
        let forward = seed_ready_merge(&ctx, project, alice, bob).await;
        let reverse = seed_ready_merge(&ctx, project, bob, alice).await;
        let (left, right) = tokio::join!(
            confirm_seeded_merge(&ctx, project, &forward),
            confirm_seeded_merge(&ctx, project, &reverse)
        );
        assert!(
            matches!(
                (left.0, right.0),
                (StatusCode::OK, StatusCode::CONFLICT) | (StatusCode::CONFLICT, StatusCode::OK)
            ),
            "{left:?}; {right:?}"
        );
        let tombstones: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM user_merge_tombstones WHERE project_id=$1::uuid",
        )
        .bind(project)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert_eq!(tombstones, 1);

        let (first, second) = seed_merge_users(&ctx.pool, project).await;
        sqlx::query("WITH apps AS (INSERT INTO applications(project_id,id,public_id,name)
            SELECT $1::uuid,gen_random_uuid(),'app_cap_'||n,n::text FROM generate_series(1,65) n RETURNING id,name)
            INSERT INTO application_user_bindings(project_id,application_id,user_id)
            SELECT $1::uuid,id,CASE WHEN name::int<=33 THEN $2 ELSE $3 END FROM apps")
            .bind(project).bind(first).bind(second).execute(&ctx.pool).await.unwrap();
        let capped = seed_ready_merge(&ctx, project, first, second).await;
        let (status, conflict) = confirm_seeded_merge(&ctx, project, &capped).await;
        assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
        let stored: (String, bool) = sqlx::query_as("SELECT status,completed_at IS NOT NULL FROM identity_mutation_intents WHERE id=$1::uuid")
            .bind(capped).fetch_one(&ctx.pool).await.unwrap();
        assert_eq!(stored, ("cancelled".to_owned(), true));
        let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM application_user_bindings WHERE project_id=$1::uuid AND user_id=$2")
            .bind(project).bind(second).fetch_one(&ctx.pool).await.unwrap();
        assert_eq!(remaining, 32);
    }

    async fn current_user(ctx: &E2eContext, prov: &Provisioned, tokens: &Value) -> Value {
        let bearer = format!("Bearer {}", tokens["access_token"].as_str().unwrap());
        let (st, _, me) = call(
            &ctx.auth,
            Method::GET,
            &format!("/v1/projects/{}/auth/users/me", prov.project_public),
            &[
                ("authorization", &bearer),
                ("origin", "https://app.example"),
            ],
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{me}");
        me
    }

    #[tokio::test]
    async fn full_cross_track_control_runtime_server_mutation_and_webhook_flow() {
        let Some((_container, pool)) = outbox::tests::postgres().await else {
            return;
        };
        let ctx = build_e2e_context(pool);
        let prov = provision_project(&ctx).await;
        let wh_secret = activate_webhook(&ctx, &prov).await;

        let alice_tokens = sign_in_github(
            &ctx.auth,
            &prov.project_public,
            &prov.app_public,
            &prov.publishable_key,
            "code-alice",
        )
        .await;
        let created = receive_webhook(&ctx, &wh_secret).await;
        assert_eq!(created["event_type"], "user.projection.created");
        assert_eq!(created["project_id"], prov.project_public);
        assert_eq!(created["application_id"], prov.app_public);
        assert_eq!(created["projection"]["display_name"], "Alice");
        assert_eq!(created["projection"]["verified_email"], "alice@example.com");
        let bob_tokens = sign_in_github(
            &ctx.auth,
            &prov.project_public,
            &prov.app_public,
            &prov.publishable_key,
            "code-bob",
        )
        .await;

        let bob_event = receive_webhook(&ctx, &wh_secret).await;
        assert_eq!(bob_event["event_type"], "user.projection.created");
        let me = current_user(&ctx, &prov, &alice_tokens).await;
        let alice_id = me["user_id"].as_str().unwrap().to_owned();
        assert_eq!(me["projection"]["display_name"], "Alice");
        assert_eq!(me["projection"]["verified_email"], "alice@example.com");
        let bob_me = current_user(&ctx, &prov, &bob_tokens).await;
        let bob_id = bob_me["user_id"].as_str().unwrap().to_owned();

        let srv = [("authorization", prov.server_auth.as_str())];
        let (st, _, intro) = call(
            &ctx.auth,
            Method::POST,
            &format!("/v1/projects/{}/tokens/introspect", prov.project_id),
            &srv,
            Some(json!({
                "token": alice_tokens["access_token"],
                "expected_application_id": prov.app_public,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{intro}");
        assert_eq!(intro["active"], true, "{intro}");
        assert_eq!(intro["user_id"], alice_id);
        assert_eq!(intro["application_id"], prov.app_id);

        let (st, _, projection) = call(
            &ctx.auth,
            Method::GET,
            &format!(
                "/v1/projects/{}/applications/{}/users/{alice_id}",
                prov.project_id, prov.app_id
            ),
            &srv,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{projection}");
        assert_eq!(projection["verified_email"], "alice@example.com");

        let touched: bool = sqlx::query_scalar(
            "SELECT last_used_at IS NOT NULL FROM project_server_keys WHERE project_id=$1::uuid",
        )
        .bind(&prov.project_id)
        .fetch_one(&ctx.pool)
        .await
        .unwrap();
        assert!(touched);

        sign_in_github(
            &ctx.auth,
            &prov.project_public,
            &prov.app_public,
            &prov.publishable_key,
            "code-alice-2",
        )
        .await;
        let updated = receive_webhook(&ctx, &wh_secret).await;
        assert_eq!(updated["event_type"], "user.projection.updated");
        assert_eq!(updated["user_id"], alice_id);
        assert_eq!(updated["projection_revision"], 2);
        assert_eq!(updated["user_revision"], 2);
        assert_eq!(updated["projection"]["display_name"], "Alice Updated");
        assert_eq!(
            updated["projection"]["verified_email"],
            "new-alice@example.com"
        );
        verify_merge_flow(&ctx, &prov, &alice_id, &bob_id).await;

        assert_no_retention_work(&ctx.pool).await;
    }

    async fn assert_no_retention_work(pool: &PgPool) {
        let report = maintenance::prune(
            pool,
            PruneOptions::default(),
            &crate::telemetry::Metrics::default(),
        )
        .await
        .unwrap();
        assert_eq!(report.auth_interactions, 0);
        assert_eq!(report.identity_mutation_intents, 0);
    }
}

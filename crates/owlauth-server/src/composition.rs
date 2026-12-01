use std::{net::SocketAddr, sync::Arc};

use axum::Router;
use owlauth_key_provider::{ProviderFormatVersion, ProviderId};
use owlauth_types::control::ServiceDescriptor;
use tokio::net::TcpListener;

use crate::{
    ActiveProvider, ProviderCompositionError, ProviderRegistrations,
    config::Config,
    crypto::SoftwareCustodyProvider,
    db::{
        migrate::{MigrationMode, migrate},
        pool::DatabasePools,
    },
    error::{AppError, ErrorKind},
    http,
    providers::egress::EgressGuard,
};

pub(crate) async fn run(
    config: Config,
    custom: Option<ProviderRegistrations>,
) -> Result<(), AppError> {
    let registrations = custom
        .map_or_else(|| bundled(&config), Ok)
        .map_err(provider_error)?;
    registrations
        .validate_for_mode(config.mode)
        .map_err(provider_error)?;
    // Validate common TLS/DNS configuration before serving. Adapters are attached in Wave 2.
    let extra_ca = config
        .egress_ca_path
        .as_ref()
        .map(std::fs::read)
        .transpose()
        .map_err(|cause| {
            AppError::new(ErrorKind::Invalid, "read egress CA file").with_cause(cause)
        })?;
    let _egress = EgressGuard::new(
        config.egress_timeout,
        extra_ca.as_deref(),
        config.allow_http_loopback_providers,
    )?;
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
    let pools = DatabasePools::connect(&config.pg).await?;
    let auth = match (pools.runtime, pools.server) {
        (Some(runtime), Some(server)) => {
            let listener = bind(config.auth_listen).await?;
            Some((
                listener,
                http::runtime::router(runtime, server, config.request_timeout),
            ))
        }
        _ => None,
    };
    let control = match (pools.control, config.control_api_key) {
        (Some(control), Some(key)) => {
            let listener = bind(config.control_listen).await?;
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
            Some((
                listener,
                http::control::router(control, key, descriptor, config.request_timeout),
            ))
        }
        _ => None,
    };
    tracing::info!(mode = ?config.mode, auth_url = %config.auth_url, control_url = %config.control_url, mcp_requested = config.control_mcp_enabled, "OwlAuth listeners ready");
    tokio::try_join!(serve(auth), serve(control))?;
    Ok(())
}

async fn bind(address: SocketAddr) -> Result<TcpListener, AppError> {
    TcpListener::bind(address)
        .await
        .map_err(|cause| AppError::new(ErrorKind::Unavailable, "bind listener").with_cause(cause))
}

async fn serve(listener: Option<(TcpListener, Router)>) -> Result<(), AppError> {
    if let Some((listener, router)) = listener {
        axum::serve(listener, router)
            .with_graceful_shutdown(shutdown())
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

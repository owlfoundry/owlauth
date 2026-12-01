//! `OwlAuth`'s v1 server and custom custody provider entry point.

mod composition;
mod config;
#[allow(
    dead_code,
    reason = "Wave 2 consumes the staged cryptography primitives and provider registries"
)]
mod crypto;
mod db;
#[allow(
    dead_code,
    reason = "Wave 2 HTTP handlers construct the remaining error kinds"
)]
mod error;
mod http;
mod maintenance;
#[allow(
    dead_code,
    reason = "Wave 2 implements the external adapters and consumes their guard"
)]
mod providers;
mod service;
mod workers;

pub use crypto::providers::{ActiveProvider, ProviderCompositionError, ProviderRegistrations};

/// Loads environment configuration and serves the enabled listeners with software custody.
///
/// # Errors
/// Fails on invalid configuration, incompatible `PostgreSQL` history, or listener startup errors.
pub async fn run_from_env() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config = config::Config::from_env()?;
    Box::pin(composition::run(config, None))
        .await
        .map_err(|error| {
            error.log();
            Box::new(error) as _
        })
}

/// Loads environment configuration and serves using explicitly registered custody capabilities.
/// No implicit software provider is substituted into a custom registry.
///
/// # Errors
/// Fails on invalid configuration, incomplete provider registrations, incompatible `PostgreSQL`
/// history, or listener startup errors.
pub async fn run_with_providers_from_env(
    providers: ProviderRegistrations,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let config = config::Config::from_env()?;
    Box::pin(composition::run(config, Some(providers)))
        .await
        .map_err(|error| {
            error.log();
            Box::new(error) as _
        })
}

//! `OwlAuth`'s v1 server and custom custody provider entry point.

mod composition;
mod config;
mod crypto;
mod db;
mod error;
mod http;
mod maintenance;
mod providers;
mod service;
mod telemetry;
mod web_assets;
mod web_manifest;
mod workers;

pub use crypto::providers::{ActiveProvider, ProviderCompositionError, ProviderRegistrations};
pub use maintenance::{PruneOptions, PruneReport};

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

/// Runs one bounded retention-pruning pass against the configured `PostgreSQL` authority.
///
/// # Errors
/// Fails on invalid configuration, invalid batch size, incompatible `PostgreSQL` history, or
/// database errors.
pub async fn run_prune_from_env(
    options: PruneOptions,
) -> Result<PruneReport, Box<dyn std::error::Error + Send + Sync>> {
    let config = config::MaintenanceConfig::from_env()?;
    composition::prune(config, options).await.map_err(|error| {
        error.log();
        Box::new(error) as _
    })
}

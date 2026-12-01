//! Runtime HTTP ownership; Auth's shared listeners combine this with the Server API router.
use axum::{Router, extract::State, routing::get};
use sqlx::PgPool;
use std::time::Duration;

#[derive(Clone)]
struct AuthReadiness {
    runtime: PgPool,
    server: PgPool,
}

pub(crate) fn router(runtime: PgPool, server: PgPool, timeout: Duration) -> Router {
    let routes = Router::new()
        .route("/health", get(super::health))
        .route("/ready", get(ready))
        .with_state(AuthReadiness { runtime, server });
    super::shell(routes.merge(super::server::router()), false, timeout)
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

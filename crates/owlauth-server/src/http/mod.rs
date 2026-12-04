mod console_session;
pub(crate) mod control;
mod error;
mod mcp;
mod middleware;
pub(crate) mod runtime;
pub(crate) mod server;

use axum::{
    Json, Router,
    extract::Extension,
    extract::Request,
    http::StatusCode,
    middleware::{Next, from_fn},
    response::Response,
};
use owlauth_types::health::{HealthResponse, HealthStatus};
use sqlx::PgPool;
use std::time::Duration;

use crate::error::{AppError, ErrorKind};
use middleware::RequestContext;

#[derive(Clone, Copy, Debug)]
enum Plane {
    Runtime,
    Server,
    Control,
}

fn shell(router: Router, control: bool, timeout: Duration) -> Router {
    router
        .fallback(not_found)
        .layer(from_fn(move |request: Request, next: Next| {
            middleware::request(request, next, control, timeout)
        }))
}

async fn not_found(Extension(ctx): Extension<RequestContext>) -> Response {
    error::response(
        &AppError::new(ErrorKind::NotFound, "HTTP route"),
        ctx.plane,
        &ctx.id,
    )
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: HealthStatus::Ok,
    })
}

fn readiness(ok: bool) -> (StatusCode, Json<HealthResponse>) {
    if ok {
        (
            StatusCode::OK,
            Json(HealthResponse {
                status: HealthStatus::Ok,
            }),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(HealthResponse {
                status: HealthStatus::Unavailable,
            }),
        )
    }
}

async fn pool_ready(pool: &PgPool) -> Result<(), AppError> {
    sqlx::query("SELECT 1")
        .execute(pool)
        .await
        .map_err(|error| AppError::from(error).at("database readiness"))?;
    Ok(())
}

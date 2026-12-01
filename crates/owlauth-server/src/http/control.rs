//! Control HTTP ownership. The operator bearer never enters Auth HTTP state.
use axum::{
    Json, Router,
    extract::{Extension, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use owlauth_types::control::{ServiceDescriptor, SystemCapabilities};
use sqlx::PgPool;
use std::time::Duration;

use super::{Plane, middleware::RequestContext};
use crate::{
    config::ControlApiKey,
    error::{AppError, ErrorKind},
};

#[derive(Clone)]
struct ControlState {
    pool: PgPool,
    key: ControlApiKey,
    descriptor: ServiceDescriptor,
}

pub(crate) fn router(
    pool: PgPool,
    key: ControlApiKey,
    descriptor: ServiceDescriptor,
    timeout: Duration,
) -> Router {
    let routes = Router::new()
        .route("/health", get(super::health))
        .route("/ready", get(ready))
        .route("/.well-known/owlauth", get(discovery))
        .route("/v1/system", get(system))
        .with_state(ControlState {
            pool,
            key,
            descriptor,
        });
    super::shell(routes, true, timeout)
}

async fn ready(State(state): State<ControlState>) -> impl IntoResponse {
    let result = super::pool_ready(&state.pool).await;
    if let Err(error) = &result {
        error.log();
    }
    super::readiness(result.is_ok())
}

async fn discovery(State(state): State<ControlState>) -> Json<ServiceDescriptor> {
    Json(state.descriptor)
}

async fn system(
    State(state): State<ControlState>,
    Extension(ctx): Extension<RequestContext>,
    headers: HeaderMap,
) -> Response {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|header| header.to_str().ok())
        .and_then(|header| header.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, credential)| credential);
    if !bearer.is_some_and(|bearer| state.key.matches(bearer)) {
        return super::error::response(
            &AppError::new(ErrorKind::Unauthorized, "Control credential"),
            Plane::Control,
            &ctx.id,
        );
    }
    Json(SystemCapabilities {
        deployment_id: state.descriptor.instance_id,
        api_version: "v1".into(),
        capabilities: vec!["health".into(), "discovery".into(), "system".into()],
    })
    .into_response()
}

use std::time::Duration;

use axum::{extract::Request, http::header, middleware::Next, response::Response};
use tracing::Instrument as _;
use uuid::Uuid;

use super::{Plane, error};
use crate::error::{AppError, ErrorKind};

#[derive(Clone)]
pub(super) struct RequestContext {
    pub(super) id: String,
    pub(super) plane: Plane,
}

pub(super) async fn request(
    mut request: Request,
    next: Next,
    control: bool,
    deadline: Duration,
) -> Response {
    let id = Uuid::new_v4().to_string();
    let plane = if control {
        Plane::Control
    } else {
        let path = request.uri().path();
        let mut segments = path.split('/');
        if matches!(
            (
                segments.nth(1),
                segments.next(),
                segments.next(),
                segments.next()
            ),
            (
                Some("v1"),
                Some("projects"),
                Some(_),
                Some("users" | "applications" | "tokens")
            )
        ) {
            Plane::Server
        } else {
            Plane::Runtime
        }
    };
    request.extensions_mut().insert(RequestContext {
        id: id.clone(),
        plane,
    });
    // Query strings and path segments can contain proof credentials; log neither.
    let span = tracing::info_span!("request", request_id = %id, plane = ?plane, method = %request.method());
    async move {
        let mut response = tokio::time::timeout(deadline, next.run(request))
            .await
            .unwrap_or_else(|_| {
                error::response(
                    &AppError::new(ErrorKind::Unavailable, "request deadline"),
                    plane,
                    &id,
                )
            });
        response
            .headers_mut()
            .insert("x-request-id", id.parse().expect("UUID is a valid header"));
        response
            .headers_mut()
            .entry(header::CACHE_CONTROL)
            .or_insert_with(|| "no-store".parse().expect("fixed cache directive"));
        response.headers_mut().insert(
            "x-content-type-options",
            "nosniff".parse().expect("fixed cache directive"),
        );
        response
    }
    .instrument(span)
    .await
}

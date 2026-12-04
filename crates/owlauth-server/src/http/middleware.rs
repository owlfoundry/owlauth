use std::time::{Duration, Instant};

use axum::{
    extract::{MatchedPath, Request},
    http::{Method, header},
    middleware::Next,
    response::Response,
};
use tracing::Instrument as _;
use uuid::Uuid;

use super::{Plane, error};
use crate::{
    error::{AppError, ErrorKind},
    telemetry::{HttpLabels, Metrics},
};

#[derive(Clone)]
pub(super) struct RequestContext {
    pub(super) id: String,
    pub(super) plane: Plane,
    pub(super) metrics: Metrics,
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
    let metrics = request
        .extensions()
        .get::<Metrics>()
        .cloned()
        .unwrap_or_default();
    let matched = request.extensions().get::<MatchedPath>().cloned();
    let method = bounded_method(request.method());
    request.extensions_mut().insert(RequestContext {
        id: id.clone(),
        plane,
        metrics: metrics.clone(),
    });
    // Query strings and path segments can contain proof credentials; log neither.
    let span = tracing::info_span!("request", request_id = %id, plane = ?plane, method = %request.method());
    async move {
        let start = Instant::now();
        let plane_label = match plane {
            Plane::Runtime => "runtime",
            Plane::Server => "server",
            Plane::Control => "control",
        };
        let _in_flight = metrics.begin_request(plane_label);
        let result = tokio::time::timeout(deadline, next.run(request)).await;
        let timed_out = result.is_err();
        let mut response = result.unwrap_or_else(|_| {
            error::response(
                &AppError::new(ErrorKind::Unavailable, "request deadline"),
                plane,
                &id,
            )
        });
        let path = matched.as_ref().map(MatchedPath::as_str);
        let (route, group) = route_labels(plane, path);
        if path == Some("/ready") && matches!(method, "GET" | "HEAD") {
            let listener = if control { "control" } else { "auth" };
            metrics.readiness(listener, response.status().is_success());
        }
        metrics.http_request(
            HttpLabels {
                plane: plane_label,
                method,
                route,
                group,
            },
            response.status().as_u16(),
            timed_out,
            start.elapsed(),
        );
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

fn bounded_method(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        Method::HEAD => "HEAD",
        _ => "OTHER",
    }
}

fn route_labels(plane: Plane, path: Option<&str>) -> (&str, &'static str) {
    let Some(path) = path else {
        return ("unmatched", "other");
    };
    if path.starts_with("/auth/assets") || path.starts_with("/console/assets") {
        return (
            "assets",
            if matches!(plane, Plane::Control) {
                "control_ui"
            } else {
                "auth_ui"
            },
        );
    }
    let group = match (plane, path) {
        (_, "/health" | "/ready") => "health",
        (Plane::Control, "/mcp") => "control_mcp",
        (Plane::Control, "/" | "/console" | "/console/" | "/console/{*path}") => "control_ui",
        (Plane::Control, p) if p.starts_with("/v1/maintenance/") => "control_maintenance",
        (Plane::Control, _) => "control_api",
        (Plane::Server, "/v1/projects/{project_id}/tokens/introspect") => "server_introspect",
        (Plane::Server, _) => "server_users",
        (Plane::Runtime, "/internal/maintenance/drain") => "control_maintenance",
        (Plane::Runtime, p) if p.ends_with("/.well-known/jwks.json") => "auth_jwks",
        (Plane::Runtime, p) if p.starts_with("/projects/{project}/auth/callback/") => {
            "auth_callback"
        }
        (Plane::Runtime, p) if p.contains("/identity-mutations/") => "identity_mutation",
        (Plane::Runtime, p) if p.starts_with("/auth/") => "auth_ui",
        (Plane::Runtime, p) if p.contains("/email/") => "auth_email",
        (Plane::Runtime, p) if p.ends_with("/login/start") || p.ends_with("/provider") => {
            "auth_login"
        }
        (Plane::Runtime, p)
            if p.contains("/sessions/")
                || p.contains("/session/")
                || p.contains("/browser-logout/")
                || p.ends_with("/users/me")
                || p.ends_with("/handoff/exchange") =>
        {
            "auth_session"
        }
        _ => "other",
    };
    (path, group)
}

#[cfg(test)]
mod tests {
    use axum::{Extension, Router, body::Body, http::StatusCode, routing::get};
    use tower::ServiceExt as _;

    use super::*;
    use crate::telemetry::tests::Capture;

    #[tokio::test]
    async fn deadlines_and_fallbacks_use_bounded_request_labels() {
        let capture = Capture::start().await;
        let endpoints = Router::new()
            .route("/slow/{id}", get(std::future::pending::<()>))
            .route("/ready", get(std::future::pending::<()>));
        let router = crate::http::shell(endpoints, false, Duration::from_millis(25))
            .layer(Extension(capture.metrics()));
        let id = Uuid::new_v4();
        for (method, path, status) in [
            (
                "GET",
                format!("/slow/{id}?proof=unlogged"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            ("CUSTOM", format!("/missing/{id}"), StatusCode::NOT_FOUND),
            ("GET", "/ready".into(), StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let req = Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap();
            assert_eq!(router.clone().oneshot(req).await.unwrap().status(), status);
        }
        let snapshot = capture.finish().await;
        for (metric, labels, value) in [
            (
                "owlauth_http_requests_total",
                vec![("route", "/slow/{id}"), ("status_class", "5xx")],
                1.0,
            ),
            (
                "owlauth_http_requests_total",
                vec![("route", "unmatched"), ("method", "OTHER")],
                1.0,
            ),
            (
                "owlauth_http_request_timeouts_total",
                vec![("plane", "runtime")],
                2.0,
            ),
            (
                "owlauth_readiness_checks_total",
                vec![("plane", "auth"), ("result", "error")],
                1.0,
            ),
            (
                "owlauth_http_requests_in_flight",
                vec![("plane", "runtime")],
                0.0,
            ),
        ] {
            assert_eq!(snapshot.value(metric, &labels), Some(value));
        }
        assert!(!snapshot.has_label_fragment(&id.to_string()));
        assert!(!snapshot.has_label_fragment("unlogged"));
    }
}

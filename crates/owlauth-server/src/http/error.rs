use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use owlauth_types::{
    control::ProblemDetails,
    runtime::RuntimeError,
    server::{ServerError, ServerErrorCode},
};

use super::Plane;
use crate::error::{AppError, ErrorKind};

pub(super) fn response(error: &AppError, plane: Plane, request_id: &str) -> Response {
    error.log();
    let (status, code, server_code, message) = match error.kind() {
        ErrorKind::Invalid => (
            StatusCode::BAD_REQUEST,
            "invalid_request",
            ServerErrorCode::InvalidRequest,
            "Invalid request",
        ),
        ErrorKind::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            ServerErrorCode::Unauthorized,
            "Invalid or missing credentials",
        ),
        ErrorKind::Forbidden => (
            StatusCode::FORBIDDEN,
            "forbidden",
            ServerErrorCode::Forbidden,
            "Access denied",
        ),
        ErrorKind::NotFound => (
            StatusCode::NOT_FOUND,
            "not_found",
            ServerErrorCode::NotFound,
            "Resource not found",
        ),
        ErrorKind::Conflict => (
            StatusCode::CONFLICT,
            "conflict",
            ServerErrorCode::Conflict,
            "Request conflicts with current state",
        ),
        ErrorKind::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            ServerErrorCode::Unavailable,
            "Service temporarily unavailable",
        ),
        ErrorKind::Internal => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            ServerErrorCode::Internal,
            "Internal server error",
        ),
    };
    let mut response = match plane {
        Plane::Runtime => (
            status,
            Json(RuntimeError {
                code: code.into(),
                message: message.into(),
                request_id: request_id.into(),
            }),
        )
            .into_response(),
        Plane::Server => (
            status,
            Json(ServerError {
                code: server_code,
                message: message.into(),
                request_id: request_id.into(),
            }),
        )
            .into_response(),
        Plane::Control => (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(ProblemDetails {
                type_uri: format!("urn:owlauth:control:{code}"),
                code: code.into(),
                title: message.into(),
                status: status.as_u16(),
                detail: message.into(),
                request_id: request_id.into(),
            }),
        )
            .into_response(),
    };
    if status == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            "Bearer".parse().expect("fixed bearer challenge"),
        );
    }
    response
}

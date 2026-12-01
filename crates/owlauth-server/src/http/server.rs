//! Server API HTTP ownership. Wave 2 adds a concrete state and the project-key admission layer.
use axum::Router;

pub(super) fn router() -> Router {
    Router::new()
}

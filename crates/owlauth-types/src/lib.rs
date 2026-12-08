//! Public request, response, and `OpenAPI` 3.1 contracts for the three `OwlAuth` planes.

mod contract;

macro_rules! request {
    ($name:ident { $($(#[$attribute:meta])* $field:ident : $type:ty),* $(,)? }) => {
        #[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
        #[serde(deny_unknown_fields)]
        pub struct $name { $($(#[$attribute])* pub $field: $type),* }
    };
}

macro_rules! response {
    ($name:ident { $($(#[$attribute:meta])* $field:ident : $type:ty),* $(,)? }) => {
        #[derive(Clone, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
        pub struct $name { $($(#[$attribute])* pub $field: $type),* }
    };
}

macro_rules! values {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
    };
}

macro_rules! page {
    ($name:ident, $resource:ty) => {
        response!($name { items: Vec<$resource>, next_cursor: Option<String> });
    };
}

// Method, path, operation ID, credential, success code, request, response, query parameters.
macro_rules! routes {
    ($api:ident; $($method:ident $path:expr, $id:literal, $auth:expr, $status:literal, $request:tt => $response:tt $(, $query:expr)?;)*) => {
        $(
            let request = routes!(@schema $api $request);
            let response = routes!(@schema $api $response);
            $api.operation(
                utoipa::openapi::path::HttpMethod::$method, $path, $id, $auth, $status,
                request, response, routes!(@query $($query)?),
            );
        )*
    };
    (@query) => { &[] };
    (@query $query:expr) => { $query };
    (@schema $api:ident _) => { None };
    (@schema $api:ident $ty:ident) => { Some($api.schema::<$ty>()) };
}

pub mod control;
pub mod export;
pub mod health;
pub mod presentation;
pub mod runtime;
pub mod server;

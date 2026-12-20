#![forbid(unsafe_code)]

//! Async, storage-free Project Auth client for `OwlAuth` Runtime.

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

mod client;
mod error;
mod models;
mod transport;

pub use client::{
    BrowserLogoutOptions, Client, ClientConfig, StartLoginOptions, pkce_challenge,
    validate_callback,
};
pub use error::OwlAuthError;
pub use models::{
    CurrentUser, EmailProofMode, HostedNavigation, JwksDocument, PendingLogin, ProviderKind,
    PublicApplicationConfig, PublicJwk, PublicProvider, SessionGrant, SessionTokens,
    UserProjection, ValidatedCallback,
};
pub use transport::{HttpMethod, HttpRequest, HttpResponse, Transport};

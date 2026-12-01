pub(crate) mod egress;
pub(crate) mod github;
pub(crate) mod oidc;
pub(crate) mod smtp;
pub(crate) mod webhook_http;

use async_trait::async_trait;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

use crate::{error::AppError, providers::egress::EgressPolicy};

/// Supplies verified subject and bounded profile data only. No upstream credentials are returned.
#[async_trait]
pub(crate) trait UpstreamProviderClient: Send + Sync {
    async fn preflight(
        &self,
        kind: owlauth_types::control::ProviderKind,
        issuer: &Url,
        policy: &EgressPolicy,
    ) -> Result<(), AppError>;

    async fn authorization_url(
        &self,
        request: UpstreamAuthRequest,
        policy: &EgressPolicy,
    ) -> Result<Url, AppError>;

    async fn verify(
        &self,
        request: UpstreamProof,
        policy: &EgressPolicy,
    ) -> Result<UpstreamIdentity, AppError>;
}

pub(crate) struct UpstreamAuthRequest {
    pub kind: owlauth_types::control::ProviderKind,
    pub issuer: Url,
    pub client_id: String,
    pub callback_uri: Url,
    pub scopes: Vec<String>,
    pub state: String,
    pub pkce_challenge: String,
    pub nonce: Option<String>,
}

pub(crate) struct UpstreamProof {
    pub kind: owlauth_types::control::ProviderKind,
    pub issuer: Url,
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub callback_uri: Url,
    pub required_scopes: Vec<String>,
    pub code: Zeroizing<String>,
    pub pkce_verifier: Zeroizing<String>,
    pub expected_nonce: Option<String>,
}

pub(crate) struct UpstreamIdentity {
    pub issuer: String,
    pub subject: String,
    pub name: Option<String>,
    pub avatar_url: Option<Url>,
    pub locale: Option<String>,
    pub verified_email: Option<String>,
}

/// Distinguishes pre-DATA failures (safe to retry) from post-DATA ambiguity (relay may have accepted).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MailOutcome {
    Sent,
    PreDataTransient,
    PostDataAmbiguous,
    Permanent,
}

#[async_trait]
pub(crate) trait MailTransport: Send + Sync {
    async fn send(
        &self,
        target: SmtpTarget,
        message: lettre::Message,
        policy: &EgressPolicy,
    ) -> Result<MailOutcome, AppError>;
}

pub(crate) struct SmtpTarget {
    pub hostname: String,
    pub port: u16,
    pub implicit_tls: bool,
    pub envelope_from: String,
    pub recipient: String,
    pub credentials: Option<(String, Zeroizing<String>)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WebhookOutcome {
    Delivered(u16),
    Transient(Option<u16>),
    Ambiguous,
    Permanent(Option<u16>),
}

#[async_trait]
pub(crate) trait WebhookTransport: Send + Sync {
    async fn deliver(
        &self,
        target: Url,
        headers: reqwest::header::HeaderMap,
        body: Vec<u8>,
        policy: &EgressPolicy,
    ) -> Result<WebhookOutcome, AppError>;
}

pub(crate) trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

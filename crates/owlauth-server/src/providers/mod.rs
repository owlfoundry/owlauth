pub(crate) mod egress;
pub(crate) mod github;
pub(crate) mod oidc;
pub(crate) mod smtp;
pub(crate) mod webhook_http;

use async_trait::async_trait;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

use crate::error::AppError;

/// Supplies verified subject and bounded profile data only. No upstream credentials are returned.
#[async_trait]
pub(crate) trait UpstreamProviderClient: Send + Sync {
    async fn verify(&self, request: UpstreamProof) -> Result<UpstreamIdentity, AppError>;
}

pub(crate) struct UpstreamProof {
    pub issuer: Url,
    pub client_id: String,
    pub client_secret: Zeroizing<String>,
    pub callback_uri: Url,
    pub code: Zeroizing<String>,
    pub pkce_verifier: Zeroizing<String>,
    pub expected_nonce: Option<String>,
}

pub(crate) struct UpstreamIdentity {
    pub issuer: String,
    pub subject: String,
    pub name: Option<String>,
    pub avatar_url: Option<Url>,
    pub verified_email: Option<String>,
}

#[async_trait]
pub(crate) trait MailTransport: Send + Sync {
    async fn send(&self, target: SmtpTarget, message: lettre::Message) -> Result<(), AppError>;
}

pub(crate) struct SmtpTarget {
    pub hostname: String,
    pub port: u16,
    pub implicit_tls: bool,
    pub credentials: Option<(String, Zeroizing<String>)>,
}

#[async_trait]
pub(crate) trait WebhookTransport: Send + Sync {
    async fn deliver(
        &self,
        target: Url,
        headers: reqwest::header::HeaderMap,
        body: Vec<u8>,
    ) -> Result<u16, AppError>;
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

use async_trait::async_trait;
use reqwest::{
    Method,
    header::{ACCEPT_ENCODING, CONTENT_TYPE, HeaderMap},
};
use url::Url;

use super::{
    WebhookOutcome, WebhookTransport,
    egress::{EgressGuard, EgressPolicy},
};
use crate::error::{AppError, ErrorKind};

#[derive(Clone)]
pub(crate) struct WebhookHttpTransport {
    egress: EgressGuard,
}

impl WebhookHttpTransport {
    pub(crate) const fn new(egress: EgressGuard) -> Self {
        Self { egress }
    }
}

#[async_trait]
impl WebhookTransport for WebhookHttpTransport {
    async fn deliver(
        &self,
        target: Url,
        headers: HeaderMap,
        body: Vec<u8>,
        policy: &EgressPolicy,
    ) -> Result<WebhookOutcome, AppError> {
        let request = match self.egress.request(Method::POST, target, policy).await {
            Ok(request) => request,
            Err(error) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Forbidden) => {
                return Ok(WebhookOutcome::Permanent(None));
            }
            Err(error) if error.kind() == ErrorKind::Unavailable => {
                return Ok(WebhookOutcome::Transient(None));
            }
            Err(error) => return Err(error),
        };
        let response = request
            .headers(headers)
            .header(ACCEPT_ENCODING, "identity")
            .header(CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await;
        Ok(match response {
            Ok(response) => match response.status().as_u16() {
                status @ 200..=299 => WebhookOutcome::Delivered(status),
                status @ (408 | 429 | 500..=599) => WebhookOutcome::Transient(Some(status)),
                status => WebhookOutcome::Permanent(Some(status)),
            },
            Err(error) if error.is_timeout() => WebhookOutcome::Ambiguous,
            Err(error) if error.is_connect() => WebhookOutcome::Transient(None),
            Err(_) => WebhookOutcome::Ambiguous,
        })
    }
}

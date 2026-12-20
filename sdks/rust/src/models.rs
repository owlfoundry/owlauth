use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Oidc,
    Github,
    Feishu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailProofMode {
    Otp,
    MagicLink,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PublicProvider {
    pub key: String,
    pub display_name: String,
    pub kind: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PublicApplicationConfig {
    pub project_id: String,
    pub application_id: String,
    pub application_name: String,
    pub providers: Vec<PublicProvider>,
    pub email_proof_modes: Vec<EmailProofMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub x: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct JwksDocument {
    pub keys: Vec<PublicJwk>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct HostedNavigation {
    pub hosted_url: String,
    pub expires_at: String,
}

impl fmt::Debug for HostedNavigation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostedNavigation")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct PendingLogin {
    pub hosted_url: String,
    pub expires_at: String,
    pub redirect_uri: String,
    pub state: String,
    pub pkce_verifier: String,
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin")
            .field("expires_at", &self.expires_at)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedCallback {
    pub handoff_code: String,
}

impl fmt::Debug for ValidatedCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedCallback").finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct SessionTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub token_type: String,
    pub expires_in: u32,
    pub session_expires_at: String,
}

impl fmt::Debug for SessionTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTokens")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("session_expires_at", &self.session_expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[non_exhaustive]
pub struct SessionGrant {
    #[serde(flatten)]
    pub tokens: SessionTokens,
    #[serde(default, deserialize_with = "renewal_capability")]
    pub idle_renewal_available: bool,
}

fn renewal_capability<'de, D: serde::Deserializer<'de>>(reader: D) -> Result<bool, D::Error> {
    Ok(Option::<bool>::deserialize(reader)?.unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct UserProjection {
    pub user_id: String,
    pub revision: i64,
    pub display_name: Option<String>,
    pub picture_url: Option<String>,
    pub locale: Option<String>,
    pub verified_email: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CurrentUser {
    pub project_id: String,
    pub application_id: String,
    pub user_id: String,
    pub projection: UserProjection,
    pub authenticated_at: String,
    pub session_expires_at: String,
}

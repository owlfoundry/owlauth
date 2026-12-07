//! Upstream OIDC discovery, authorization and ID-token verification.
use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use owlauth_types::control::{
    OidcPreflightMetadata, PkceMetadataPolicy, ProviderEndpoint, ProviderEndpointKind,
    ProviderKind, ProviderPkceMetadata, ProviderPreflightDiagnostic,
    ProviderPreflightReason as Reason, ProviderPreflightResult, ProviderPreflightStage as Stage,
    TokenEndpointAuthMethod,
};
use reqwest::{Method, RequestBuilder, StatusCode, header};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use subtle::ConstantTimeEq;
use tokio::{sync::Mutex, time::Instant};
use url::Url;
use zeroize::Zeroizing;

use super::{
    Clock, OidcOptions, UpstreamAuthRequest, UpstreamIdentity, UpstreamProof,
    UpstreamProviderClient,
    egress::{EgressGuard, EgressPolicy},
    feishu, github,
};
use crate::{
    error::{AppError, ErrorKind},
    telemetry::Metrics,
};

const CACHE_TTL: Duration = Duration::from_mins(5);
const UNKNOWN_KEY_COOLDOWN: Duration = Duration::from_secs(30);
const CACHE_CAPACITY: usize = 256;
const BODY_LIMIT: usize = 64 * 1024;
const ID_TOKEN_ALGORITHMS: [(Algorithm, &str); 9] = [
    (Algorithm::RS256, "RS256"),
    (Algorithm::RS384, "RS384"),
    (Algorithm::RS512, "RS512"),
    (Algorithm::PS256, "PS256"),
    (Algorithm::PS384, "PS384"),
    (Algorithm::PS512, "PS512"),
    (Algorithm::ES256, "ES256"),
    (Algorithm::ES384, "ES384"),
    (Algorithm::EdDSA, "EdDSA"),
];
pub(crate) const CLOCK_SKEW: i64 = 60;

type CacheKey = (Url, Option<Vec<String>>, Vec<ipnet::IpNet>);

/// Shared by Runtime and Control; each request carries the Project's own policy.
pub(crate) struct UpstreamRouter {
    guard: EgressGuard,
    clock: Arc<dyn Clock>,
    cache: Mutex<HashMap<CacheKey, CachedIssuer>>,
    metrics: Metrics,
}

struct CachedIssuer {
    used_at: Instant,
    entry: Arc<Mutex<IssuerCache>>,
}

#[derive(Default)]
struct IssuerCache {
    discovery: Option<(Instant, Arc<Discovery>)>,
    keys: Option<(Instant, Vec<Jwk>)>,
    next_unknown_refresh: Option<Instant>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    userinfo_endpoint: Option<Value>,
    response_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
    alg: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    scope: Option<String>,
    access_token: Option<Value>,
    token_type: Option<Value>,
}

#[derive(Deserialize)]
struct ProtectedHeader {
    alg: Algorithm,
    #[serde(default, deserialize_with = "present")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "reject_extension")]
    #[serde(rename = "crit")]
    _crit: (),
    #[serde(default, deserialize_with = "reject_extension")]
    #[serde(rename = "b64")]
    _b64: (),
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn reject_extension<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom(
        "unsupported protected JWT extension",
    ))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: i64,
    iat: i64,
    nbf: Option<i64>,
    auth_time: Option<i64>,
    nonce: String,
    #[serde(flatten)]
    profile: ProfileClaims,
}

// Optional profile attributes cannot turn a valid identity proof into an invalid one.
#[derive(Default, Deserialize)]
struct ProfileClaims {
    name: Option<Value>,
    picture: Option<Value>,
    locale: Option<Value>,
    email: Option<Value>,
    email_verified: Option<Value>,
}

#[derive(Deserialize)]
struct UserInfo {
    sub: Option<Value>,
    #[serde(flatten)]
    profile: ProfileClaims,
}

impl Discovery {
    fn algorithms(&self) -> impl Iterator<Item = (Algorithm, &'static str)> + '_ {
        ID_TOKEN_ALGORITHMS
            .into_iter()
            .filter(|(_, name)| contains(&self.id_token_signing_alg_values_supported, name))
    }

    fn pkce_metadata(&self) -> ProviderPkceMetadata {
        match &self.code_challenge_methods_supported {
            None => ProviderPkceMetadata::Omitted,
            Some(methods) if contains(methods, "S256") => ProviderPkceMetadata::S256,
            Some(_) => ProviderPkceMetadata::Unsupported,
        }
    }

    fn token_auth_methods(&self) -> impl Iterator<Item = TokenEndpointAuthMethod> + '_ {
        // Keep the existing auto ordering when both methods are advertised.
        [
            TokenEndpointAuthMethod::ClientSecretPost,
            TokenEndpointAuthMethod::ClientSecretBasic,
        ]
        .into_iter()
        .filter(|method| match &self.token_endpoint_auth_methods_supported {
            Some(methods) => contains(methods, OidcOptions::auth_name(*method)),
            None => *method == TokenEndpointAuthMethod::ClientSecretBasic,
        })
    }

    fn token_auth(&self, configured: TokenEndpointAuthMethod) -> Option<TokenEndpointAuthMethod> {
        self.token_auth_methods()
            .find(|method| configured == TokenEndpointAuthMethod::Auto || configured == *method)
    }

    fn issue(&self, issuer: &Url, options: OidcOptions) -> Option<Reason> {
        // `Url` adds a slash to a bare origin. Keep the discovered issuer string for ID tokens
        // and identity storage; this exception does not normalize issuer paths or token claims.
        let issuer_matches = self.issuer == issuer.as_str()
            || (issuer.path() == "/"
                && Some(self.issuer.as_str()) == issuer.as_str().strip_suffix('/'));
        if !issuer_matches {
            Some(Reason::IssuerMismatch)
        } else if !contains(&self.response_types_supported, "code") {
            Some(Reason::AuthorizationCodeUnsupported)
        } else if self.algorithms().next().is_none() {
            Some(Reason::NoSupportedSigningAlgorithm)
        } else if self.pkce_metadata() == ProviderPkceMetadata::Unsupported {
            Some(Reason::PkceS256Unsupported)
        } else if self.pkce_metadata() == ProviderPkceMetadata::Omitted
            && options.pkce != PkceMetadataPolicy::OperatorVerifiedS256
        {
            Some(Reason::PkceMetadataOmitted)
        } else if self.token_auth(options.token_auth).is_none() {
            Some(Reason::TokenAuthMethodUnsupported)
        } else {
            None
        }
    }

    fn userinfo_url(&self) -> Option<Url> {
        self.userinfo_endpoint
            .as_ref()?
            .as_str()
            .and_then(|value| Url::parse(value).ok())
    }

    fn endpoints<'a>(
        &'a self,
        userinfo: Option<&'a Url>,
    ) -> impl Iterator<Item = (ProviderEndpointKind, &'a Url)> {
        [
            (
                ProviderEndpointKind::Authorization,
                &self.authorization_endpoint,
            ),
            (ProviderEndpointKind::Token, &self.token_endpoint),
            (ProviderEndpointKind::Jwks, &self.jwks_uri),
        ]
        .into_iter()
        .chain(userinfo.map(|url| (ProviderEndpointKind::Userinfo, url)))
    }

    fn preflight_metadata(&self, issuer: &Url) -> OidcPreflightMetadata {
        let userinfo = self.userinfo_url();
        OidcPreflightMetadata {
            issuer: if self.issuer == issuer.as_str()
                || Some(self.issuer.as_str()) == issuer.as_str().strip_suffix('/')
            {
                self.issuer.clone()
            } else {
                issuer.as_str().to_owned()
            },
            endpoints: self
                .endpoints(userinfo.as_ref())
                .filter_map(|(kind, url)| {
                    if !matches!(url.scheme(), "http" | "https") || url.host().is_none() {
                        return None;
                    }
                    let origin = url.origin().ascii_serialization();
                    Some(ProviderEndpoint {
                        kind,
                        url: format!("{origin}{}", url.path()),
                        origin,
                    })
                })
                .collect(),
            signing_algorithms: self.algorithms().map(|(_, name)| name.to_owned()).collect(),
            token_auth_methods: self.token_auth_methods().collect(),
            pkce_metadata: self.pkce_metadata(),
            has_userinfo: self.userinfo_endpoint.is_some(),
        }
    }
}

impl UpstreamRouter {
    pub(crate) fn new(guard: EgressGuard, clock: Arc<dyn Clock>, metrics: Metrics) -> Self {
        Self {
            guard,
            clock,
            cache: Mutex::default(),
            metrics,
        }
    }

    async fn observe<T>(
        &self,
        kind: ProviderKind,
        operation: &'static str,
        future: impl Future<Output = Result<T, AppError>>,
    ) -> Result<T, AppError> {
        let start = std::time::Instant::now();
        let result = future.await;
        let provider = match kind {
            ProviderKind::Oidc => "oidc",
            ProviderKind::Github => "github",
            ProviderKind::Feishu => "feishu",
        };
        let outcome = match result.as_ref().err().map(AppError::kind) {
            None => "success",
            Some(ErrorKind::Unavailable) => "unavailable",
            Some(ErrorKind::Internal) => "internal",
            Some(_) => "invalid",
        };
        self.metrics.upstream(provider, operation, outcome, start);
        result
    }

    async fn entry(
        &self,
        issuer: &Url,
        policy: &EgressPolicy,
    ) -> Result<Arc<Mutex<IssuerCache>>, AppError> {
        let mut origins = policy.origins.clone();
        if let Some(origins) = &mut origins {
            origins.sort_unstable();
            origins.dedup();
        }
        let mut addresses = policy.ip_allowlist.clone();
        addresses.sort_unstable();
        addresses.dedup();
        let key = (issuer.clone(), origins, addresses);
        let mut cache = self.cache.lock().await;
        if let Some(cached) = cache.get_mut(&key) {
            cached.used_at = Instant::now();
            return Ok(cached.entry.clone());
        }
        if cache.len() == CACHE_CAPACITY {
            let oldest = cache
                .iter()
                .filter(|(_, value)| Arc::strong_count(&value.entry) == 1)
                .min_by_key(|(_, value)| value.used_at)
                .map(|(key, _)| key.clone());
            let oldest =
                oldest.ok_or_else(|| AppError::new(ErrorKind::Unavailable, "OIDC cache busy"))?;
            cache.remove(&oldest);
        }
        let entry = Arc::new(Mutex::new(IssuerCache::default()));
        cache.insert(
            key,
            CachedIssuer {
                used_at: Instant::now(),
                entry: entry.clone(),
            },
        );
        Ok(entry)
    }

    async fn discovery(
        &self,
        cache: &mut IssuerCache,
        issuer: &Url,
        policy: &EgressPolicy,
    ) -> Result<Arc<Discovery>, AppError> {
        if let Some((expires, discovery)) = &cache.discovery
            && *expires > Instant::now()
        {
            return Ok(discovery.clone());
        }
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(AppError::new(ErrorKind::Invalid, "invalid OIDC issuer"));
        }
        let mut url = issuer.clone();
        url.set_path(&format!(
            "{}/.well-known/openid-configuration",
            issuer.path().trim_end_matches('/')
        ));
        let document: Discovery =
            read_json(self.guard.request(Method::GET, url, policy).await?).await?;
        if cache.discovery.as_ref().is_some_and(|(_, old)| {
            old.jwks_uri != document.jwks_uri || old.issuer != document.issuer
        }) {
            cache.keys = None;
            cache.next_unknown_refresh = None;
        }
        let document = Arc::new(document);
        cache.discovery = Some((Instant::now() + CACHE_TTL, document.clone()));
        Ok(document)
    }

    async fn fetch_keys(
        &self,
        cache: &mut IssuerCache,
        discovery: &Discovery,
        policy: &EgressPolicy,
    ) -> Result<(), AppError> {
        let document: Jwks = read_json(
            self.guard
                .request(Method::GET, discovery.jwks_uri.clone(), policy)
                .await?,
        )
        .await?;
        cache.keys = Some((Instant::now() + CACHE_TTL, document.keys));
        Ok(())
    }

    async fn key(
        &self,
        issuer: &Url,
        expected: &Discovery,
        header: &ProtectedHeader,
        force_refresh: bool,
        policy: &EgressPolicy,
    ) -> Result<DecodingKey, AppError> {
        let entry = self.entry(issuer, policy).await?;
        let mut cache = entry.lock().await;
        let discovery = self.discovery(&mut cache, issuer, policy).await?;
        if discovery.issuer != expected.issuer
            || discovery.jwks_uri != expected.jwks_uri
            || discovery.token_endpoint != expected.token_endpoint
            || !discovery.algorithms().any(|(alg, _)| alg == header.alg)
        {
            return Err(proof_error("OIDC metadata changed during code exchange"));
        }
        let fresh = cache
            .keys
            .as_ref()
            .is_some_and(|(expires, _)| *expires > Instant::now());
        if force_refresh {
            if !schedule_refresh(&mut cache) {
                return Err(proof_error("OIDC signing-key refresh is cooling down"));
            }
            self.fetch_keys(&mut cache, &discovery, policy).await?;
        } else if !fresh {
            self.fetch_keys(&mut cache, &discovery, policy).await?;
        }
        let mut key = matching_key(&cache, header)?;
        if !force_refresh && key.is_none() && fresh && schedule_refresh(&mut cache) {
            self.fetch_keys(&mut cache, &discovery, policy).await?;
            key = matching_key(&cache, header)?;
        }
        key.ok_or_else(|| proof_error("unknown OIDC signing key"))
    }

    async fn verify_oidc(
        &self,
        request: UpstreamProof,
        policy: &EgressPolicy,
    ) -> Result<UpstreamIdentity, AppError> {
        let nonce = request
            .expected_nonce
            .as_deref()
            .filter(|nonce| !nonce.is_empty())
            .ok_or_else(|| proof_error("missing expected OIDC nonce"))?;
        let entry = self.entry(&request.issuer, policy).await?;
        let discovery = self
            .discovery(&mut *entry.lock().await, &request.issuer, policy)
            .await?;
        if discovery.issue(&request.issuer, request.options).is_some() {
            return Err(proof_error("unsupported OIDC discovery metadata"));
        }
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", request.code.as_str()),
            ("redirect_uri", request.callback_uri.as_str()),
            ("code_verifier", request.pkce_verifier.as_str()),
        ];
        let exchange = self
            .guard
            .request(Method::POST, discovery.token_endpoint.clone(), policy)
            .await?;
        let exchange = match discovery.token_auth(request.options.token_auth) {
            Some(TokenEndpointAuthMethod::ClientSecretPost) => {
                form.extend([
                    ("client_id", request.client_id.as_str()),
                    ("client_secret", request.client_secret.as_str()),
                ]);
                exchange
            }
            Some(TokenEndpointAuthMethod::ClientSecretBasic) => exchange.basic_auth(
                form_component(&request.client_id),
                Some(form_component(&request.client_secret)),
            ),
            _ => {
                return Err(proof_error(
                    "unsupported OIDC token endpoint authentication",
                ));
            }
        };
        let token: TokenResponse = read_json(exchange.form(&form)).await?;
        let access_token = match token.access_token {
            Some(Value::String(value)) => Some(Zeroizing::new(value)),
            _ => None,
        };
        if !grants_scopes(
            token.scope.as_deref(),
            &request.required_scopes,
            discovery.issuer.trim_end_matches('/') == "https://accounts.google.com",
        ) {
            return Err(proof_error("missing required OIDC scope"));
        }
        let header = protected_header(&token.id_token)?;
        if !discovery.algorithms().any(|(alg, _)| alg == header.alg) {
            return Err(proof_error("unadvertised OIDC ID token algorithm"));
        }
        let validate = |key: &DecodingKey| {
            claims(
                &token.id_token,
                key,
                header.alg,
                &discovery.issuer,
                &request.client_id,
                nonce,
                self.clock.now().unix_timestamp(),
            )
        };
        let key = self
            .key(&request.issuer, &discovery, &header, false, policy)
            .await?;
        let checked = match validate(&key) {
            Err(ClaimsError::InvalidSignature) if header.kid.is_none() => {
                // A single unlabeled key may have rotated. Refresh once under the same cooldown;
                // no claim failure triggers refresh and every snapshot must still be unambiguous.
                let key = self
                    .key(&request.issuer, &discovery, &header, true, policy)
                    .await?;
                validate(&key)
            }
            checked => checked,
        };
        let claims = checked.map_err(|_| proof_error("invalid OIDC ID token"))?;
        self.enrich_profile(
            &claims,
            &discovery,
            &request.required_scopes,
            access_token.as_ref().map(|token| token.as_str()),
            token.token_type.as_ref().and_then(Value::as_str),
            policy,
        )
        .await
    }

    async fn enrich_profile(
        &self,
        claims: &Claims,
        discovery: &Discovery,
        scopes: &[String],
        access_token: Option<&str>,
        token_type: Option<&str>,
        policy: &EgressPolicy,
    ) -> Result<UpstreamIdentity, AppError> {
        let mut identity = claims.identity();
        let enrich_profile = contains(scopes, "profile")
            && (identity.name.is_none()
                || identity.avatar_url.is_none()
                || identity.locale.is_none());
        let enrich_email = contains(scopes, "email")
            && identity.verified_email.is_none()
            && !matches!(
                claims.profile.email_verified.as_ref(),
                Some(Value::Bool(false))
            );
        if discovery.userinfo_endpoint.is_some() && (enrich_profile || enrich_email) {
            // UserInfo is a partial profile observation even on success: omitted attributes are
            // not evidence that previously verified information should be cleared.
            identity.preserve_missing_profile = true;
            let access = access_token.filter(|value| valid_bearer(value, token_type));
            let userinfo = match (access, discovery.userinfo_url()) {
                (Some(access), Some(endpoint)) => self
                    .observe(ProviderKind::Oidc, "userinfo", async {
                        let request = self.guard.request(Method::GET, endpoint, policy).await?;
                        read_json::<UserInfo>(
                            request
                                .header(header::ACCEPT, "application/json")
                                .bearer_auth(access),
                        )
                        .await
                    })
                    .await
                    .ok(),
                _ => None,
            };
            if let Some(info) = userinfo {
                if info.sub.as_ref().and_then(Value::as_str) != Some(claims.sub.as_str()) {
                    return Err(proof_error("OIDC UserInfo subject mismatch"));
                }
                if enrich_profile {
                    identity.name = identity.name.or_else(|| info.profile.name());
                    identity.avatar_url = identity.avatar_url.or_else(|| info.profile.avatar());
                    identity.locale = identity.locale.or_else(|| info.profile.locale());
                }
                if enrich_email {
                    // If the token includes an email, only UserInfo's complete, matching pair
                    // may establish its verification. A token-level verification flag takes priority.
                    let email = info.profile.verified_email();
                    identity.verified_email = email.filter(|email| {
                        claims
                            .profile
                            .email()
                            .is_none_or(|claimed| claimed == *email)
                    });
                }
            }
        }
        Ok(identity)
    }
}

fn schedule_refresh(cache: &mut IssuerCache) -> bool {
    let now = Instant::now();
    if cache.next_unknown_refresh.is_some_and(|after| after > now) {
        return false;
    }
    cache.next_unknown_refresh = Some(now + UNKNOWN_KEY_COOLDOWN);
    true
}

pub(super) fn valid_bearer(token: &str, token_type: Option<&str>) -> bool {
    !token.is_empty()
        && token.len() <= 8192
        && token_type.is_some_and(|value| value.eq_ignore_ascii_case("bearer"))
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte))
}

fn apply_fixed_preflight(
    result: &mut ProviderPreflightResult,
    check: Result<(), AppError>,
) -> Result<(), AppError> {
    match check {
        Ok(()) => result.allowed = true,
        Err(error) => result.diagnostics.push(diagnostic(
            Stage::Configuration,
            Reason::InvalidConfiguration,
            error,
        )?),
    }
    Ok(())
}

#[async_trait]
impl UpstreamProviderClient for UpstreamRouter {
    async fn preflight(
        &self,
        kind: ProviderKind,
        issuer: &Url,
        options: OidcOptions,
        policy: &EgressPolicy,
    ) -> Result<ProviderPreflightResult, AppError> {
        self.observe(kind, "preflight", async {
            let mut result = ProviderPreflightResult {
                issuer: issuer.as_str().to_owned(),
                allowed: false,
                oidc: None,
                diagnostics: Vec::new(),
            };
            let fixed = match kind {
                ProviderKind::Github => Some(github::preflight(&self.guard, issuer, policy).await),
                ProviderKind::Feishu => Some(feishu::preflight(&self.guard, issuer, policy).await),
                ProviderKind::Oidc => None,
            };
            if let Some(check) = fixed {
                apply_fixed_preflight(&mut result, check)?;
                return Ok(result);
            }
            let entry = self.entry(issuer, policy).await?;
            let mut cache = entry.lock().await;
            let discovery = match self.discovery(&mut cache, issuer, policy).await {
                Ok(discovery) => discovery,
                Err(error) => {
                    result.diagnostics.push(diagnostic(
                        Stage::Discovery,
                        Reason::InvalidDiscovery,
                        error,
                    )?);
                    return Ok(result);
                }
            };
            result.oidc = Some(discovery.preflight_metadata(issuer));
            if let Some(reason) = discovery.issue(issuer, options) {
                result.diagnostics.push(ProviderPreflightDiagnostic {
                    stage: Stage::Discovery,
                    reason,
                });
                return Ok(result);
            }
            let userinfo = discovery.userinfo_url();
            if discovery.userinfo_endpoint.is_some() && userinfo.is_none() {
                result.diagnostics.push(ProviderPreflightDiagnostic {
                    stage: Stage::Userinfo,
                    reason: Reason::InvalidConfiguration,
                });
            }
            for (kind, url) in discovery.endpoints(userinfo.as_ref()) {
                let (stage, method) = match kind {
                    ProviderEndpointKind::Authorization => (Stage::Authorization, Method::GET),
                    ProviderEndpointKind::Token => (Stage::Token, Method::POST),
                    ProviderEndpointKind::Jwks => (Stage::Jwks, Method::GET),
                    ProviderEndpointKind::Userinfo => (Stage::Userinfo, Method::GET),
                };
                // JWKS is fetched with the same guard below. A still-cached JWKS also gets
                // its current destination checked by this read-only diagnostic.
                let refresh_keys = cache
                    .keys
                    .as_ref()
                    .is_none_or(|(expires, _)| *expires <= Instant::now());
                if stage == Stage::Jwks && refresh_keys {
                    if let Err(error) = self.fetch_keys(&mut cache, &discovery, policy).await {
                        result.diagnostics.push(diagnostic(
                            stage,
                            Reason::InvalidSigningKeys,
                            error,
                        )?);
                    }
                } else if let Err(error) = self.guard.request(method, url.clone(), policy).await {
                    result.diagnostics.push(diagnostic(
                        stage,
                        Reason::InvalidConfiguration,
                        error,
                    )?);
                }
            }
            let has_key = cache.keys.as_ref().is_some_and(|(_, keys)| {
                keys.iter().any(|key| {
                    discovery
                        .algorithms()
                        .any(|(alg, _)| key.compatible(alg) && key.usable_key(alg).is_ok())
                })
            });
            if !has_key
                && !result
                    .diagnostics
                    .iter()
                    .any(|item| item.stage == Stage::Jwks)
            {
                result.diagnostics.push(ProviderPreflightDiagnostic {
                    stage: Stage::Jwks,
                    reason: Reason::NoSupportedSigningKey,
                });
            }
            result.allowed = result
                .diagnostics
                .iter()
                .all(|item| item.stage == Stage::Userinfo);
            Ok(result)
        })
        .await
    }

    async fn authorization_url(
        &self,
        request: UpstreamAuthRequest,
        policy: &EgressPolicy,
    ) -> Result<Url, AppError> {
        self.observe(request.kind, "authorize", async {
            match request.kind {
                ProviderKind::Github => {
                    return github::authorization_url(&self.guard, request, policy).await;
                }
                ProviderKind::Feishu => {
                    return feishu::authorization_url(&self.guard, request, policy).await;
                }
                ProviderKind::Oidc => (),
            }
            let nonce = request
                .nonce
                .as_deref()
                .filter(|nonce| !nonce.is_empty())
                .ok_or_else(|| {
                    AppError::new(ErrorKind::Internal, "missing OIDC authorization nonce")
                })?;
            let entry = self.entry(&request.issuer, policy).await?;
            let discovery = self
                .discovery(&mut *entry.lock().await, &request.issuer, policy)
                .await?;
            if discovery.issue(&request.issuer, request.options).is_some() {
                return Err(proof_error("unsupported OIDC discovery metadata"));
            }
            let mut url = discovery.authorization_endpoint.clone();
            let _ = self.guard.request(Method::GET, url.clone(), policy).await?;
            authorization_parameters(&mut url, &request);
            url.query_pairs_mut().append_pair("nonce", nonce);
            Ok(url)
        })
        .await
    }

    async fn verify(
        &self,
        request: UpstreamProof,
        policy: &EgressPolicy,
    ) -> Result<UpstreamIdentity, AppError> {
        self.observe(request.kind, "verify", async {
            match request.kind {
                ProviderKind::Oidc => self.verify_oidc(request, policy).await,
                ProviderKind::Github => github::verify(&self.guard, request, policy).await,
                ProviderKind::Feishu => feishu::verify(&self.guard, request, policy).await,
            }
        })
        .await
    }
}

fn diagnostic(
    stage: Stage,
    invalid: Reason,
    error: AppError,
) -> Result<ProviderPreflightDiagnostic, AppError> {
    let reason = match error.kind() {
        ErrorKind::Forbidden => Reason::BlockedEgress,
        ErrorKind::Unavailable => Reason::UpstreamUnavailable,
        ErrorKind::Invalid | ErrorKind::Unauthorized => invalid,
        _ => return Err(error),
    };
    Ok(ProviderPreflightDiagnostic { stage, reason })
}

pub(super) fn authorization_parameters(url: &mut Url, request: &UpstreamAuthRequest) {
    url.query_pairs_mut().extend_pairs([
        ("response_type", "code"),
        ("client_id", request.client_id.as_str()),
        ("redirect_uri", request.callback_uri.as_str()),
        ("scope", &request.scopes.join(" ")),
        ("state", request.state.as_str()),
        ("code_challenge", request.pkce_challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
}

fn form_component(value: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_key_only(value)
        .finish()
}

fn contains(values: &[String], expected: &str) -> bool {
    values.iter().any(|value| value == expected)
}

fn grants_scopes(granted: Option<&str>, required: &[String], google: bool) -> bool {
    fn normalize(scope: &str, google: bool) -> &str {
        match (google, scope) {
            (true, "https://www.googleapis.com/auth/userinfo.profile") => "profile",
            (true, "https://www.googleapis.com/auth/userinfo.email") => "email",
            _ => scope,
        }
    }
    granted.is_none_or(|granted| {
        required.iter().all(|required| {
            granted
                .split_ascii_whitespace()
                .any(|scope| normalize(scope, google) == normalize(required, google))
        })
    })
}

fn protected_header(token: &str) -> Result<ProtectedHeader, AppError> {
    let invalid = || proof_error("invalid OIDC JWT header");
    let (data, _) = token.split_once('.').ok_or_else(invalid)?;
    let decoded = URL_SAFE_NO_PAD.decode(data).map_err(|_| invalid())?;
    let header: ProtectedHeader = serde_json::from_slice(&decoded).map_err(|_| invalid())?;
    if algorithm_name(header.alg).is_none() || header.kid.as_deref() == Some("") {
        return Err(invalid());
    }
    Ok(header)
}

fn algorithm_name(algorithm: Algorithm) -> Option<&'static str> {
    ID_TOKEN_ALGORITHMS
        .iter()
        .find_map(|(alg, name)| (*alg == algorithm).then_some(*name))
}

impl Jwk {
    fn compatible(&self, algorithm: Algorithm) -> bool {
        self.kid.as_deref() != Some("")
            && self.use_.as_deref().is_none_or(|value| value == "sig")
            && self
                .alg
                .as_deref()
                .is_none_or(|value| Some(value) == algorithm_name(algorithm))
            && self
                .key_ops
                .as_ref()
                .is_none_or(|ops| contains(ops, "verify"))
            && match algorithm {
                Algorithm::RS256
                | Algorithm::RS384
                | Algorithm::RS512
                | Algorithm::PS256
                | Algorithm::PS384
                | Algorithm::PS512 => self.kty == "RSA",
                Algorithm::ES256 => self.kty == "EC" && self.crv.as_deref() == Some("P-256"),
                Algorithm::ES384 => self.kty == "EC" && self.crv.as_deref() == Some("P-384"),
                Algorithm::EdDSA => self.kty == "OKP" && self.crv.as_deref() == Some("Ed25519"),
                _ => false,
            }
    }

    fn usable_key(&self, alg: Algorithm) -> Result<DecodingKey, AppError> {
        let key = self.decoding_key()?;
        (jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER.verifier_factory)(&alg, &key)
            .map_err(|_| proof_error("invalid OIDC signing key"))?;
        Ok(key)
    }

    fn decoding_key(&self) -> Result<DecodingKey, AppError> {
        let invalid = || proof_error("invalid OIDC signing key");
        let component = |value: Option<&str>| {
            URL_SAFE_NO_PAD
                .decode(value.ok_or_else(invalid)?)
                .map_err(|_| invalid())
        };
        match self.kty.as_str() {
            "RSA" => {
                let n = component(self.n.as_deref())?;
                let e = component(self.e.as_deref())?;
                // JWA requires a minimum 2048-bit modulus for RS* and PS*.
                if n.len() < 256
                    || n.first() == Some(&0)
                    || (n.len() == 256 && n[0] < 0x80)
                    || e.is_empty()
                    || e.first() == Some(&0)
                {
                    return Err(invalid());
                }
                Ok(DecodingKey::from_rsa_raw_components(&n, &e))
            }
            "EC" => {
                let x = self.x.as_deref().ok_or_else(invalid)?;
                let y = self.y.as_deref().ok_or_else(invalid)?;
                let width = match self.crv.as_deref() {
                    Some("P-256") => 32,
                    Some("P-384") => 48,
                    _ => return Err(invalid()),
                };
                if component(Some(x))?.len() != width || component(Some(y))?.len() != width {
                    return Err(invalid());
                }
                DecodingKey::from_ec_components(x, y).map_err(|_| invalid())
            }
            "OKP" => {
                let x = self.x.as_deref().ok_or_else(invalid)?;
                // jsonwebtoken 11's RustCrypto verifier slices the decoded key at 32 bytes.
                // Check the width before invoking it, and exclude small-order Ed25519 keys.
                let bytes = <[u8; 32]>::try_from(component(Some(x))?).map_err(|_| invalid())?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
                if key.is_weak() {
                    return Err(invalid());
                }
                DecodingKey::from_ed_components(x).map_err(|_| invalid())
            }
            _ => Err(invalid()),
        }
    }
}

fn matching_key(
    cache: &IssuerCache,
    header: &ProtectedHeader,
) -> Result<Option<DecodingKey>, AppError> {
    let mut keys = cache.keys.iter().flat_map(|(_, keys)| keys).filter(|key| {
        header
            .kid
            .as_deref()
            .is_none_or(|kid| key.kid.as_deref() == Some(kid))
            && key.compatible(header.alg)
    });
    if header.kid.is_none() {
        let mut eligible = keys.filter_map(|key| key.usable_key(header.alg).ok());
        let key = eligible.next();
        if eligible.next().is_some() {
            return Err(proof_error("ambiguous OIDC signing key"));
        }
        return Ok(key);
    }
    let Some(key) = keys.next() else {
        return Ok(None);
    };
    if keys.next().is_some() {
        return Err(proof_error("ambiguous OIDC signing key"));
    }
    key.usable_key(header.alg).map(Some)
}

#[derive(Debug)]
enum ClaimsError {
    InvalidSignature,
    InvalidClaims,
}

fn claims(
    token: &str,
    key: &DecodingKey,
    algorithm: Algorithm,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<Claims, ClaimsError> {
    let mut validation = Validation::new(algorithm);
    // Use one injected clock and one skew rule for all four temporal claims.
    validation.validate_exp = false;
    validation.validate_aud = false;
    let verified = jsonwebtoken::decode::<Claims>(token, key, &validation)
        .map_err(|error| match error.kind() {
            jsonwebtoken::errors::ErrorKind::InvalidSignature => ClaimsError::InvalidSignature,
            _ => ClaimsError::InvalidClaims,
        })?
        .claims;
    let audiences = match &verified.aud {
        Audience::One(audience) => std::slice::from_ref(audience),
        Audience::Many(audiences) => audiences,
    };
    let latest = now + CLOCK_SKEW;
    if verified.iss != issuer
        || !matches!(audiences, [audience] if audience == client_id)
        || verified.azp.as_deref().is_some_and(|azp| azp != client_id)
        || verified.sub.is_empty()
        || verified.sub.len() > 255
        || verified.exp < now - CLOCK_SKEW
        || verified.exp < verified.iat.saturating_sub(CLOCK_SKEW)
        || verified.iat > latest
        || verified.nbf.is_some_and(|nbf| nbf > latest)
        || verified.auth_time.is_some_and(|auth_time| {
            auth_time > latest || auth_time > verified.iat.saturating_add(CLOCK_SKEW)
        })
        || !bool::from(verified.nonce.as_bytes().ct_eq(nonce.as_bytes()))
    {
        return Err(ClaimsError::InvalidClaims);
    }
    Ok(verified)
}

impl Claims {
    fn identity(&self) -> UpstreamIdentity {
        UpstreamIdentity {
            issuer: self.iss.clone(),
            subject: self.sub.clone(),
            name: self.profile.name(),
            avatar_url: self.profile.avatar(),
            locale: self.profile.locale(),
            verified_email: self.profile.verified_email(),
            preserve_missing_profile: false,
        }
    }
}

impl ProfileClaims {
    fn name(&self) -> Option<String> {
        bounded(claim_string(self.name.as_ref()), 256)
    }
    fn avatar(&self) -> Option<Url> {
        avatar(claim_string(self.picture.as_ref()))
    }
    fn locale(&self) -> Option<String> {
        bounded(claim_string(self.locale.as_ref()), 64)
    }
    fn email(&self) -> Option<String> {
        bounded(claim_string(self.email.as_ref()), 254)
    }
    fn verified_email(&self) -> Option<String> {
        self.email()
            .filter(|_| self.email_verified.as_ref().and_then(Value::as_bool) == Some(true))
    }
}

fn claim_string(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::to_owned)
}

pub(super) fn bounded(value: Option<String>, limit: usize) -> Option<String> {
    value.filter(|value| {
        !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
    })
}

pub(super) fn avatar(value: Option<String>) -> Option<Url> {
    bounded(value, 2048)
        .and_then(|value| Url::parse(&value).ok())
        .filter(|url| {
            url.scheme() == "https" && url.username().is_empty() && url.password().is_none()
        })
}

pub(super) const fn proof_error(label: &'static str) -> AppError {
    AppError::new(ErrorKind::Unauthorized, label)
}

pub(super) async fn read_json<T: DeserializeOwned>(request: RequestBuilder) -> Result<T, AppError> {
    read_json_status(request, |status| status.is_success()).await
}

pub(super) async fn read_json_status<T: DeserializeOwned>(
    request: RequestBuilder,
    accepted: impl FnOnce(StatusCode) -> bool,
) -> Result<T, AppError> {
    let unavailable = || AppError::new(ErrorKind::Unavailable, "upstream HTTP request failed");
    let mut response = request
        .header(header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| unavailable())?;
    if response.status().is_client_error() {
        return Err(proof_error("upstream rejected request"));
    }
    if !accepted(response.status())
        || response
            .content_length()
            .is_some_and(|size| size > BODY_LIMIT as u64)
        || response
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .any(|encoding| !encoding.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(unavailable());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if body.len() + chunk.len() > BODY_LIMIT {
            return Err(unavailable());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| proof_error("invalid upstream JSON response"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::SystemClock;
    use axum::{
        Form, Json, Router,
        extract::State,
        http::HeaderMap,
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    // A test-only RSA fixture; never admits external identity subjects or credentials.
    const KEY: &str = "MIIEpAIBAAKCAQEA4JVcsMWs7ChOBOJX9fP2gGtwRwmm4uB5b4cYJYDyehTE499B/7BU0VHs0Ia7cGgO+tYangAjozRan1i4NdviK6VLPNCFXjC6RiG7qCFCBUVLyHmakRZYWgc3etcBc+9IlfsPv0UQEbdBBgMfBT/OI3thqoBpRvQtkwGCsM04VjTcV2znHlwVyp4Fq9BZJ/+yVs2iwNP1UJMrUJ4XtaK++ox1c6BykPYR+EdZ9BTOUhApmVC53KdSDzpKBK18AfIGcfbB9P6h2P3wFOMr/8hz1oxmWUUAWH5aC0Vj6h6P/I4w4/me93SWv6E+ZwgkUCL0FEuVsX0+3PCN4o8235OayQIDAQABAoIBABF8r9X33moZDVImCbFWCLihJQHzB3KdBfegLkolSzwkR9xycuIk6cXOukDWbNvozlnLuBDbc+ruVawYrWdMMsUxPrWCiw/1fVuens0NoeVlKux2Q4nOkpyX+ULwYOWVGTLMdMJw7zph6Yc9UPoIqNVscwNisk/bDX1n3bREloFnwOjq8wTS8kIAqG71uFYAJzcIW5niSeW0v3NrYbD5Oc/05pck691CCZgYwY4kWprGB3kt1XuQtT0cuv48T3chqKYkob4zReZuBYmiFeiQQ4y3gQYkNs9lq+WaA5m6aae7ktU02JHgVxovyQ6frDpOZzkjppRBW8nioU75VJxr6zECgYEA/DwHA86bPksBFD1ha5AtH2qCx2O/QrAcHG03VLePlxUhpdaVtYN0P78h6f3AoZlpOPCmobDwg5e6zq8eYrrYFDgEQ6qqVfGsUuDyazoygF2iWXMlGu5QjARS75Pa4YuL8Al5EqzVwo81qDQDp1+2MC8DCjRN3MNLm6uBJm8xTkUCgYEA4++o6eUM/ZPVnARSxRKOPHoIzk7jpVU7py+DM1kH7eT66X9EetLq4J1C2jhaQe9zztYMvSYJI8JMQaT1GjVvvfZ1iLvBTayguneiUMR5My9RNLLkgFk/pjs5oXMcB9S6fJzp6LZVIp+Lev0NRk8OufxQ79Os5dNKL2NR6QVAdLUCgYEAyJeYYI+zaEPP1N/HlPow2FYlMRqDZS6W/Ihiw23DtLwqaS+RGaw0C+odt2+E/T76rjy718TWUWCeQHaF7LB43QN7aLDWC8lJaRPZ1iqPNQTB8u8eaB90URWzOzJTlKEcpcVy0sY+rR6k5mKPMVFtmz4X5cqYzWNGwsMOz5kIFh0CgYBhOEqSoLi+u7yDlDB9kCGM1/xDitB8J3OPJqvOTe4c4OrIhxj9TlMSROFL1Hdi4jBCC3hZgQyq7Oe7pBFLAXnMy39sN7EGYVgY0Igx7OtJEqiPUrI1sFt+mopFO6S8DlcQaZk3QfXkE6rZZW+xCm1clKss79syF8HvnmxEeJH6dQKBgQDRSq5v9GS7NIo4rTCA7xAh2/h/Rb5fbqomIttpJEjCllnWzbAiHJ0fcWok9HC86cEvdp6g0k2tocIB0+3/Ro6jVwyXkJWdN44wQ1nO/6FZ3BR3pQKMVx7dHOVy/g8sn/WGy+GtPt19UmJQQ0RpWmhNQ3ADGl9LKe3N/1N8FfLlLQ==";
    const N: &str = "4JVcsMWs7ChOBOJX9fP2gGtwRwmm4uB5b4cYJYDyehTE499B_7BU0VHs0Ia7cGgO-tYangAjozRan1i4NdviK6VLPNCFXjC6RiG7qCFCBUVLyHmakRZYWgc3etcBc-9IlfsPv0UQEbdBBgMfBT_OI3thqoBpRvQtkwGCsM04VjTcV2znHlwVyp4Fq9BZJ_-yVs2iwNP1UJMrUJ4XtaK--ox1c6BykPYR-EdZ9BTOUhApmVC53KdSDzpKBK18AfIGcfbB9P6h2P3wFOMr_8hz1oxmWUUAWH5aC0Vj6h6P_I4w4_me93SWv6E-ZwgkUCL0FEuVsX0-3PCN4o8235OayQ";

    // Deterministic PKCS#8 fixtures for P-256, P-384, and Ed25519. Test identities only.
    const EC_ED_KEYS: [(Algorithm, &str, &str, Option<&str>); 3] = [
        (
            Algorithm::ES256,
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAaGhRANCAAR5UrTkj1zdUgFredByGNnXhQ8ulLAEDhW2UMOlzXBAafKdBgFklCWcGpz1b6kiwKOlDRqGfF0bdJeilx4/CYEm",
            "eVK05I9c3VIBa3nQchjZ14UPLpSwBA4VtlDDpc1wQGk",
            Some("8p0GAWSUJZwanPVvqSLAo6UNGoZ8XRt0l6KXHj8JgSY"),
        ),
        (
            Algorithm::ES384,
            "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAaKhZANiAATCT7rciPEuZXSSvrhzHAP/FjIOjKU+RXXVe+JWgqseEUcZ2YfKVjTm0i8aBADJshwmyXvdhtJb2fouoA147FeriWuREzhGhJyQPprsk/vBy6oWamff4zLjpef6sesFV0Q=",
            "wk-63IjxLmV0kr64cxwD_xYyDoylPkV11XviVoKrHhFHGdmHylY05tIvGgQAybIc",
            Some("Jsl73YbSW9n6LqANeOxXq4lrkRM4RoSckD6a7JP7wcuqFmpn3-My46Xn-rHrBVdE"),
        ),
        (
            Algorithm::EdDSA,
            "MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
            "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
            None,
        ),
    ];

    fn rsa_encoding() -> jsonwebtoken::EncodingKey {
        let der = base64::engine::general_purpose::STANDARD
            .decode(KEY)
            .unwrap();
        jsonwebtoken::EncodingKey::from_rsa_der(&der)
    }

    fn example_claims(issuer: &str, now: i64) -> Value {
        json!({"iss":issuer,"sub":"account","aud":"client","iat":now,"exp":now+60,"nonce":"nonce"})
    }

    fn signing_fixture(algorithm: Algorithm) -> (jsonwebtoken::EncodingKey, Jwk) {
        let name = algorithm_name(algorithm).unwrap();
        let to_jwk = |value| serde_json::from_value(value).unwrap();
        if let Some((_, der, x, y)) = EC_ED_KEYS.iter().find(|item| item.0 == algorithm) {
            let der = base64::engine::general_purpose::STANDARD
                .decode(der)
                .unwrap();
            if let Some(y) = y {
                let curve = if algorithm == Algorithm::ES256 {
                    "P-256"
                } else {
                    "P-384"
                };
                (
                    jsonwebtoken::EncodingKey::from_ec_der(&der),
                    to_jwk(json!({
                        "kty":"EC","crv":curve,"x":x,"y":y,"alg":name,"kid":"fixture","key_ops":["verify"]
                    })),
                )
            } else {
                (
                    jsonwebtoken::EncodingKey::from_ed_der(&der),
                    to_jwk(json!({
                        "kty":"OKP","crv":"Ed25519","x":x,"alg":name,"kid":"fixture","use":"sig"
                    })),
                )
            }
        } else {
            (
                rsa_encoding(),
                to_jwk(json!({"kty":"RSA","n":N,"e":"AQAB","kid":"fixture"})),
            )
        }
    }

    fn cached_keys(keys: Vec<Jwk>) -> IssuerCache {
        IssuerCache {
            keys: Some((Instant::now() + CACHE_TTL, keys)),
            ..IssuerCache::default()
        }
    }

    #[test]
    fn verifies_each_supported_asymmetric_id_token_and_binds_its_context() {
        let now = 1_800_000_000;
        let issuer = "https://issuer.example/tenant";
        for (alg, name) in ID_TOKEN_ALGORITHMS {
            let (key, jwk) = signing_fixture(alg);
            let cache = cached_keys(vec![jwk]);
            let mut header = jsonwebtoken::Header::new(alg);
            header.kid = Some("fixture".into());
            let mut payload = example_claims(issuer, now);
            let token = jsonwebtoken::encode(&header, &payload, &key).unwrap();
            let protected = protected_header(&token).unwrap();
            assert_eq!(protected.alg, alg);
            let decoding = matching_key(&cache, &protected).unwrap().unwrap();
            let valid =
                |token: &str| claims(token, &decoding, alg, issuer, "client", "nonce", now).is_ok();
            assert!(valid(&token), "{name}");
            for (claim, invalid, original) in [
                ("aud", json!(["client", "untrusted"]), json!("client")),
                ("azp", json!("other-client"), Value::Null),
                ("nonce", json!("wrong-nonce"), json!("nonce")),
                ("iss", json!(format!("{issuer}/")), json!(issuer)),
                ("exp", json!(now - CLOCK_SKEW - 1), json!(now + 60)),
            ] {
                payload[claim] = invalid;
                assert!(
                    !valid(&jsonwebtoken::encode(&header, &payload, &key).unwrap()),
                    "{name} with {claim}"
                );
                payload[claim] = original;
            }
        }
    }

    #[test]
    fn signing_key_selection_rejects_ambiguity_wrong_usage_and_malformed_ed25519() {
        let parse = |value| serde_json::from_value::<Jwk>(value).unwrap();
        let rsa = |kid| parse(json!({"kty":"RSA","n":N,"e":"AQAB","kid":kid}));
        let mut header = ProtectedHeader {
            alg: Algorithm::RS256,
            kid: None,
            _crit: (),
            _b64: (),
        };
        assert!(
            matching_key(&cached_keys(vec![rsa("one")]), &header)
                .unwrap()
                .is_some()
        );
        assert!(
            matching_key(
                &cached_keys(vec![parse(json!({"kty":"RSA","n":N,"e":"AQAB"}))]),
                &header
            )
            .unwrap()
            .is_some()
        );
        assert!(matching_key(&cached_keys(vec![rsa("one"), rsa("two")]), &header).is_err());
        header.kid = Some("one".into());
        assert!(
            matching_key(&cached_keys(vec![rsa("two")]), &header)
                .unwrap()
                .is_none()
        );
        assert!(matching_key(&cached_keys(vec![rsa("one"), rsa("one")]), &header).is_err());
        let poison = [
            json!({"kty":"RSA","n":N,"e":"AQAB","kid":"one","use":"enc"}),
            json!({"kty":"RSA","n":N,"e":"AQAB","kid":"one","key_ops":["sign"]}),
            json!({"kty":"RSA","n":N,"e":"AQAB","kid":"one","alg":"PS256"}),
            json!({"kty":"EC","kid":"one","crv":"P-256"}),
        ];
        assert!(
            matching_key(
                &cached_keys(poison.into_iter().map(parse).collect()),
                &header
            )
            .unwrap()
            .is_none()
        );
        header.alg = Algorithm::EdDSA;
        for x in [
            "AA".to_owned(),
            URL_SAFE_NO_PAD.encode([0; 32]),
            URL_SAFE_NO_PAD.encode([1; 33]),
        ] {
            let jwk = parse(json!({"kty":"OKP","crv":"Ed25519","kid":"one","x":x}));
            assert!(matching_key(&cached_keys(vec![jwk]), &header).is_err());
        }
        let ed448 = parse(json!({"kty":"OKP","crv":"Ed448","kid":"one","x":"AA"}));
        assert!(
            matching_key(&cached_keys(vec![ed448]), &header)
                .unwrap()
                .is_none()
        );
        for bad_header in [
            json!({"alg":"none"}),
            json!({"alg":"HS256"}),
            json!({"alg":"RS256","b64":false}),
            json!({"alg":"RS256","crit":null}),
            json!({"alg":"RS256","kid":null}),
            json!({"alg":"RS256","kid":""}),
        ] {
            let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&bad_header).unwrap());
            assert!(protected_header(&format!("{header}.a.a")).is_err());
        }
    }

    #[derive(Clone)]
    struct Mock {
        issuer: String,
        discovery: Arc<AtomicUsize>,
        jwks: Arc<AtomicUsize>,
    }

    async fn metadata(State(mock): State<Mock>, headers: HeaderMap) -> Json<Value> {
        assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
        mock.discovery.fetch_add(1, Ordering::Relaxed);
        let mut discovery = json!({"issuer": mock.issuer, "authorization_endpoint": format!("{}/authorize", mock.issuer),
            "token_endpoint": format!("{}/token", mock.issuer), "jwks_uri": format!("{}/jwks", mock.issuer),
            "response_types_supported": ["code"], "code_challenge_methods_supported":["S256"],
            "id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["client_secret_post"]});
        for index in 0..45 {
            discovery[format!("extra_{index}")] = json!(true);
        }
        Json(discovery)
    }

    async fn jwks(State(mock): State<Mock>, headers: HeaderMap) -> Json<Value> {
        assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
        let hits = mock.jwks.fetch_add(1, Ordering::Relaxed);
        let kid = if hits == 0 { "original" } else { "rotated" };
        Json(json!({"keys": [
            {"kty":"EC","kid":kid,"use":"sig","alg":"ES256"},
            {"kty":"RSA","kid":kid,"use":"enc","alg":"RSA-OAEP"},
            {"kty":"RSA","kid":kid,"n":N,"e":"AQAB"},
        ]}))
    }

    async fn token(
        State(mock): State<Mock>,
        headers: HeaderMap,
        Form(form): Form<HashMap<String, String>>,
    ) -> Json<Value> {
        assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["client_secret"], "upstream-secret");
        assert_eq!(form["code_verifier"], "test-verifier");
        let header = jsonwebtoken::Header {
            alg: Algorithm::RS256,
            kid: Some(form["code"].clone()),
            x5t: Some("mock-thumbprint".into()),
            ..jsonwebtoken::Header::default()
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut claims = json!({"iss": mock.issuer, "aud":"client", "sub":"account", "iat":now,"exp":now+60,
            "auth_time":now+1,"nonce":"nonce","name":"Mock person","email":"person@example.com","email_verified":true});
        for index in 0..45 {
            claims[format!("extra_{index}")] = json!(true);
        }
        let pem = base64::engine::general_purpose::STANDARD
            .decode(KEY)
            .unwrap();
        let token = jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_rsa_der(&pem),
        )
        .unwrap();
        Json(json!({"id_token":token,"scope":"openid profile email more"}))
    }

    #[tokio::test]
    async fn real_egress_mock_handles_mixed_keys_and_singleflight() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let issuer = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let mock = Mock {
            issuer: issuer.clone(),
            discovery: Arc::default(),
            jwks: Arc::default(),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(metadata))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(mock.clone());
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = UpstreamRouter::new(
            EgressGuard::new(Duration::from_secs(5), None, true).unwrap(),
            Arc::new(SystemClock),
            Metrics::default(),
        );
        let policy = EgressPolicy {
            origins: Some(vec![issuer.clone()]),
            ip_allowlist: vec![],
        };
        let issuer = Url::parse(&issuer).unwrap();
        let (one, two) = tokio::join!(
            client.preflight(ProviderKind::Oidc, &issuer, OidcOptions::default(), &policy),
            client.preflight(ProviderKind::Oidc, &issuer, OidcOptions::default(), &policy)
        );
        assert!(one.unwrap().allowed);
        assert!(two.unwrap().allowed);
        assert_eq!(mock.discovery.load(Ordering::Relaxed), 1);
        assert_eq!(mock.jwks.load(Ordering::Relaxed), 1);
        let request = |kid: &str| UpstreamProof {
            kind: ProviderKind::Oidc,
            options: OidcOptions::default(),
            issuer: issuer.clone(),
            client_id: "client".into(),
            expected_tenant_key: None,
            client_secret: Zeroizing::new("upstream-secret".into()),
            callback_uri: Url::parse("https://runtime.example/callback").unwrap(),
            required_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            code: Zeroizing::new(kid.into()),
            pkce_verifier: Zeroizing::new("test-verifier".into()),
            expected_nonce: Some("nonce".into()),
        };
        let identity = client.verify(request("original"), &policy).await.unwrap();
        assert_eq!(identity.subject, "account");
        assert_eq!(
            identity.verified_email.as_deref(),
            Some("person@example.com")
        );
        assert_eq!(mock.jwks.load(Ordering::Relaxed), 1);
        let (one, two) = tokio::join!(
            client.verify(request("rotated"), &policy),
            client.verify(request("rotated"), &policy)
        );
        assert!(one.is_ok() && two.is_ok());
        assert!(client.verify(request("unknown"), &policy).await.is_err());
        assert_eq!(mock.jwks.load(Ordering::Relaxed), 2);
        let blocked = Url::parse("https://127.0.0.1").unwrap();
        assert!(
            client
                .preflight(
                    ProviderKind::Oidc,
                    &blocked,
                    OidcOptions::default(),
                    &EgressPolicy::default()
                )
                .await
                .is_ok_and(|result| !result.allowed)
        );
        let blocked_policy = EgressPolicy {
            origins: Some(vec![]),
            ip_allowlist: vec![],
        };
        assert!(
            client
                .preflight(
                    ProviderKind::Oidc,
                    &issuer,
                    OidcOptions::default(),
                    &blocked_policy
                )
                .await
                .is_ok_and(|result| !result.allowed)
        );
        assert_eq!(mock.discovery.load(Ordering::Relaxed), 1);
        server.abort();
    }

    #[derive(Clone)]
    struct ExchangeMock {
        issuer: String,
        pkce: Option<Value>,
        exchanges: Arc<AtomicUsize>,
        userinfo_requests: Arc<AtomicUsize>,
    }

    const SPECIAL_ID: &str = "client +&%:/";
    const SPECIAL_SECRET: &str = "secret +&%:/";

    async fn exchange_metadata(State(mock): State<ExchangeMock>) -> Json<Value> {
        let mut metadata = json!({
            "issuer":mock.issuer, "authorization_endpoint":format!("{}/authorize", mock.issuer),
            "token_endpoint":format!("{}/token", mock.issuer), "jwks_uri":format!("{}/jwks", mock.issuer),
            "userinfo_endpoint":format!("{}/profile?private_parameter=omitted", mock.issuer),
            "response_types_supported":["code"], "id_token_signing_alg_values_supported":["RS256","HS256"],
            "token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"]
        });
        if let Some(value) = mock.pkce {
            metadata["code_challenge_methods_supported"] = value;
        }
        Json(metadata)
    }

    async fn exchange_keys() -> Json<Value> {
        Json(json!({"keys":[{"kty":"RSA","n":N,"e":"AQAB"}]}))
    }

    async fn exchange_token(
        State(mock): State<ExchangeMock>,
        headers: HeaderMap,
        Form(form): Form<HashMap<String, String>>,
    ) -> impl axum::response::IntoResponse {
        use base64::engine::general_purpose::STANDARD;
        mock.exchanges.fetch_add(1, Ordering::Relaxed);
        let code = &form["code"];
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code_verifier"], "test-verifier");
        assert_eq!(form["redirect_uri"], "https://runtime.example/callback");
        if code.starts_with("basic") || code == "rejected" {
            let credentials = STANDARD
                .decode(
                    headers[header::AUTHORIZATION]
                        .to_str()
                        .unwrap()
                        .strip_prefix("Basic ")
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(
                credentials,
                b"client+%2B%26%25%3A%2F:secret+%2B%26%25%3A%2F"
            );
            assert!(!form.contains_key("client_id") && !form.contains_key("client_secret"));
        } else {
            assert!(!headers.contains_key(header::AUTHORIZATION));
            assert_eq!(form["client_id"], SPECIAL_ID);
            assert_eq!(form["client_secret"], SPECIAL_SECRET);
        }
        if code == "rejected" {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(json!({"error":"invalid_client"})),
            );
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut data = example_claims(&mock.issuer, now);
        data["aud"] = json!(SPECIAL_ID);
        data["name"] = json!("ID token display name");
        match code.as_str() {
            "false" => {
                data["email"] = json!("email@example.test");
                data["email_verified"] = json!(false);
            }
            "string" => data["email_verified"] = json!("true"),
            "different" => data["email"] = json!("different@example.test"),
            "same" => data["email"] = json!("email@example.test"),
            "coherent" => {
                data["email"] = json!("id@example.test");
                data["email_verified"] = json!(true);
            }
            _ => {}
        }
        let token = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::RS256),
            &data,
            &rsa_encoding(),
        )
        .unwrap();
        (
            axum::http::StatusCode::OK,
            Json(json!({"id_token": token, "access_token": code,
            "token_type":if code == "not-bearer" {"DPoP"} else {"bEaReR"}})),
        )
    }

    async fn exchange_userinfo(
        State(mock): State<ExchangeMock>,
        headers: HeaderMap,
    ) -> impl axum::response::IntoResponse {
        use axum::http::StatusCode;
        mock.userinfo_requests.fetch_add(1, Ordering::Relaxed);
        assert_eq!(headers[header::ACCEPT_ENCODING], "identity");
        let code = headers[header::AUTHORIZATION]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let (status, content_type, body) = match code {
            "unavailable" => (StatusCode::SERVICE_UNAVAILABLE, "application/json", String::from("{}")),
            "signed" => (StatusCode::OK, "application/jwt", String::from("eyJhbGciOiJSUzI1NiJ9.e30.unsigned")),
            "oversized" => (StatusCode::OK, "application/json", "x".repeat(BODY_LIMIT + 1)),
            "nonsub" => (StatusCode::OK, "application/json", String::from("{}")),
            _ => (StatusCode::OK, "application/json", json!({
                "sub":if code == "mismatch" {"another-account"} else {"account"},
                "email":"email@example.test", "email_verified":if code == "string" {json!("true")} else {json!(true)},
                "name":"UserInfo display name", "locale":"fr", "picture":"https://images.example.test/a.png",
            }).to_string()),
        };
        (status, [(header::CONTENT_TYPE, content_type)], body)
    }

    async fn exchange_fixture(
        pkce: Option<Value>,
    ) -> (
        ExchangeMock,
        UpstreamRouter,
        Url,
        EgressPolicy,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mock = ExchangeMock {
            issuer: format!("http://localhost:{}", listener.local_addr().unwrap().port()),
            pkce,
            exchanges: Arc::default(),
            userinfo_requests: Arc::default(),
        };
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(exchange_metadata))
            .route("/jwks", get(exchange_keys))
            .route("/token", post(exchange_token))
            .route("/profile", get(exchange_userinfo))
            .with_state(mock.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let client = UpstreamRouter::new(
            EgressGuard::new(Duration::from_secs(5), None, true).unwrap(),
            Arc::new(SystemClock),
            Metrics::default(),
        );
        let policy = EgressPolicy {
            origins: Some(vec![mock.issuer.clone()]),
            ip_allowlist: vec![],
        };
        let issuer = Url::parse(&mock.issuer).unwrap();
        (mock, client, issuer, policy, server)
    }

    fn exchange_request(issuer: &Url, options: OidcOptions, code: &str) -> UpstreamProof {
        UpstreamProof {
            kind: ProviderKind::Oidc,
            options,
            issuer: issuer.clone(),
            client_id: SPECIAL_ID.into(),
            expected_tenant_key: None,
            client_secret: Zeroizing::new(SPECIAL_SECRET.into()),
            callback_uri: Url::parse("https://runtime.example/callback").unwrap(),
            required_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            code: Zeroizing::new(code.into()),
            pkce_verifier: Zeroizing::new("test-verifier".into()),
            expected_nonce: Some("nonce".into()),
        }
    }

    #[tokio::test]
    async fn metadata_omission_requires_operator_option_and_selects_one_token_auth_method() {
        let (mock, client, issuer, policy, server) = exchange_fixture(None).await;
        let strict = OidcOptions::default();
        let verified = OidcOptions {
            pkce: PkceMetadataPolicy::OperatorVerifiedS256,
            ..strict
        };
        let basic = OidcOptions {
            token_auth: TokenEndpointAuthMethod::ClientSecretBasic,
            ..verified
        };
        let post = OidcOptions {
            token_auth: TokenEndpointAuthMethod::ClientSecretPost,
            ..verified
        };
        let preflight = client
            .preflight(ProviderKind::Oidc, &issuer, strict, &policy)
            .await
            .unwrap();
        assert!(!preflight.allowed);
        assert_eq!(preflight.diagnostics[0].reason, Reason::PkceMetadataOmitted);
        let metadata = preflight.oidc.unwrap();
        assert_eq!(metadata.pkce_metadata, ProviderPkceMetadata::Omitted);
        assert_eq!(metadata.signing_algorithms, ["RS256"]);
        assert!(metadata.has_userinfo);
        assert!(
            metadata
                .endpoints
                .iter()
                .all(|endpoint| !endpoint.url.contains('?'))
        );
        let authorize = |options| UpstreamAuthRequest {
            kind: ProviderKind::Oidc,
            options,
            issuer: issuer.clone(),
            client_id: SPECIAL_ID.into(),
            callback_uri: Url::parse("https://runtime.example/callback").unwrap(),
            scopes: vec!["openid".into()],
            state: "state".into(),
            pkce_challenge: "challenge".into(),
            nonce: Some("nonce".into()),
        };
        assert!(
            client
                .authorization_url(authorize(strict), &policy)
                .await
                .is_err()
        );
        let url = client
            .authorization_url(authorize(verified), &policy)
            .await
            .unwrap();
        let query = url.query_pairs().collect::<HashMap<_, _>>();
        for (field, value) in [
            ("code_challenge_method", "S256"),
            ("code_challenge", "challenge"),
            ("state", "state"),
            ("nonce", "nonce"),
        ] {
            assert_eq!(query[field], value);
        }
        assert!(
            client
                .verify(exchange_request(&issuer, strict, "unused"), &policy)
                .await
                .is_err()
        );
        assert_eq!(mock.exchanges.load(Ordering::Relaxed), 0);
        for (options, code) in [(basic, "basic"), (post, "post"), (verified, "auto")] {
            assert!(
                client
                    .verify(exchange_request(&issuer, options, code), &policy)
                    .await
                    .is_ok()
            );
        }
        assert!(
            client
                .verify(exchange_request(&issuer, basic, "rejected"), &policy)
                .await
                .is_err()
        );
        assert_eq!(
            mock.exchanges.load(Ordering::Relaxed),
            4,
            "do not retry a code after client-auth rejection"
        );
        server.abort();
        for advertised in [json!(["plain"]), json!([]), Value::Null] {
            let (_, client, issuer, policy, server) = exchange_fixture(Some(advertised)).await;
            let result = client
                .preflight(ProviderKind::Oidc, &issuer, verified, &policy)
                .await
                .unwrap();
            assert!(!result.allowed);
            server.abort();
        }
    }

    #[tokio::test]
    async fn userinfo_enriches_only_bound_bearer_proofs_and_soft_failures_preserve_missing_fields()
    {
        let (mock, client, issuer, policy, server) = exchange_fixture(Some(json!(["S256"]))).await;
        for (code, email) in [
            ("success", Some("email@example.test")),
            ("same", Some("email@example.test")),
            ("false", None),
            ("string", None),
            ("different", None),
            ("coherent", Some("id@example.test")),
        ] {
            let profile = client
                .verify(
                    exchange_request(&issuer, OidcOptions::default(), code),
                    &policy,
                )
                .await
                .unwrap();
            assert_eq!(profile.name.as_deref(), Some("ID token display name"));
            assert_eq!(profile.locale.as_deref(), Some("fr"));
            assert_eq!(
                profile.avatar_url.unwrap().as_str(),
                "https://images.example.test/a.png"
            );
            assert_eq!(profile.verified_email.as_deref(), email);
            assert!(profile.preserve_missing_profile);
        }
        for code in ["mismatch", "nonsub"] {
            assert!(
                client
                    .verify(
                        exchange_request(&issuer, OidcOptions::default(), code),
                        &policy
                    )
                    .await
                    .is_err()
            );
        }
        for code in ["signed", "unavailable", "oversized", "not-bearer"] {
            let profile = client
                .verify(
                    exchange_request(&issuer, OidcOptions::default(), code),
                    &policy,
                )
                .await
                .unwrap();
            assert!(
                profile.preserve_missing_profile
                    && profile.locale.is_none()
                    && profile.verified_email.is_none()
            );
            assert_eq!(profile.name.as_deref(), Some("ID token display name"));
        }
        assert_eq!(mock.exchanges.load(Ordering::Relaxed), 12);
        assert_eq!(mock.userinfo_requests.load(Ordering::Relaxed), 11);
        server.abort();
    }

    #[test]
    fn accepts_google_scopes_and_rejects_unknown_critical_extensions() {
        let required = ["openid".into(), "profile".into(), "email".into()];
        assert!(grants_scopes(
            Some(
                "openid https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/userinfo.email extra"
            ),
            &required,
            true
        ));
        assert!(grants_scopes(None, &required, false));
        assert!(!grants_scopes(Some("openid profile"), &required, true));
        let protected =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"a","crit":["new"],"new":true}"#);
        assert!(protected_header(&format!("{protected}.a.a")).is_err());
    }
}

//! Upstream OIDC discovery, authorization and ID-token verification.
use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use owlauth_types::control::ProviderKind;
use reqwest::{Method, RequestBuilder, header};
use serde::{Deserialize, de::DeserializeOwned};
use subtle::ConstantTimeEq;
use tokio::{sync::Mutex, time::Instant};
use url::Url;

use super::{
    Clock, UpstreamAuthRequest, UpstreamIdentity, UpstreamProof, UpstreamProviderClient,
    egress::{EgressGuard, EgressPolicy},
    github,
};
use crate::{
    error::{AppError, ErrorKind},
    telemetry::Metrics,
};

const CACHE_TTL: Duration = Duration::from_mins(5);
const UNKNOWN_KEY_COOLDOWN: Duration = Duration::from_secs(30);
const CACHE_CAPACITY: usize = 256;
const BODY_LIMIT: usize = 64 * 1024;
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
    response_types_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    code_challenge_methods_supported: Option<Vec<String>>,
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
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct ProtectedHeader {
    alg: Algorithm,
    kid: String,
    #[serde(default, deserialize_with = "reject_extension")]
    #[serde(rename = "crit")]
    _crit: (),
    #[serde(default, deserialize_with = "reject_extension")]
    #[serde(rename = "b64")]
    _b64: (),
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
    name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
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
        let matches_issuer = document.issuer == issuer.as_str()
            || (issuer.path() == "/"
                && Some(document.issuer.as_str()) == issuer.as_str().strip_suffix('/'));
        if !matches_issuer
            || !contains(&document.response_types_supported, "code")
            || !contains(&document.id_token_signing_alg_values_supported, "RS256")
            || document
                .code_challenge_methods_supported
                .as_ref()
                .is_none_or(|methods| !contains(methods, "S256"))
        {
            return Err(proof_error("unsupported OIDC discovery metadata"));
        }
        // The authorization URL is sent to a browser rather than requested here. Validate it
        // against the very same origin and DNS policy before admitting it to the cache.
        let _ = self
            .guard
            .request(Method::GET, document.authorization_endpoint.clone(), policy)
            .await?;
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
        let keys = document
            .keys
            .into_iter()
            .filter(|key| {
                key.kty == "RSA"
                    && key.use_.as_deref().is_none_or(|use_| use_ == "sig")
                    && key.alg.as_deref().is_none_or(|alg| alg == "RS256")
                    && key
                        .key_ops
                        .as_ref()
                        .is_none_or(|ops| contains(ops, "verify"))
            })
            .collect();
        cache.keys = Some((Instant::now() + CACHE_TTL, keys));
        Ok(())
    }

    async fn key(
        &self,
        issuer: &Url,
        expected: &Discovery,
        kid: &str,
        policy: &EgressPolicy,
    ) -> Result<DecodingKey, AppError> {
        let entry = self.entry(issuer, policy).await?;
        let mut cache = entry.lock().await;
        let discovery = self.discovery(&mut cache, issuer, policy).await?;
        if discovery.issuer != expected.issuer
            || discovery.jwks_uri != expected.jwks_uri
            || discovery.token_endpoint != expected.token_endpoint
        {
            return Err(proof_error("OIDC metadata changed during code exchange"));
        }
        let fresh = cache
            .keys
            .as_ref()
            .is_some_and(|(expires, _)| *expires > Instant::now());
        if !fresh {
            self.fetch_keys(&mut cache, &discovery, policy).await?;
        }
        let mut key = matching_key(&cache, kid)?;
        if key.is_none()
            && fresh
            && cache
                .next_unknown_refresh
                .is_none_or(|after| after <= Instant::now())
        {
            cache.next_unknown_refresh = Some(Instant::now() + UNKNOWN_KEY_COOLDOWN);
            self.fetch_keys(&mut cache, &discovery, policy).await?;
            key = matching_key(&cache, kid)?;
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
        let exchange = match &discovery.token_endpoint_auth_methods_supported {
            Some(methods) if contains(methods, "client_secret_post") => {
                form.extend([
                    ("client_id", request.client_id.as_str()),
                    ("client_secret", request.client_secret.as_str()),
                ]);
                exchange
            }
            methods
                if methods
                    .as_ref()
                    .is_none_or(|m| contains(m, "client_secret_basic")) =>
            {
                exchange.basic_auth(
                    form_component(&request.client_id),
                    Some(form_component(&request.client_secret)),
                )
            }
            _ => {
                return Err(proof_error(
                    "unsupported OIDC token endpoint authentication",
                ));
            }
        };
        let token: TokenResponse = read_json(exchange.form(&form)).await?;
        if !grants_scopes(
            token.scope.as_deref(),
            &request.required_scopes,
            discovery.issuer.trim_end_matches('/') == "https://accounts.google.com",
        ) {
            return Err(proof_error("missing required OIDC scope"));
        }
        let header = protected_header(&token.id_token)?;
        let key = self
            .key(&request.issuer, &discovery, &header.kid, policy)
            .await?;
        claims(
            &token.id_token,
            &key,
            &discovery.issuer,
            &request.client_id,
            nonce,
            self.clock.now().unix_timestamp(),
        )
    }
}

#[async_trait]
impl UpstreamProviderClient for UpstreamRouter {
    async fn preflight(
        &self,
        kind: ProviderKind,
        issuer: &Url,
        policy: &EgressPolicy,
    ) -> Result<(), AppError> {
        self.observe(kind, "preflight", async {
            match kind {
                ProviderKind::Github => github::preflight(&self.guard, issuer, policy).await,
                ProviderKind::Oidc => {
                    let entry = self.entry(issuer, policy).await?;
                    let mut cache = entry.lock().await;
                    let discovery = self.discovery(&mut cache, issuer, policy).await?;
                    let _ = self
                        .guard
                        .request(Method::POST, discovery.token_endpoint.clone(), policy)
                        .await?;
                    if cache
                        .keys
                        .as_ref()
                        .is_none_or(|(expires, _)| *expires <= Instant::now())
                    {
                        self.fetch_keys(&mut cache, &discovery, policy).await?;
                    }
                    if cache.keys.as_ref().is_none_or(|(_, keys)| keys.is_empty()) {
                        return Err(proof_error("OIDC provider has no supported signing keys"));
                    }
                    Ok(())
                }
            }
        })
        .await
    }

    async fn authorization_url(
        &self,
        request: UpstreamAuthRequest,
        policy: &EgressPolicy,
    ) -> Result<Url, AppError> {
        self.observe(request.kind, "authorize", async {
            if request.kind == ProviderKind::Github {
                return github::authorization_url(&self.guard, request, policy).await;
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
            }
        })
        .await
    }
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
    if header.alg != Algorithm::RS256 || header.kid.is_empty() {
        return Err(invalid());
    }
    Ok(header)
}

fn matching_key(cache: &IssuerCache, kid: &str) -> Result<Option<DecodingKey>, AppError> {
    let mut matches = cache
        .keys
        .iter()
        .flat_map(|(_, keys)| keys)
        .filter(|key| key.kid.as_deref() == Some(kid));
    let Some(key) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(proof_error("ambiguous OIDC signing key"));
    }
    let (Some(n), Some(e)) = (&key.n, &key.e) else {
        return Err(proof_error("invalid OIDC RSA key"));
    };
    DecodingKey::from_rsa_components(n, e)
        .map(Some)
        .map_err(|_| proof_error("invalid OIDC RSA key"))
}

fn claims(
    token: &str,
    key: &DecodingKey,
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: i64,
) -> Result<UpstreamIdentity, AppError> {
    let mut validation = Validation::new(Algorithm::RS256);
    // Use one injected clock and one skew rule for all four temporal claims.
    validation.validate_exp = false;
    validation.validate_aud = false;
    let invalid = || proof_error("invalid OIDC ID token");
    let verified = jsonwebtoken::decode::<Claims>(token, key, &validation)
        .map_err(|_| invalid())?
        .claims;
    let audiences = match &verified.aud {
        Audience::One(audience) => std::slice::from_ref(audience),
        Audience::Many(audiences) => audiences,
    };
    let latest = now + CLOCK_SKEW;
    if verified.iss != issuer
        || !contains(audiences, client_id)
        || (audiences.len() > 1 && verified.azp.is_none())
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
        return Err(invalid());
    }
    Ok(UpstreamIdentity {
        issuer: issuer.to_owned(),
        subject: verified.sub,
        name: bounded(verified.name, 256),
        avatar_url: avatar(verified.picture),
        locale: bounded(verified.locale, 64),
        verified_email: bounded(
            verified
                .email
                .filter(|_| verified.email_verified == Some(true)),
            254,
        ),
    })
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
    let unavailable = || AppError::new(ErrorKind::Unavailable, "upstream HTTP request failed");
    let mut response = request
        .header(header::ACCEPT_ENCODING, "identity")
        .send()
        .await
        .map_err(|_| unavailable())?;
    if response.status().is_client_error() {
        return Err(proof_error("upstream rejected request"));
    }
    if !response.status().is_success()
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
            client.preflight(ProviderKind::Oidc, &issuer, &policy),
            client.preflight(ProviderKind::Oidc, &issuer, &policy)
        );
        one.unwrap();
        two.unwrap();
        assert_eq!(mock.discovery.load(Ordering::Relaxed), 1);
        assert_eq!(mock.jwks.load(Ordering::Relaxed), 1);
        let request = |kid: &str| UpstreamProof {
            kind: ProviderKind::Oidc,
            issuer: issuer.clone(),
            client_id: "client".into(),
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
                .preflight(ProviderKind::Oidc, &blocked, &EgressPolicy::default())
                .await
                .is_err()
        );
        let blocked_policy = EgressPolicy {
            origins: Some(vec![]),
            ip_allowlist: vec![],
        };
        assert!(
            client
                .preflight(ProviderKind::Oidc, &issuer, &blocked_policy)
                .await
                .is_err()
        );
        assert_eq!(mock.discovery.load(Ordering::Relaxed), 1);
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

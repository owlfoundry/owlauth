//! Fixed Feishu and Lark OAuth endpoints. Open IDs are scoped to the application.
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use super::{
    UpstreamAuthRequest, UpstreamIdentity, UpstreamProof,
    egress::{EgressGuard, EgressPolicy},
    oidc::{avatar, bounded, proof_error, read_json, read_json_status, valid_bearer},
};
use crate::error::AppError;

#[derive(Clone, Copy)]
pub(crate) enum Region {
    Feishu,
    Lark,
}

impl Region {
    pub(crate) fn from_issuer(issuer: &str) -> Option<Self> {
        match issuer {
            "https://open.feishu.cn" | "https://open.feishu.cn/" => Some(Self::Feishu),
            "https://open.larksuite.com" | "https://open.larksuite.com/" => Some(Self::Lark),
            _ => None,
        }
    }

    pub(crate) const fn issuer(self) -> &'static str {
        match self {
            Self::Feishu => "https://open.feishu.cn",
            Self::Lark => "https://open.larksuite.com",
        }
    }

    pub(crate) const fn brand(self) -> &'static str {
        match self {
            Self::Feishu => "feishu",
            Self::Lark => "lark",
        }
    }

    const fn endpoints(self) -> [&'static str; 3] {
        match self {
            Self::Feishu => [
                "https://accounts.feishu.cn/open-apis/authen/v1/authorize",
                "https://accounts.feishu.cn/oauth/v3/token",
                "https://open.feishu.cn/open-apis/authen/v1/user_info",
            ],
            Self::Lark => [
                "https://accounts.larksuite.com/open-apis/authen/v1/authorize",
                "https://open.larksuite.com/open-apis/authen/v2/oauth/token",
                "https://open.larksuite.com/open-apis/authen/v1/user_info",
            ],
        }
    }

    fn identity_issuer(self, client_id: &str) -> String {
        format!(
            "urn:owlauth:feishu:{}:{}",
            self.brand(),
            utf8_percent_encode(client_id, NON_ALPHANUMERIC)
        )
    }
}

fn region(issuer: &Url) -> Result<Region, AppError> {
    Region::from_issuer(issuer.as_str())
        .ok_or_else(|| proof_error("unsupported Feishu or Lark issuer"))
}

fn endpoint(value: &str) -> Url {
    Url::parse(value).expect("valid provider endpoint")
}

pub(super) async fn preflight(
    guard: &EgressGuard,
    issuer: &Url,
    policy: &EgressPolicy,
) -> Result<(), AppError> {
    for (url, method) in
        region(issuer)?
            .endpoints()
            .into_iter()
            .zip([Method::GET, Method::POST, Method::GET])
    {
        let _ = guard.request(method, endpoint(url), policy).await?;
    }
    Ok(())
}

pub(super) async fn authorization_url(
    guard: &EgressGuard,
    request: UpstreamAuthRequest,
    policy: &EgressPolicy,
) -> Result<Url, AppError> {
    let region = region(&request.issuer)?;
    let mut url = endpoint(region.endpoints()[0]);
    let _ = guard.request(Method::GET, url.clone(), policy).await?;
    authorize(region, &mut url, &request);
    Ok(url)
}

fn authorize(region: Region, url: &mut Url, request: &UpstreamAuthRequest) {
    let mut query = url.query_pairs_mut();
    query.extend_pairs([
        ("client_id", request.client_id.as_str()),
        ("redirect_uri", request.callback_uri.as_str()),
        ("state", request.state.as_str()),
        ("code_challenge", request.pkce_challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]);
    if matches!(region, Region::Feishu) {
        query.append_pair("response_type", "code");
    }
    if !request.scopes.is_empty() {
        query.append_pair("scope", &request.scopes.join(" "));
    }
}

#[derive(Serialize)]
struct Exchange<'a> {
    grant_type: &'static str,
    client_id: &'a str,
    client_secret: &'a str,
    code: &'a str,
    redirect_uri: &'a str,
    code_verifier: &'a str,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TokenCode {
    Number(i64),
    Text(String),
}

#[derive(Deserialize)]
struct TokenResponse {
    code: TokenCode,
    access_token: Option<String>,
    token_type: Option<String>,
    scope: Option<String>,
}

impl TokenResponse {
    fn bearer(self, required_scopes: &[String]) -> Result<Zeroizing<String>, AppError> {
        match self.code {
            TokenCode::Number(0) => (),
            TokenCode::Text(value) if value == "0" => (),
            _ => return Err(proof_error("provider rejected token exchange")),
        }
        let granted = self.scope.as_deref().unwrap_or_default();
        if !required_scopes.iter().all(|required| {
            granted
                .split_ascii_whitespace()
                .any(|scope| scope == required)
        }) {
            return Err(proof_error("provider did not grant the configured scopes"));
        }
        self.access_token
            .map(Zeroizing::new)
            .filter(|token| valid_bearer(token, self.token_type.as_deref()))
            .ok_or_else(|| proof_error("invalid provider bearer token"))
    }
}

#[derive(Deserialize)]
struct UserInfo {
    code: i64,
    data: Option<User>,
}

#[derive(Deserialize)]
struct User {
    open_id: String,
    tenant_key: Option<String>,
    name: Option<String>,
    en_name: Option<String>,
    avatar_url: Option<String>,
}

pub(super) async fn verify(
    guard: &EgressGuard,
    request: UpstreamProof,
    policy: &EgressPolicy,
) -> Result<UpstreamIdentity, AppError> {
    let region = region(&request.issuer)?;
    let [_, token, userinfo] = region.endpoints();
    verify_at(
        guard,
        request,
        policy,
        region,
        endpoint(token),
        endpoint(userinfo),
    )
    .await
}

async fn verify_at(
    guard: &EgressGuard,
    request: UpstreamProof,
    policy: &EgressPolicy,
    region: Region,
    token_url: Url,
    userinfo_url: Url,
) -> Result<UpstreamIdentity, AppError> {
    let payload = serde_json::to_vec(&Exchange {
        grant_type: "authorization_code",
        client_id: &request.client_id,
        client_secret: &request.client_secret,
        code: &request.code,
        redirect_uri: request.callback_uri.as_str(),
        code_verifier: &request.pkce_verifier,
    })
    .map_err(|_| {
        AppError::new(
            crate::error::ErrorKind::Internal,
            "encode provider token request",
        )
    })?;
    let exchange = guard
        .request(Method::POST, token_url, policy)
        .await?
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload);
    let token = read_json::<TokenResponse>(exchange)
        .await?
        .bearer(&request.required_scopes)?;
    let userinfo = guard
        .request(Method::GET, userinfo_url, policy)
        .await?
        .bearer_auth(token.as_str());
    let response: UserInfo = read_json_status(userinfo, |status| status == StatusCode::OK).await?;
    let user = response
        .data
        .filter(|_| response.code == 0)
        .ok_or_else(|| proof_error("provider rejected user information request"))?;
    if request
        .expected_tenant_key
        .as_deref()
        .is_some_and(|expected| user.tenant_key.as_deref() != Some(expected))
    {
        return Err(proof_error("provider tenant does not match"));
    }
    let subject =
        bounded(Some(user.open_id), 512).ok_or_else(|| proof_error("invalid provider open ID"))?;
    Ok(UpstreamIdentity {
        issuer: region.identity_issuer(&request.client_id),
        subject,
        name: bounded(user.name, 256).or_else(|| bounded(user.en_name, 256)),
        avatar_url: avatar(user.avatar_url),
        locale: None,
        verified_email: None,
        preserve_missing_profile: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::OidcOptions;
    use axum::{
        Json, Router,
        http::HeaderMap,
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use std::{collections::BTreeMap, time::Duration};

    #[test]
    fn authorization_uses_fixed_regional_urls_and_only_documented_parameters() {
        let mut scopes = Vec::new();
        for (region, authorization, token) in [
            (
                Region::Feishu,
                "https://accounts.feishu.cn/open-apis/authen/v1/authorize",
                "https://accounts.feishu.cn/oauth/v3/token",
            ),
            (
                Region::Lark,
                "https://accounts.larksuite.com/open-apis/authen/v1/authorize",
                "https://open.larksuite.com/open-apis/authen/v2/oauth/token",
            ),
        ] {
            let request = UpstreamAuthRequest {
                kind: owlauth_types::control::ProviderKind::Feishu,
                options: OidcOptions::default(),
                issuer: endpoint(region.issuer()),
                client_id: "app:id".to_owned(),
                callback_uri: endpoint("https://auth.example/callback/"),
                scopes: scopes.clone(),
                state: "state".to_owned(),
                pkce_challenge: "challenge".to_owned(),
                nonce: None,
            };
            let [authorize_url, token_url, user] = region.endpoints();
            assert_eq!(authorize_url, authorization);
            assert_eq!(token_url, token);
            assert_eq!(
                user,
                format!("{}/open-apis/authen/v1/user_info", region.issuer())
            );
            let mut url = endpoint(authorize_url);
            authorize(region, &mut url, &request);
            let mut expected = BTreeMap::from([
                ("client_id", "app:id"),
                ("redirect_uri", "https://auth.example/callback/"),
                ("state", "state"),
                ("code_challenge", "challenge"),
                ("code_challenge_method", "S256"),
            ]);
            if matches!(region, Region::Feishu) {
                expected.insert("response_type", "code");
            } else {
                expected.insert("scope", "a b");
            }
            assert_eq!(
                url.query_pairs().collect::<BTreeMap<_, _>>(),
                expected
                    .into_iter()
                    .map(|(k, v)| (k.into(), v.into()))
                    .collect()
            );
            scopes = vec!["a".to_owned(), "b".to_owned()];
        }
        for issuer in [
            "https://open.feishu.cn.evil.test",
            "https://open.feishu.cn/path",
            "https://open.larksuite.com?scope=x",
            "http://open.feishu.cn",
        ] {
            assert!(Region::from_issuer(issuer).is_none());
        }
        assert_eq!(
            Region::Feishu.identity_issuer("app:id"),
            "urn:owlauth:feishu:feishu:app%3Aid"
        );
        assert_ne!(
            Region::Feishu.identity_issuer("app:id"),
            Region::Feishu.identity_issuer("app%3Aid")
        );
        assert_ne!(
            Region::Feishu.identity_issuer("app:id"),
            Region::Lark.identity_issuer("app:id")
        );
    }

    #[test]
    fn configured_scopes_must_be_granted() {
        let required = vec!["read:item".to_owned(), "read:user".to_owned()];
        for (granted, accepted) in [
            (Some("read:user read:item extra"), true),
            (Some("read:user"), false),
            (None, false),
        ] {
            let response: TokenResponse = serde_json::from_value(json!({
                "code": 0, "access_token": "example", "token_type": "Bearer", "scope": granted,
            }))
            .unwrap();
            assert_eq!(response.bearer(&required).is_ok(), accepted);
        }
    }

    async fn token(headers: HeaderMap, Json(body): Json<Value>) -> Json<Value> {
        assert_eq!(headers["Content-Type"], "application/json");
        assert!(!headers.contains_key("Authorization"));
        let code = body["code"].as_str().unwrap();
        assert_eq!(
            body,
            json!({"grant_type":"authorization_code", "client_id":"app:id", "client_secret":"fixture-secret", "code":code, "redirect_uri":"https://auth.example/callback/", "code_verifier":"fixture-verifier"})
        );
        Json(match code {
            "failed-token" => {
                json!({"code":20063,"access_token":"reachable","token_type":"Bearer","error_description":"do not expose this"})
            }
            "nested-token" => {
                json!({"code":0,"data":{"access_token":"reachable","token_type":"Bearer"}})
            }
            "bad-bearer" => json!({"code":0,"access_token":"reachable","token_type":"DPoP"}),
            "invalid-token" => {
                json!({"code":"00","access_token":"reachable","token_type":"Bearer"})
            }
            _ => {
                json!({"code":if code == "other-tenant" {json!("0")} else {json!(0)},"access_token":code,"token_type":"Bearer","expires_in":3600})
            }
        })
    }

    async fn user(headers: HeaderMap) -> (StatusCode, Json<Value>) {
        assert_eq!(headers["Accept-Encoding"], "identity");
        let token = headers["Authorization"]
            .to_str()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let mut data = json!({"open_id":"open-subject","tenant_key":"our-tenant","name":"","en_name":"Profile Name","avatar_url":"https://images.example/face","email":"ignored@example.test","enterprise_email":"ignored@example.test","union_id":"not-the-subject"});
        let status = match token {
            "reachable" => panic!("invalid token response reached UserInfo"),
            "failed-user" => {
                return (
                    StatusCode::OK,
                    Json(json!({"code":1,"msg":"do not expose this","data":data})),
                );
            }
            "other-tenant" => {
                data["tenant_key"] = json!("another");
                StatusCode::OK
            }
            "missing-tenant" => {
                data.as_object_mut().unwrap().remove("tenant_key");
                StatusCode::OK
            }
            "empty-id" => {
                data["open_id"] = json!("");
                StatusCode::OK
            }
            "wrong-status" => StatusCode::CREATED,
            _ => StatusCode::OK,
        };
        (status, Json(json!({"code":0,"data":data})))
    }

    #[tokio::test]
    async fn exchange_requires_flat_bearer_and_successful_tenant_bound_user_info() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let mock = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new()
                    .route("/token", post(token))
                    .route("/user_info", get(user)),
            )
            .await
            .unwrap();
        });
        let guard = EgressGuard::new(Duration::from_secs(5), None, true).unwrap();
        let policy = EgressPolicy {
            origins: Some(vec![origin.clone()]),
            ip_allowlist: vec![],
        };
        let login = |code: &str, tenant: Option<&str>| {
            let request = UpstreamProof {
                kind: owlauth_types::control::ProviderKind::Feishu,
                options: OidcOptions::default(),
                issuer: endpoint(Region::Lark.issuer()),
                client_id: "app:id".to_owned(),
                client_secret: Zeroizing::new("fixture-secret".to_owned()),
                expected_tenant_key: tenant.map(str::to_owned),
                callback_uri: endpoint("https://auth.example/callback/"),
                required_scopes: Vec::new(),
                code: Zeroizing::new(code.to_owned()),
                pkce_verifier: Zeroizing::new("fixture-verifier".to_owned()),
                expected_nonce: None,
            };
            verify_at(
                &guard,
                request,
                &policy,
                Region::Lark,
                endpoint(&format!("{origin}/token")),
                endpoint(&format!("{origin}/user_info")),
            )
        };
        let profile = login("valid", Some("our-tenant")).await.unwrap();
        assert_eq!(profile.issuer, "urn:owlauth:feishu:lark:app%3Aid");
        assert_eq!(profile.subject, "open-subject");
        assert_eq!(profile.name.as_deref(), Some("Profile Name"));
        assert_eq!(
            profile.avatar_url.as_ref().map(Url::as_str),
            Some("https://images.example/face")
        );
        assert_eq!(profile.verified_email, None);
        assert!(login("other-tenant", None).await.is_ok());
        assert!(login("missing-tenant", None).await.is_ok());
        for code in [
            "failed-token",
            "nested-token",
            "bad-bearer",
            "invalid-token",
            "failed-user",
            "other-tenant",
            "missing-tenant",
            "empty-id",
            "wrong-status",
        ] {
            let result = login(code, Some("our-tenant")).await;
            let Err(error) = result else {
                panic!("{code} was accepted");
            };
            assert!(!format!("{error:?}").contains("do not expose this"));
        }
        mock.abort();
    }
}

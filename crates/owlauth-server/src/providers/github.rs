//! The fixed github.com OAuth and REST endpoints. Profile email is not proof of verification.
use reqwest::{Method, RequestBuilder, header};
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

use super::{
    UpstreamAuthRequest, UpstreamIdentity, UpstreamProof,
    egress::{EgressGuard, EgressPolicy},
    oidc::{authorization_parameters, avatar, bounded, proof_error, read_json},
};

const ISSUER: &str = "https://github.com";
const AUTHORIZE: &str = "https://github.com/login/oauth/authorize";
const TOKEN: &str = "https://github.com/login/oauth/access_token";
const USER: &str = "https://api.github.com/user";
const EMAILS: &str = "https://api.github.com/user/emails?per_page=100";

#[derive(Deserialize)]
struct ExchangeResponse {
    access_token: String,
    token_type: String,
    scope: Option<String>,
}

#[derive(Deserialize)]
struct User {
    id: u64,
    name: Option<String>,
    avatar_url: Option<String>,
}

#[derive(Deserialize)]
struct AccountAddress {
    email: String,
    primary: bool,
    verified: bool,
}

fn validate_issuer(issuer: &Url) -> Result<(), crate::error::AppError> {
    if issuer.as_str() == "https://github.com/" {
        Ok(())
    } else {
        Err(proof_error("unsupported GitHub issuer"))
    }
}

pub(super) async fn preflight(
    guard: &EgressGuard,
    issuer: &Url,
    policy: &EgressPolicy,
) -> Result<(), crate::error::AppError> {
    validate_issuer(issuer)?;
    for (method, endpoint) in [
        (Method::GET, AUTHORIZE),
        (Method::POST, TOKEN),
        (Method::GET, USER),
    ] {
        let _ = guard
            .request(
                method,
                Url::parse(endpoint).expect("static GitHub URL"),
                policy,
            )
            .await?;
    }
    Ok(())
}

pub(super) async fn authorization_url(
    guard: &EgressGuard,
    request: UpstreamAuthRequest,
    policy: &EgressPolicy,
) -> Result<Url, crate::error::AppError> {
    validate_issuer(&request.issuer)?;
    let mut url = Url::parse(AUTHORIZE).expect("static GitHub URL");
    let _ = guard.request(Method::GET, url.clone(), policy).await?;
    authorization_parameters(&mut url, &request);
    Ok(url)
}

pub(super) async fn verify(
    guard: &EgressGuard,
    request: UpstreamProof,
    policy: &EgressPolicy,
) -> Result<UpstreamIdentity, crate::error::AppError> {
    validate_issuer(&request.issuer)?;
    let form = [
        ("client_id", request.client_id.as_str()),
        ("client_secret", request.client_secret.as_str()),
        ("code", request.code.as_str()),
        ("redirect_uri", request.callback_uri.as_str()),
        ("code_verifier", request.pkce_verifier.as_str()),
    ];
    let exchange = guard
        .request(
            Method::POST,
            Url::parse(TOKEN).expect("static GitHub URL"),
            policy,
        )
        .await?
        .header(header::ACCEPT, "application/json")
        .form(&form);
    let token: ExchangeResponse = read_json(exchange).await?;
    let access_token = Zeroizing::new(token.access_token);
    let granted = |required: &str| {
        token
            .scope
            .as_deref()
            .is_none_or(|scopes| github_scope(scopes, required))
    };
    if access_token.is_empty()
        || access_token.len() > 8192
        || !token.token_type.eq_ignore_ascii_case("bearer")
        || !request
            .required_scopes
            .iter()
            .all(|required| granted(required))
    {
        return Err(proof_error("invalid GitHub token or scopes"));
    }
    let user: User = read_json(api_request(guard, USER, &access_token, policy).await?).await?;
    if user.id == 0 {
        return Err(proof_error("invalid GitHub account ID"));
    }
    let verified_email = if request
        .required_scopes
        .iter()
        .any(|scope| matches!(scope.as_str(), "user" | "user:email"))
        && granted("user:email")
    {
        let emails: Vec<AccountAddress> =
            read_json(api_request(guard, EMAILS, &access_token, policy).await?).await?;
        emails
            .into_iter()
            .find(|email| email.primary && email.verified)
            .and_then(|email| bounded(Some(email.email), 254))
    } else {
        None
    };
    Ok(UpstreamIdentity {
        issuer: ISSUER.to_owned(),
        subject: user.id.to_string(),
        name: bounded(user.name, 256),
        avatar_url: avatar(user.avatar_url),
        locale: None,
        verified_email,
        preserve_missing_profile: false,
    })
}

fn github_scope(granted: &str, required: &str) -> bool {
    granted
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .any(|scope| {
            scope == required || (scope == "user" && matches!(required, "read:user" | "user:email"))
        })
}

async fn api_request(
    guard: &EgressGuard,
    url: &str,
    token: &str,
    policy: &EgressPolicy,
) -> Result<RequestBuilder, crate::error::AppError> {
    Ok(guard
        .request(
            Method::GET,
            Url::parse(url).expect("static GitHub URL"),
            policy,
        )
        .await?
        .header(header::USER_AGENT, "owlauth-server")
        .header(header::ACCEPT, "application/vnd.github+json")
        .bearer_auth(token))
}

#[cfg(test)]
mod tests {
    use super::github_scope;

    #[test]
    fn github_scopes_can_accumulate_and_be_normalized() {
        assert!(github_scope("repo,user:email read:user", "read:user"));
        assert!(github_scope("repo,user:email read:user", "user:email"));
        assert!(github_scope("repo,user", "read:user"));
        assert!(!github_scope("repo,user:email", "read:user"));
    }
}

//! Stateless browser-only Control authority. The operator bearer is never stored in the cookie.
use axum::http::{HeaderMap, HeaderValue, Method, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    config::ControlApiKey,
    error::{AppError, ErrorKind},
};

const LIFETIME: i64 = 86_400;
const CONSOLE_HEADER: &str = "x-owlauth-console";
const FETCH_SITE: &str = "sec-fetch-site";

#[derive(Clone)]
pub(super) struct ConsoleSession {
    signing_key: Zeroizing<[u8; 32]>,
    origin: String,
    secure: bool,
}

/// Inserted only by the Control HTTP admission layer, never by an incoming header.
#[derive(Clone)]
pub(super) struct ConsoleAuthorized;

impl ConsoleSession {
    pub(super) fn new(operator: &ControlApiKey, deployment: &str, url: &Url) -> Self {
        let origin = url.origin().ascii_serialization();
        Self {
            signing_key: operator.console_signing_key(deployment, &origin),
            origin,
            secure: url.scheme() == "https",
        }
    }

    pub(super) fn endpoint_admitted(&self, headers: &HeaderMap, method: &Method) -> bool {
        single(headers, FETCH_SITE, "same-origin") && self.admitted(headers, method)
    }

    fn admitted(&self, headers: &HeaderMap, method: &Method) -> bool {
        single(headers, CONSOLE_HEADER, "1")
            && super::control::admitted_browser_request(headers, method, &self.origin)
            && (matches!(*method, Method::GET | Method::HEAD)
                || single(headers, header::ORIGIN.as_str(), &self.origin))
    }

    pub(super) fn authorize(&self, headers: &HeaderMap, method: &Method) -> bool {
        !headers.contains_key(header::AUTHORIZATION)
            && self.admitted(headers, method)
            && self
                .read_cookie(headers)
                .is_some_and(|token| self.valid(token, OffsetDateTime::now_utc().unix_timestamp()))
    }

    pub(super) fn issue(&self) -> Result<HeaderValue, AppError> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce)
            .map_err(|_| AppError::new(ErrorKind::Unavailable, "Console session randomness"))?;
        let token = self.sign(OffsetDateTime::now_utc().unix_timestamp() + LIFETIME, nonce);
        Ok(self.cookie(&token, LIFETIME))
    }

    pub(super) fn clear(&self) -> HeaderValue {
        self.cookie("", 0)
    }

    fn name(&self) -> &'static str {
        if self.secure {
            "__Host-owl_console"
        } else {
            "owl_console"
        }
    }

    fn cookie(&self, value: &str, max_age: i64) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}",
            self.name()
        ))
        .expect("Console cookie is ASCII")
    }

    fn read_cookie<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        let matches = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok());
        let mut cookies = matches
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| {
                let (key, value) = pair.trim().split_once('=')?;
                (key == self.name()).then_some(value)
            });
        let token = cookies.next()?;
        cookies.next().is_none().then_some(token)
    }

    fn mac(&self, payload: &str) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.signing_key.as_ref())
            .expect("HMAC accepts a 32-byte key");
        mac.update(payload.as_bytes());
        mac
    }

    fn sign(&self, expires: i64, nonce: [u8; 16]) -> String {
        let nonce = URL_SAFE_NO_PAD.encode(nonce);
        let payload = format!("v1.{expires}.{nonce}");
        let tag = URL_SAFE_NO_PAD.encode(self.mac(&payload).finalize().into_bytes());
        format!("{payload}.{tag}")
    }

    fn valid(&self, token: &str, now: i64) -> bool {
        let Some((payload, tag)) = token.rsplit_once('.') else {
            return false;
        };
        let Some((expires, nonce)) = payload.strip_prefix("v1.").and_then(|p| p.split_once('.'))
        else {
            return false;
        };
        if !expires.parse::<i64>().is_ok_and(|exp| exp > now)
            || nonce.len() != 22
            || tag.len() != 43
        {
            return false;
        }
        URL_SAFE_NO_PAD
            .decode(tag)
            .is_ok_and(|tag| self.mac(payload).verify_slice(&tag).is_ok())
    }
}

fn single(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    values.next().is_some_and(|value| value == expected) && values.next().is_none()
}

#[test]
fn expiry_and_key_rotation_and_audience_invalidate_signed_sessions() {
    let url = Url::parse("https://control.example/").unwrap();
    let key = ControlApiKey::console_test_key(4);
    let session = ConsoleSession::new(&key, "deployment", &url);
    let token = session.sign(100, [1; 16]);
    assert!(ConsoleSession::new(&key, "deployment", &url).valid(&token, 99));
    assert!(!session.valid(&token, 100));
    assert!(!session.valid(&token.replace(".100.", ".200."), 99));
    assert!(
        !ConsoleSession::new(&ControlApiKey::console_test_key(5), "deployment", &url)
            .valid(&token, 99)
    );
    assert!(!ConsoleSession::new(&key, "other", &url).valid(&token, 99));
    let other = Url::parse("https://other.example/").unwrap();
    assert!(!ConsoleSession::new(&key, "deployment", &other).valid(&token, 99));
}

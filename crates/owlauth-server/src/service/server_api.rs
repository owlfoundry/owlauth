//! Server-only key admission and online access-token verification.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use owlauth_types::server::{
    ServerApplicationUserProjection, ServerUser, ServerUserStatus, ServerUsers, TokenIntrospection,
};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool, Postgres, Transaction};
use std::time::Duration;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    crypto::{VersionedKeyRing, secret_eq, verify_ed25519},
    db::server_api as db,
    error::{AppError, ErrorKind},
};

const KEY_PREFIX: &str = "owl_sk_v1_";
const TIME_SKEW: i64 = 60;

pub(crate) fn random<const N: usize>() -> Result<[u8; N], AppError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| AppError::new(ErrorKind::Unavailable, "random material"))?;
    Ok(bytes)
}

pub(crate) struct ServerCredential {
    pub key_id: String,
    secret: Zeroizing<[u8; 32]>,
}

impl ServerCredential {
    pub(crate) fn generate() -> Result<Self, AppError> {
        Ok(Self {
            key_id: URL_SAFE_NO_PAD.encode(random::<16>()?),
            secret: Zeroizing::new(random()?),
        })
    }

    fn parse(raw: &str) -> Option<Self> {
        let (key_id, secret) = raw.strip_prefix(KEY_PREFIX)?.split_once('.')?;
        if key_id.len() != 22 || secret.len() != 43 {
            return None;
        }
        let mut id_bytes = [0; 16];
        if URL_SAFE_NO_PAD.decode_slice(key_id, &mut id_bytes).ok()? != id_bytes.len() {
            return None;
        }
        let mut bytes = Zeroizing::new([0; 32]);
        if URL_SAFE_NO_PAD.decode_slice(secret, bytes.as_mut()).ok()? != bytes.len() {
            return None;
        }
        Some(Self {
            key_id: key_id.to_owned(),
            secret: bytes,
        })
    }

    pub(crate) fn prefix(&self) -> String {
        format!("{KEY_PREFIX}{}", self.key_id)
    }

    pub(crate) fn reveal(&self) -> String {
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(self.secret.as_ref()));
        format!("{}.{encoded}", self.prefix(), encoded = encoded.as_str())
    }

    pub(crate) fn digest(
        &self,
        keys: &VersionedKeyRing,
        version: i32,
        project: Uuid,
    ) -> Result<[u8; 32], AppError> {
        keys.digest(
            version,
            b"project-server-key",
            &[project.as_bytes(), self.key_id.as_bytes()],
            self.secret.as_ref(),
        )
        .map_err(|cause| {
            AppError::new(ErrorKind::Unavailable, "server key digest").with_cause(cause)
        })
    }
}

/// Projection read/lookup authority is kept separate from the server-key ring.
#[derive(Clone)]
pub(crate) struct EmailData(pub(crate) VersionedKeyRing);

impl EmailData {
    pub(crate) async fn lookup(
        &self,
        conn: &mut PgConnection,
        project: Uuid,
        input: &str,
    ) -> Result<db::UserRow, AppError> {
        let email = canonical_email(input)?;
        let versions: Vec<_> = self.0.versions().collect();
        let digests = versions
            .iter()
            .map(|&version| {
                self.0
                    .digest(
                        version,
                        b"email-lookup",
                        &[project.as_bytes()],
                        email.as_bytes(),
                    )
                    .map(|d| d.to_vec())
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|cause| {
                AppError::new(ErrorKind::Unavailable, "email lookup digest").with_cause(cause)
            })?;
        db::user_by_email(conn, project, &versions, &digests)
            .await?
            .ok_or_else(|| missing("user email"))
    }

    fn open_binding(
        &self,
        project: Uuid,
        app: Uuid,
        user: Uuid,
        material: &[u8],
    ) -> Result<String, AppError> {
        let plaintext = self
            .0
            .open(
                b"binding-email",
                &[project.as_bytes(), app.as_bytes(), user.as_bytes()],
                material,
            )
            .map_err(|cause| {
                AppError::new(ErrorKind::Unavailable, "binding email").with_cause(cause)
            })?;
        Ok(std::str::from_utf8(&plaintext)
            .map_err(|cause| AppError::new(ErrorKind::Internal, "binding email").with_cause(cause))?
            .to_owned())
    }
}

pub(crate) fn canonical_email(input: &str) -> Result<String, AppError> {
    let address = input.trim_matches(|c: char| c.is_ascii_whitespace());
    let (local, domain) = address
        .split_once('@')
        .ok_or_else(|| invalid("email address"))?;
    if address.len() > 254
        || !(1..=64).contains(&local.len())
        || !(1..=253).contains(&domain.len())
        || domain.contains('@')
        || address
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>'))
    {
        return Err(invalid("email address"));
    }
    Ok(address.to_ascii_lowercase())
}

#[derive(Clone)]
pub(crate) struct ServerService {
    pub pool: PgPool,
    pub key_ring: VersionedKeyRing,
    pub email: EmailData,
    pub auth_url: Url,
}

pub(crate) struct ServerRead {
    tx: Transaction<'static, Postgres>,
    project: Uuid,
    project_public_id: String,
    key_to_touch: Option<String>,
}

impl ServerService {
    pub(crate) async fn admit(&self, project: Uuid, raw: &str) -> Result<ServerRead, AppError> {
        let key = ServerCredential::parse(raw).ok_or_else(unauthorized)?;
        let mut tx = db::snapshot(&self.pool).await?;
        let row = db::credential(&mut tx, project, &key.key_id)
            .await?
            .ok_or_else(unauthorized)?;
        let digest = key
            .digest(&self.key_ring, row.digest_version, project)
            .map_err(|_| unauthorized())?;
        if !secret_eq(&row.credential_digest, &digest) {
            return Err(unauthorized());
        }
        Ok(ServerRead {
            tx,
            project,
            project_public_id: row.public_id,
            key_to_touch: row.touch_due.then_some(key.key_id),
        })
    }

    pub(crate) async fn finish_read(&self, read: ServerRead) -> Result<(), AppError> {
        read.tx.commit().await?;
        if let Some(key) = read.key_to_touch {
            let touch = db::touch_key(&self.pool, read.project, &key);
            match tokio::time::timeout(Duration::from_millis(100), touch).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    AppError::new(ErrorKind::Unavailable, "touch server key last_used_at")
                        .with_cause(error)
                        .log();
                }
                Err(_) => tracing::warn!("timed out touching server key last_used_at"),
            }
        }
        Ok(())
    }

    pub(crate) async fn lookup(
        &self,
        read: &mut ServerRead,
        email: &str,
    ) -> Result<ServerUser, AppError> {
        self.email
            .lookup(&mut read.tx, read.project, email)
            .await
            .and_then(|row| user_dto(read.project, &row))
    }

    pub(crate) async fn projection(
        &self,
        read: &mut ServerRead,
        app: Uuid,
        user: Uuid,
    ) -> Result<ServerApplicationUserProjection, AppError> {
        let project = read.project;
        let row = db::projection(&mut read.tx, project, app, user)
            .await?
            .ok_or_else(|| missing("application user binding"))?;
        let verified_email = row
            .verified_email_envelope
            .as_deref()
            .map(|e| self.email.open_binding(project, app, user, e))
            .transpose()?;
        Ok(ServerApplicationUserProjection {
            project_id: project.to_string(),
            application_id: app.to_string(),
            user_id: user.to_string(),
            revision: row.projection_revision,
            display_name: row.display_name,
            picture_url: row.picture_url,
            locale: row.locale,
            verified_email,
        })
    }

    pub(crate) async fn introspect(
        &self,
        read: &mut ServerRead,
        raw: &str,
        expected_app: Option<&str>,
    ) -> Result<TokenIntrospection, AppError> {
        let Some(token) = ParsedToken::parse(raw) else {
            return Ok(TokenIntrospection::inactive());
        };
        let Some(public) = db::verification_key(&mut read.tx, read.project, &token.kid).await?
        else {
            return Ok(TokenIntrospection::inactive());
        };
        let issuer = format!(
            "{}/projects/{}",
            self.auth_url.as_str().trim_end_matches('/'),
            read.project_public_id
        );
        let Some(claims) = token.verified_claims(&public, &issuer, &read.project_public_id) else {
            return Ok(TokenIntrospection::inactive());
        };
        let Some(app) = db::active_session(
            &mut read.tx,
            read.project,
            claims.sid,
            claims.sub,
            &claims.app_id,
        )
        .await?
        else {
            return Ok(TokenIntrospection::inactive());
        };
        if expected_app.is_some_and(|expected| {
            Uuid::parse_str(expected).ok() != Some(app) && expected != claims.app_id
        }) {
            return Ok(TokenIntrospection::inactive());
        }
        Ok(TokenIntrospection::active(
            read.project.to_string(),
            app.to_string(),
            claims.sub.to_string(),
            claims.sid.to_string(),
            timestamp(claims.issued),
            timestamp(claims.expires),
        ))
    }
}

impl ServerRead {
    pub(crate) async fn list(&mut self, page: Page<UserCursor>) -> Result<ServerUsers, AppError> {
        let mut rows = db::users(
            &mut self.tx,
            self.project,
            page.after.map(|cursor| (cursor.created_at, cursor.id)),
            i64::from(page.limit) + 1,
        )
        .await?;
        let next_cursor = page.trim(&mut rows, |row| {
            UserCursor {
                created_at: row.created_at,
                id: row.id,
            }
            .encode()
        });
        let items = rows
            .into_iter()
            .map(|row| user_dto(self.project, &row))
            .collect::<Result<_, _>>()?;
        Ok(ServerUsers { items, next_cursor })
    }

    pub(crate) async fn get(&mut self, user: Uuid) -> Result<ServerUser, AppError> {
        let row = db::user(&mut self.tx, self.project, user)
            .await?
            .ok_or_else(|| missing("project user"))?;
        user_dto(self.project, &row)
    }
}

#[derive(Deserialize)]
pub(crate) struct PageQuery {
    pub cursor: Option<String>,
    pub limit: Option<u16>,
}

#[derive(Clone, Copy)]
pub(crate) struct Page<C = Uuid> {
    pub after: Option<C>,
    pub limit: u16,
}

impl Page {
    pub(crate) fn parse(cursor: Option<&str>, limit: Option<u16>) -> Result<Self, AppError> {
        let after = cursor
            .map(|text| Uuid::parse_str(text).map_err(|_| invalid("pagination cursor")))
            .transpose()?;
        Self::new(after, limit)
    }
}

impl Page<UserCursor> {
    pub(crate) fn parse_users(query: &PageQuery) -> Result<Self, AppError> {
        let after = query
            .cursor
            .as_deref()
            .map(|input| UserCursor::decode(input).ok_or_else(|| invalid("pagination cursor")))
            .transpose()?;
        Self::new(after, query.limit)
    }
}

impl<C> Page<C> {
    fn new(after: Option<C>, limit: Option<u16>) -> Result<Self, AppError> {
        let limit = limit.unwrap_or(50);
        if !(1..=100).contains(&limit) {
            return Err(invalid("page limit"));
        }
        Ok(Self { after, limit })
    }

    pub(crate) fn trim<T>(
        &self,
        rows: &mut Vec<T>,
        cursor: impl FnOnce(&T) -> String,
    ) -> Option<String> {
        if rows.len() > usize::from(self.limit) {
            rows.pop();
            return rows.last().map(cursor);
        }
        None
    }
}

#[derive(Clone, Copy)]
pub(crate) struct UserCursor {
    created_at: OffsetDateTime,
    id: Uuid,
}

impl UserCursor {
    fn encode(self) -> String {
        let micros =
            self.created_at.unix_timestamp() * 1_000_000 + i64::from(self.created_at.microsecond());
        let mut raw = [0; 24];
        raw[..8].copy_from_slice(&micros.to_be_bytes());
        raw[8..].copy_from_slice(self.id.as_bytes());
        URL_SAFE_NO_PAD.encode(raw)
    }

    fn decode(input: &str) -> Option<Self> {
        let mut raw = [0; 24];
        if URL_SAFE_NO_PAD.decode_slice(input, &mut raw).ok()? != raw.len() {
            return None;
        }
        let micros = i64::from_be_bytes(raw[..8].try_into().ok()?);
        let created_at =
            OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000).ok()?;
        Some(Self {
            created_at,
            id: Uuid::from_slice(&raw[8..]).ok()?,
        })
    }
}

struct ParsedToken<'a> {
    kid: String,
    signed: &'a str,
    payload: &'a str,
    signature: [u8; 64],
}

#[derive(Deserialize)]
struct TokenHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
struct TokenClaims {
    iss: String,
    sub: String,
    aud: String,
    app_id: String,
    #[serde(rename = "typ")]
    token_type: String,
    claims_rev: i64,
    sid: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    auth_time: i64,
    jti: String,
}

struct VerifiedClaims {
    sub: Uuid,
    app_id: String,
    sid: Uuid,
    issued: OffsetDateTime,
    expires: OffsetDateTime,
}

impl<'a> ParsedToken<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        if raw.len() > 16_384 {
            return None;
        }
        let (signed, sig) = raw.rsplit_once('.')?;
        let (head, payload) = signed.split_once('.')?;
        if head.len() > 1024 || payload.contains('.') || sig.len() != 86 {
            return None;
        }
        let header: TokenHeader =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(head).ok()?).ok()?;
        if header.alg != "EdDSA"
            || header.typ != "JWT"
            || header.kid.is_empty()
            || header.kid.len() > 128
        {
            return None;
        }
        let signature = URL_SAFE_NO_PAD.decode(sig).ok()?.try_into().ok()?;
        Some(Self {
            kid: header.kid,
            signed,
            payload,
            signature,
        })
    }

    fn verified_claims(
        &self,
        public: &[u8],
        issuer: &str,
        audience: &str,
    ) -> Option<VerifiedClaims> {
        if !verify_ed25519(
            public.try_into().ok()?,
            self.signed.as_bytes(),
            &self.signature,
        ) {
            return None;
        }
        let claims: TokenClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(self.payload).ok()?).ok()?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if claims.iss != issuer
            || claims.aud != audience
            || claims.token_type != "access"
            || claims.claims_rev <= 0
            || claims.app_id.is_empty()
            || claims.app_id.len() > 128
            || claims.nbf > now + TIME_SKEW
            || claims.iat > now + TIME_SKEW
            || claims.exp <= now - TIME_SKEW
            || claims.exp <= claims.iat
            || claims.exp <= claims.nbf
            || claims.auth_time > claims.iat
            || Uuid::parse_str(&claims.jti).ok()?.is_nil()
        {
            return None;
        }
        Some(VerifiedClaims {
            sub: Uuid::parse_str(&claims.sub).ok()?,
            app_id: claims.app_id,
            sid: Uuid::parse_str(&claims.sid).ok()?,
            issued: OffsetDateTime::from_unix_timestamp(claims.iat).ok()?,
            expires: OffsetDateTime::from_unix_timestamp(claims.exp).ok()?,
        })
    }
}

fn user_dto(project: Uuid, row: &db::UserRow) -> Result<ServerUser, AppError> {
    let status = match row.status.as_str() {
        "active" => ServerUserStatus::Active,
        "disabled" => ServerUserStatus::Disabled,
        "merged" => ServerUserStatus::Merged,
        _ => return Err(AppError::new(ErrorKind::Internal, "user status")),
    };
    Ok(ServerUser {
        project_id: project.to_string(),
        user_id: row.id.to_string(),
        status,
        revision: row.security_revision,
        merged_into_user_id: row.merged_into.map(|v| v.to_string()),
        created_at: timestamp(row.created_at),
        updated_at: timestamp(row.updated_at),
    })
}

pub(crate) fn timestamp(time: OffsetDateTime) -> String {
    time.format(&Rfc3339)
        .expect("database and token timestamps fit RFC 3339")
}

fn unauthorized() -> AppError {
    AppError::new(ErrorKind::Unauthorized, "project server key")
}
fn invalid(context: &'static str) -> AppError {
    AppError::new(ErrorKind::Invalid, context)
}
fn missing(context: &'static str) -> AppError {
    AppError::new(ErrorKind::NotFound, context)
}

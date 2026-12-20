//! `PostgreSQL` session state. Read snapshots never take row locks. Mutating paths acquire
//! shared authority locks, then the owning user, browser, application session, and proof.
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{
    crypto::{CryptoError, VersionedKeyRing, secret_eq},
    error::{AppError, ErrorKind},
    providers::Clock,
};

#[derive(Clone, Copy, Debug, FromRow, PartialEq, Eq)]
pub(crate) struct Owner {
    pub project_id: Uuid,
    pub application_id: Uuid,
    pub user_id: Uuid,
    pub browser_session_id: Option<Uuid>,
    pub project_revision: i64,
    pub application_revision: i64,
    pub user_revision: i64,
    pub browser_revision: Option<i64>,
}

#[derive(FromRow)]
pub(crate) struct SigningKey {
    pub id: Uuid,
    pub key_id: String,
    pub provider_id: String,
    pub provider_format_version: i32,
    pub signing_handle: Vec<u8>,
    pub public_key: Vec<u8>,
}

#[derive(FromRow)]
pub(crate) struct SessionPolicy {
    pub access_token_ttl_seconds: i32,
    pub application_session_ttl_seconds: i32,
}

#[derive(FromRow)]
pub(crate) struct RefreshSession {
    #[sqlx(flatten)]
    pub owner: Owner,
    pub id: Uuid,
    pub refresh_generation: i32,
    pub expires_at: OffsetDateTime,
    refresh_expires_at: OffsetDateTime,
    session_policy_revision: Option<i64>,
    idle_window_seconds: Option<i32>,
    absolute_expires_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    refresh_status: String,
    revoked_at: Option<OffsetDateTime>,
}

#[derive(FromRow)]
pub(crate) struct Handoff {
    #[sqlx(flatten)]
    pub owner: Owner,
    pub id: Uuid,
    digest: Vec<u8>,
    version: i32,
    pkce_challenge: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) struct Digest {
    pub version: i32,
    pub value: [u8; 32],
}

pub(crate) struct PresentedRefresh<'a> {
    pub session: Uuid,
    pub generation: i32,
    pub secret: &'a [u8],
}

#[derive(FromRow)]
struct Generation {
    digest_version: i32,
    token_digest: Vec<u8>,
    consumed_at: Option<OffsetDateTime>,
}

pub(crate) const fn unauthorized() -> AppError {
    AppError::new(
        ErrorKind::Unauthorized,
        "invalid runtime session credential",
    )
}

pub(crate) fn check_digest(
    keys: &VersionedKeyRing,
    purpose: &[u8],
    context: &[&[u8]],
    version: i32,
    actual: &[u8],
    expected: &[u8],
) -> Result<bool, AppError> {
    match keys.digest(version, purpose, context, actual) {
        Ok(value) => Ok(secret_eq(&value, expected)),
        Err(CryptoError::UnknownVersion) => Ok(false),
        Err(cause) => {
            Err(AppError::new(ErrorKind::Internal, "derive runtime proof digest").with_cause(cause))
        }
    }
}

pub(crate) async fn read_snapshot(pool: &PgPool) -> Result<Transaction<'_, Postgres>, AppError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

pub(crate) async fn policy(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<SessionPolicy, AppError> {
    sqlx::query_as("SELECT access_token_ttl_seconds, application_session_ttl_seconds FROM projects WHERE id=$1 AND status='active'")
        .bind(project).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

pub(crate) async fn signing_key(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<SigningKey, AppError> {
    sqlx::query_as("SELECT id, key_id, provider_id, provider_format_version, signing_handle, public_key
        FROM project_signing_keys WHERE project_id=$1 AND status='active' AND signing_handle IS NOT NULL")
        .bind(project).fetch_optional(&mut **tx).await?.ok_or_else(|| AppError::new(ErrorKind::Unavailable, "project has no active signing key"))
}

/// Exclusive project locks belong to lifecycle transitions, never to session issuance.
async fn lock_authority(
    tx: &mut Transaction<'_, Postgres>,
    owner: Owner,
    session_policy_revision: Option<i64>,
    signing: Option<&SigningKey>,
) -> Result<(), AppError> {
    lock_project(tx, owner.project_id, owner.project_revision).await?;
    require(sqlx::query_scalar::<_, bool>("SELECT true FROM applications WHERE project_id=$1 AND id=$2 AND status='active' AND security_revision=$3
        AND ($4::bigint IS NULL OR session_policy_revision=$4) FOR SHARE")
        .bind(owner.project_id).bind(owner.application_id).bind(owner.application_revision).bind(session_policy_revision)
        .fetch_optional(&mut **tx).await?)?;
    if let Some(signing) = signing {
        require(sqlx::query_scalar::<_, bool>("SELECT true FROM project_signing_keys WHERE project_id=$1 AND id=$2 AND status='active'
            AND signing_handle=$3 AND provider_id=$4 AND provider_format_version=$5 AND public_key=$6 AND key_id=$7 FOR SHARE")
            .bind(owner.project_id).bind(signing.id).bind(&signing.signing_handle).bind(&signing.provider_id)
            .bind(signing.provider_format_version).bind(&signing.public_key).bind(&signing.key_id).fetch_optional(&mut **tx).await?)?;
    }
    Ok(())
}

pub(crate) async fn lock_project(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    revision: i64,
) -> Result<(), AppError> {
    require(sqlx::query_scalar::<_, bool>("SELECT true FROM projects WHERE id=$1 AND status='active' AND security_revision=$2 FOR SHARE")
        .bind(project).bind(revision).fetch_optional(&mut **tx).await?)
}

pub(crate) async fn lock_user(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    user: Uuid,
    revision: i64,
) -> Result<(), AppError> {
    require(sqlx::query_scalar::<_, bool>("SELECT true FROM project_users WHERE project_id=$1 AND id=$2 AND status='active' AND security_revision=$3 FOR UPDATE")
        .bind(project).bind(user).bind(revision).fetch_optional(&mut **tx).await?)
}

#[derive(Clone, Copy)]
pub(crate) enum BrowserValidity {
    Live,
    RevocationAnchor,
}

pub(crate) async fn lock_browser(
    tx: &mut Transaction<'_, Postgres>,
    owner: Owner,
    validity: BrowserValidity,
) -> Result<(), AppError> {
    if let Some(browser) = owner.browser_session_id {
        require(sqlx::query_scalar::<_, bool>("SELECT true FROM project_browser_sessions WHERE project_id=$1 AND id=$2 AND user_id=$3
            AND project_revision=$4 AND user_revision=$5 AND security_revision=$6 AND revoked_at IS NULL
            AND ($7 OR expires_at>now()) FOR SHARE")
            .bind(owner.project_id).bind(browser).bind(owner.user_id).bind(owner.project_revision).bind(owner.user_revision)
            .bind(owner.browser_revision).bind(matches!(validity, BrowserValidity::RevocationAnchor))
            .fetch_optional(&mut **tx).await?)?;
    }
    Ok(())
}

fn require(row: Option<bool>) -> Result<(), AppError> {
    row.filter(|value| *value)
        .map(|_| ())
        .ok_or_else(unauthorized)
}

pub(crate) async fn prepare_handoff(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    application: &str,
) -> Result<Handoff, AppError> {
    sqlx::query_as("SELECT i.project_id, i.application_id, i.user_id, i.browser_session_id, i.project_revision,
        i.application_revision, i.user_revision, b.security_revision AS browser_revision, i.id,
        i.handoff_digest AS digest, i.handoff_digest_version AS version, i.pkce_challenge
        FROM auth_interactions i JOIN projects p ON p.id=i.project_id
        JOIN applications a ON a.project_id=i.project_id AND a.id=i.application_id
        JOIN project_users u ON u.project_id=i.project_id AND u.id=i.user_id
        JOIN project_browser_sessions b ON b.project_id=i.project_id AND b.id=i.browser_session_id
        WHERE i.project_id=$1 AND i.id=$2 AND a.public_id=$3 AND i.status='verified' AND i.handoff_consumed_at IS NULL
          AND i.handoff_expires_at>now() AND p.status='active' AND p.security_revision=i.project_revision
          AND a.status='active' AND a.security_revision=i.application_revision
          AND u.status='active' AND u.security_revision=i.user_revision
          AND b.user_id=u.id AND b.project_revision=p.security_revision AND b.user_revision=u.security_revision
          AND b.revoked_at IS NULL AND b.expires_at>now()")
        .bind(owner).bind(id).bind(application).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

impl Handoff {
    pub(crate) fn verify(
        &self,
        keys: &VersionedKeyRing,
        code: &[u8],
        challenge: &[u8],
    ) -> Result<(), AppError> {
        if secret_eq(challenge, &self.pkce_challenge)
            && check_digest(
                keys,
                b"handoff-code",
                &[self.owner.project_id.as_bytes(), self.id.as_bytes()],
                self.version,
                code,
                &self.digest,
            )?
        {
            Ok(())
        } else {
            Err(unauthorized())
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct IdlePolicy {
    pub window_seconds: i32,
    pub absolute_expires_at: Option<OffsetDateTime>,
}

impl IdlePolicy {
    pub(crate) fn cap(self, proposed: OffsetDateTime) -> OffsetDateTime {
        self.absolute_expires_at
            .map_or(proposed, |end| end.min(proposed))
    }
}

pub(crate) struct HandoffGrant {
    pub session: Uuid,
    pub digest: Digest,
    pub expires_at: OffsetDateTime,
    pub idle: Option<IdlePolicy>,
}

pub(crate) async fn commit_handoff(
    pool: &PgPool,
    keys: &VersionedKeyRing,
    app: &super::auth::App,
    handoff: Handoff,
    signing: &SigningKey,
    HandoffGrant {
        session,
        digest,
        expires_at,
        idle,
    }: HandoffGrant,
) -> Result<(), AppError> {
    let owner = handoff.owner;
    let mut tx = pool.begin().await?;
    lock_authority(
        &mut tx,
        owner,
        Some(app.session_policy_revision),
        Some(signing),
    )
    .await?;
    lock_user(
        &mut tx,
        owner.project_id,
        owner.user_id,
        owner.user_revision,
    )
    .await?;
    super::projections::sync_binding(
        &mut tx,
        keys,
        owner.project_id,
        app.application,
        owner.user_id,
        super::projections::Sync::AllowCreate,
    )
    .await?;
    lock_binding(&mut tx, owner).await?;
    lock_browser(&mut tx, owner, BrowserValidity::Live).await?;
    sqlx::query("INSERT INTO application_sessions (project_id,id,application_id,user_id,browser_session_id,
        project_revision,application_revision,user_revision,browser_revision,refresh_expires_at,expires_at,
        session_policy_revision,idle_window_seconds,absolute_expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,$11,$12,$13)")
        .bind(owner.project_id).bind(session).bind(owner.application_id).bind(owner.user_id).bind(owner.browser_session_id)
        .bind(owner.project_revision).bind(owner.application_revision).bind(owner.user_revision).bind(owner.browser_revision)
        .bind(expires_at).bind(idle.map(|_| app.session_policy_revision)).bind(idle.map(|value| value.window_seconds))
        .bind(idle.and_then(|value| value.absolute_expires_at)).execute(&mut *tx).await?;
    insert_generation(
        &mut tx,
        owner.project_id,
        session,
        1,
        digest,
        expires_at + Duration::days(1),
    )
    .await?;
    let consumed = sqlx::query("UPDATE auth_interactions SET status='consumed', handoff_consumed_at=now(), handoff_digest=NULL,
        handoff_digest_version=NULL,handoff_expires_at=NULL WHERE project_id=$1 AND id=$2 AND application_id=$3
        AND user_id=$4 AND browser_session_id IS NOT DISTINCT FROM $5 AND status='verified' AND handoff_consumed_at IS NULL
        AND handoff_expires_at>now() AND handoff_digest=$6 AND handoff_digest_version=$7")
        .bind(owner.project_id).bind(handoff.id).bind(owner.application_id).bind(owner.user_id).bind(owner.browser_session_id)
        .bind(handoff.digest).bind(handoff.version).execute(&mut *tx).await?;
    if consumed.rows_affected() != 1 {
        return Err(unauthorized());
    }
    tx.commit().await?;
    Ok(())
}

async fn lock_binding(tx: &mut Transaction<'_, Postgres>, owner: Owner) -> Result<(), AppError> {
    require(sqlx::query_scalar::<_, bool>("SELECT true FROM application_user_bindings WHERE project_id=$1 AND application_id=$2 AND user_id=$3 FOR SHARE")
        .bind(owner.project_id).bind(owner.application_id).bind(owner.user_id).fetch_optional(&mut **tx).await?)
}

async fn insert_generation(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    session: Uuid,
    generation: i32,
    digest: Digest,
    retain_until: OffsetDateTime,
) -> Result<(), AppError> {
    sqlx::query("INSERT INTO refresh_token_generations (project_id,session_id,generation,token_digest,digest_version,retain_until)
        VALUES ($1,$2,$3,$4,$5,$6)").bind(project).bind(session).bind(generation).bind(digest.value.as_slice()).bind(digest.version)
        .bind(retain_until).execute(&mut **tx).await?;
    Ok(())
}

const SESSION_SNAPSHOT: &str = "SELECT s.* FROM application_sessions s JOIN projects p ON p.id=s.project_id
    JOIN applications a ON a.project_id=s.project_id AND a.id=s.application_id
    JOIN project_users u ON u.project_id=s.project_id AND u.id=s.user_id
    LEFT JOIN project_browser_sessions b ON b.project_id=s.project_id AND b.id=s.browser_session_id
    WHERE s.project_id=$1 AND s.id=$2 AND a.public_id=$3 AND p.status='active' AND p.security_revision=s.project_revision
      AND a.status='active' AND a.security_revision=s.application_revision AND u.status='active' AND u.security_revision=s.user_revision
      AND (s.session_policy_revision IS NULL OR s.session_policy_revision=a.session_policy_revision)
      AND (s.browser_session_id IS NULL OR (b.user_id=s.user_id AND b.project_revision=s.project_revision AND b.user_revision=s.user_revision
          AND b.security_revision=s.browser_revision AND b.revoked_at IS NULL
          AND (s.session_policy_revision IS NOT NULL OR b.expires_at>now())))";

pub(crate) async fn session_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
    application: &str,
) -> Result<RefreshSession, AppError> {
    sqlx::query_as(SESSION_SNAPSHOT)
        .bind(project)
        .bind(id)
        .bind(application)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(unauthorized)
}

impl RefreshSession {
    pub(crate) fn active(&self, now: OffsetDateTime) -> bool {
        self.refresh_status == "active" && self.revoked_at.is_none() && self.expires_at > now
    }

    pub(crate) fn idle_policy(&self) -> Option<IdlePolicy> {
        Some(IdlePolicy {
            window_seconds: self.idle_window_seconds?,
            absolute_expires_at: self.absolute_expires_at,
        })
    }

    fn browser_validity(&self) -> BrowserValidity {
        if self.session_policy_revision.is_some() {
            BrowserValidity::RevocationAnchor
        } else {
            BrowserValidity::Live
        }
    }
}

async fn generation(
    tx: &mut Transaction<'_, Postgres>,
    keys: &VersionedKeyRing,
    project: Uuid,
    token: &PresentedRefresh<'_>,
    lock: bool,
) -> Result<Generation, AppError> {
    const READ: &str = "SELECT digest_version,token_digest,consumed_at FROM refresh_token_generations WHERE project_id=$1 AND session_id=$2 AND generation=$3 AND retain_until>now()";
    const LOCK: &str = "SELECT digest_version,token_digest,consumed_at FROM refresh_token_generations WHERE project_id=$1 AND session_id=$2 AND generation=$3 AND retain_until>now() FOR UPDATE";
    let generation: Generation = sqlx::query_as(if lock { LOCK } else { READ })
        .bind(project)
        .bind(token.session)
        .bind(token.generation)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(unauthorized)?;
    if !check_digest(
        keys,
        b"refresh-token",
        &[project.as_bytes(), token.session.as_bytes()],
        generation.digest_version,
        token.secret,
        &generation.token_digest,
    )? {
        return Err(unauthorized());
    }
    Ok(generation)
}

pub(crate) async fn prepare_refresh(
    tx: &mut Transaction<'_, Postgres>,
    keys: &VersionedKeyRing,
    project: Uuid,
    application: &str,
    token: &PresentedRefresh<'_>,
    now: OffsetDateTime,
) -> Result<(RefreshSession, bool), AppError> {
    let session = session_snapshot(tx, project, token.session, application).await?;
    let generation = generation(tx, keys, project, token, false).await?;
    let replay = generation.consumed_at.is_some();
    if !replay
        && (!session.active(now)
            || session.refresh_expires_at <= now
            || token.generation != session.refresh_generation)
    {
        return Err(unauthorized());
    }
    Ok((session, replay))
}

pub(crate) struct Rotation<'a> {
    pub signing: &'a SigningKey,
    pub digest: Digest,
    pub renewed_expiry: Option<OffsetDateTime>,
}

pub(crate) async fn commit_refresh(
    pool: &PgPool,
    keys: &VersionedKeyRing,
    snapshot: &RefreshSession,
    token: &PresentedRefresh<'_>,
    issuance: Option<Rotation<'_>>,
    clock: &dyn Clock,
) -> Result<(), AppError> {
    let owner = snapshot.owner;
    let mut tx = pool.begin().await?;
    // Lock the key before the user, but do not reject a rotated key until after replay handling.
    // A replay must compromise even when signing finished against a key that has since rotated.
    lock_authority(&mut tx, owner, snapshot.session_policy_revision, None).await?;
    let key_is_current = if let Some(Rotation { signing: key, .. }) = &issuance {
        sqlx::query_scalar::<_, bool>("SELECT true FROM project_signing_keys WHERE project_id=$1 AND id=$2 AND key_id=$3
            AND status='active' AND public_key=$4 AND signing_handle=$5 AND provider_id=$6 AND provider_format_version=$7 FOR SHARE")
            .bind(owner.project_id).bind(key.id).bind(&key.key_id).bind(&key.public_key).bind(&key.signing_handle)
            .bind(&key.provider_id).bind(key.provider_format_version).fetch_optional(&mut *tx).await?.is_some()
    } else {
        false
    };
    lock_user(
        &mut tx,
        owner.project_id,
        owner.user_id,
        owner.user_revision,
    )
    .await?;
    lock_binding(&mut tx, owner).await?;
    lock_browser(&mut tx, owner, snapshot.browser_validity()).await?;
    let live = lock_session(&mut tx, snapshot).await?;
    let prior = generation(&mut tx, keys, owner.project_id, token, true).await?;
    if prior.consumed_at.is_some() {
        sqlx::query("UPDATE application_sessions SET refresh_status='compromised',revoked_at=COALESCE(revoked_at,now()) WHERE project_id=$1 AND id=$2")
            .bind(owner.project_id).bind(live.id).execute(&mut *tx).await?;
        tx.commit().await?;
        return Err(unauthorized());
    }
    let Some(Rotation {
        digest,
        renewed_expiry,
        ..
    }) = issuance
    else {
        // The candidate failed before signing; no state changes unless we detect replay.
        tx.rollback().await?;
        return Ok(());
    };
    if !key_is_current {
        return Err(unauthorized());
    }
    // A request can wait on authority or proof locks past its previous deadline.
    let now = clock.now();
    if !live.active(now)
        || live.refresh_expires_at <= now
        || live.refresh_generation != token.generation
    {
        return Err(unauthorized());
    }
    let expires = if let Some(proposed) = renewed_expiry {
        let policy = live.idle_policy().ok_or_else(unauthorized)?;
        if proposed != policy.cap(proposed) || proposed < live.expires_at {
            return Err(unauthorized());
        }
        proposed
    } else {
        live.expires_at
    };
    let next = token.generation.checked_add(1).ok_or_else(unauthorized)?;
    sqlx::query("UPDATE refresh_token_generations SET consumed_at=now(),
        retain_until=CASE WHEN $4 THEN LEAST(retain_until, now()+interval '24 hours') ELSE retain_until END
        WHERE project_id=$1 AND session_id=$2 AND generation=$3")
        .bind(owner.project_id).bind(live.id).bind(token.generation).bind(live.session_policy_revision.is_some())
        .execute(&mut *tx).await?;
    insert_generation(
        &mut tx,
        owner.project_id,
        live.id,
        next,
        digest,
        expires + Duration::days(1),
    )
    .await?;
    sqlx::query(
        "UPDATE application_sessions SET refresh_generation=$3, expires_at=COALESCE($4,expires_at),
            refresh_expires_at=COALESCE($4,refresh_expires_at) WHERE project_id=$1 AND id=$2",
    )
    .bind(owner.project_id)
    .bind(live.id)
    .bind(next)
    .bind(renewed_expiry)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn lock_session(
    tx: &mut Transaction<'_, Postgres>,
    snapshot: &RefreshSession,
) -> Result<RefreshSession, AppError> {
    let live: RefreshSession = sqlx::query_as(
        "SELECT * FROM application_sessions WHERE project_id=$1 AND id=$2 FOR UPDATE",
    )
    .bind(snapshot.owner.project_id)
    .bind(snapshot.id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(unauthorized)?;
    if live.owner != snapshot.owner {
        return Err(unauthorized());
    }
    Ok(live)
}

pub(crate) async fn logout(pool: &PgPool, snapshot: &RefreshSession) -> Result<(), AppError> {
    let owner = snapshot.owner;
    let mut tx = pool.begin().await?;
    lock_authority(&mut tx, owner, snapshot.session_policy_revision, None).await?;
    lock_user(
        &mut tx,
        owner.project_id,
        owner.user_id,
        owner.user_revision,
    )
    .await?;
    lock_binding(&mut tx, owner).await?;
    lock_browser(&mut tx, owner, snapshot.browser_validity()).await?;
    lock_session(&mut tx, snapshot).await?;
    sqlx::query("UPDATE application_sessions SET refresh_status='revoked',revoked_at=now() WHERE project_id=$1 AND id=$2 AND revoked_at IS NULL")
        .bind(owner.project_id).bind(snapshot.id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

#[derive(FromRow)]
pub(crate) struct LogoutPreparation {
    pub project_public: String,
    pub project_name: String,
    pub project_id: Uuid,
    pub application_public: String,
    pub session_id: Uuid,
    pub id: Uuid,
    pub redirect_uri: String,
    pub expires_at: OffsetDateTime,
    pub challenge_digest: Vec<u8>,
    pub digest_version: i32,
    pub ui_locale: Option<String>,
}

pub(crate) async fn logout_preparation(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<LogoutPreparation, AppError> {
    sqlx::query_as("SELECT p.public_id AS project_public,p.name AS project_name,l.project_id,a.public_id AS application_public,
        l.application_session_id AS session_id,l.id,l.redirect_uri,l.expires_at,l.challenge_digest,l.digest_version,l.ui_locale
        FROM browser_logout_preparations l JOIN projects p ON p.id=l.project_id
        JOIN application_sessions s ON s.project_id=l.project_id AND s.id=l.application_session_id
        JOIN applications a ON a.project_id=s.project_id AND a.id=s.application_id
        WHERE l.id=$1 AND l.expires_at>now() AND l.consumed_at IS NULL")
        .bind(id).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

pub(crate) async fn prepare_logout(
    pool: &PgPool,
    session: &RefreshSession,
    id: Uuid,
    redirect: &str,
    digest: Digest,
    expiry: OffsetDateTime,
    ui_locale: Option<&str>,
) -> Result<(), AppError> {
    let owner = session.owner;
    let mut tx = pool.begin().await?;
    lock_authority(&mut tx, owner, session.session_policy_revision, None).await?;
    lock_user(
        &mut tx,
        owner.project_id,
        owner.user_id,
        owner.user_revision,
    )
    .await?;
    lock_binding(&mut tx, owner).await?;
    lock_browser(&mut tx, owner, BrowserValidity::Live).await?;
    let live = lock_session(&mut tx, session).await?;
    if !live.active(OffsetDateTime::now_utc()) {
        return Err(unauthorized());
    }
    sqlx::query("INSERT INTO browser_logout_preparations (project_id,id,application_session_id,redirect_uri,challenge_digest,digest_version,expires_at,ui_locale)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)").bind(owner.project_id).bind(id).bind(session.id).bind(redirect)
        .bind(digest.value.as_slice()).bind(digest.version).bind(expiry).bind(ui_locale).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) async fn bind_logout(
    pool: &PgPool,
    prep: &LogoutPreparation,
    digest: Digest,
) -> Result<(), AppError> {
    let updated = sqlx::query("UPDATE browser_logout_preparations SET challenge_digest=$3,digest_version=$4 WHERE project_id=$1 AND id=$2
        AND challenge_digest=$5 AND digest_version=$6 AND consumed_at IS NULL AND expires_at>now()")
        .bind(prep.project_id).bind(prep.id).bind(digest.value.as_slice()).bind(digest.version)
        .bind(&prep.challenge_digest).bind(prep.digest_version).execute(pool).await?;
    if updated.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

pub(crate) async fn confirm_logout(
    pool: &PgPool,
    session: &RefreshSession,
    prep: &LogoutPreparation,
) -> Result<(), AppError> {
    let owner = session.owner;
    let mut tx = pool.begin().await?;
    lock_authority(&mut tx, owner, session.session_policy_revision, None).await?;
    lock_user(
        &mut tx,
        owner.project_id,
        owner.user_id,
        owner.user_revision,
    )
    .await?;
    lock_binding(&mut tx, owner).await?;
    lock_browser(&mut tx, owner, BrowserValidity::Live).await?;
    let browser = owner.browser_session_id.ok_or_else(unauthorized)?;
    sqlx::query("UPDATE project_browser_sessions SET revoked_at=now(),security_revision=security_revision+1 WHERE project_id=$1 AND id=$2")
        .bind(owner.project_id).bind(browser).execute(&mut *tx).await?;
    let live = lock_session(&mut tx, session).await?;
    if !live.active(OffsetDateTime::now_utc()) {
        return Err(unauthorized());
    }
    let updated = sqlx::query(
        "UPDATE browser_logout_preparations SET consumed_at=now() WHERE project_id=$1 AND id=$2
        AND challenge_digest=$3 AND digest_version=$4 AND consumed_at IS NULL AND expires_at>now()",
    )
    .bind(prep.project_id)
    .bind(prep.id)
    .bind(&prep.challenge_digest)
    .bind(prep.digest_version)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(unauthorized());
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use testcontainers::{
        ContainerAsync, GenericImage, ImageExt,
        core::{IntoContainerPort, WaitFor},
        runners::AsyncRunner,
    };

    pub(crate) async fn pg() -> Option<(ContainerAsync<GenericImage>, PgPool)> {
        let image = GenericImage::new("postgres", "17-bookworm")
            .with_exposed_port(5432.tcp())
            .with_wait_for(WaitFor::message_on_stdout(
                "PostgreSQL init process complete; ready for start up.",
            ))
            .with_wait_for(WaitFor::message_on_stderr(
                "database system is ready to accept connections",
            ))
            .with_env_var("POSTGRES_DB", "runtime")
            .with_env_var("POSTGRES_USER", "runtime")
            .with_env_var("POSTGRES_PASSWORD", "runtime_test");
        let container = match image.start().await {
            Ok(container) => container,
            Err(error) => {
                assert!(
                    !std::env::var("OWLAUTH_REQUIRE_DOCKER").is_ok_and(|value| value == "1"),
                    "required PostgreSQL container unavailable: {error}"
                );
                eprintln!("skipping PostgreSQL integration test: {error}");
                return None;
            }
        };
        let options = PgConnectOptions::new_without_pgpass()
            .host(&container.get_host().await.unwrap().to_string())
            .port(container.get_host_port_ipv4(5432).await.unwrap())
            .username("runtime")
            .password("runtime_test")
            .database("runtime");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        Some((container, pool))
    }

    pub(crate) fn keys(domain: &'static str, version: i32) -> VersionedKeyRing {
        VersionedKeyRing::parse(
            domain,
            &format!("{version}:{}", URL_SAFE_NO_PAD.encode([42u8; 32])),
        )
        .unwrap()
    }

    pub(crate) async fn app(pool: &PgPool) -> (Uuid, Uuid) {
        let (project, app) = (Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO projects (id,public_id,name,email_enabled,email_magic_link_enabled) VALUES ($1,'prj_test','Test',true,true)")
            .bind(project).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO applications (project_id,id,public_id,name,allowed_origins,redirect_uris,email_enabled,projection_fields)
            VALUES ($1,$2,'app_test','Test',ARRAY['https://app.example'],ARRAY['https://app.example/cb'],true,ARRAY['verified_email'])")
            .bind(project).bind(app).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO application_publishable_keys (project_id,application_id,public_key) VALUES ($1,$2,'pk_test')")
            .bind(project).bind(app).execute(pool).await.unwrap();
        (project, app)
    }

    pub(crate) async fn seed_session(pool: &PgPool, project: Uuid, app: Uuid, user: Uuid) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO application_user_bindings (project_id,application_id,user_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(project).bind(app).bind(user).execute(pool).await.unwrap();
        sqlx::query("INSERT INTO application_sessions (project_id,id,application_id,user_id,project_revision,application_revision,user_revision,
            expires_at,refresh_expires_at) VALUES($1,$2,$3,$4,1,1,1,now()+interval '1 day',now()+interval '1 day')")
            .bind(project).bind(id).bind(app).bind(user).execute(pool).await.unwrap();
        id
    }

    async fn seed_refresh(
        pool: &PgPool,
        keys: &VersionedKeyRing,
        project: Uuid,
        app: Uuid,
        index: u8,
    ) -> (Uuid, Uuid) {
        let user = Uuid::new_v4();
        sqlx::query("INSERT INTO project_users (project_id,id) VALUES($1,$2)")
            .bind(project)
            .bind(user)
            .execute(pool)
            .await
            .unwrap();
        let id = seed_session(pool, project, app, user).await;
        let mut tx = pool.begin().await.unwrap();
        let digest = keys
            .digest(
                1,
                b"refresh-token",
                &[project.as_bytes(), id.as_bytes()],
                &[index; 32],
            )
            .unwrap();
        insert_generation(
            &mut tx,
            project,
            id,
            1,
            Digest {
                version: 1,
                value: digest,
            },
            OffsetDateTime::now_utc() + Duration::days(2),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        (user, id)
    }

    #[tokio::test]
    async fn refresh_replay_commits_compromise_and_other_users_do_not_wait() {
        let Some((_container, pool)) = pg().await else {
            return;
        };
        let (project, app) = app(&pool).await;
        let keys = VersionedKeyRing::parse(
            "runtime",
            &format!(
                "2:{},1:{}",
                URL_SAFE_NO_PAD.encode([42u8; 32]),
                URL_SAFE_NO_PAD.encode([1u8; 32])
            ),
        )
        .unwrap();
        let (user1, id1) = seed_refresh(&pool, &keys, project, app, 1).await;
        let (_, id2) = seed_refresh(&pool, &keys, project, app, 2).await;
        sqlx::query("INSERT INTO project_signing_keys(project_id,id,key_id,provider_id,provider_format_version,signing_handle,public_key,status)
            VALUES($1,$2,'key','software',1,$3,$4,'active')").bind(project).bind(Uuid::new_v4()).bind(vec![1u8]).bind(vec![2u8;32]).execute(&pool).await.unwrap();
        let t1 = PresentedRefresh {
            session: id1,
            generation: 1,
            secret: &[1u8; 32],
        };
        let t2 = PresentedRefresh {
            session: id2,
            generation: 1,
            secret: &[2u8; 32],
        };
        let now = OffsetDateTime::now_utc();
        let mut read = read_snapshot(&pool).await.unwrap();
        let (s1, r1) = prepare_refresh(&mut read, &keys, project, "app_test", &t1, now)
            .await
            .unwrap();
        let (s2, r2) = prepare_refresh(&mut read, &keys, project, "app_test", &t2, now)
            .await
            .unwrap();
        assert!(!r1 && !r2);
        let signing = signing_key(&mut read, project).await.unwrap();
        read.commit().await.unwrap();
        let new1 = Digest {
            version: 2,
            value: keys
                .digest(
                    2,
                    b"refresh-token",
                    &[project.as_bytes(), id1.as_bytes()],
                    b"winner-token",
                )
                .unwrap(),
        };
        let new2 = Digest {
            version: 2,
            value: [4u8; 32],
        };
        let mut first_user_lock = pool.begin().await.unwrap();
        lock_project(&mut first_user_lock, project, 1)
            .await
            .unwrap();
        lock_user(&mut first_user_lock, project, user1, 1)
            .await
            .unwrap();
        let rotation = |digest| Rotation {
            signing: &signing,
            digest,
            renewed_expiry: None,
        };
        let clock = &crate::providers::SystemClock;
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            commit_refresh(&pool, &keys, &s2, &t2, Some(rotation(new2)), clock),
        )
        .await
        .unwrap()
        .unwrap();
        first_user_lock.rollback().await.unwrap();
        let (first, second) = tokio::join!(
            commit_refresh(&pool, &keys, &s1, &t1, Some(rotation(new1)), clock),
            commit_refresh(&pool, &keys, &s1, &t1, Some(rotation(new1)), clock)
        );
        assert_ne!(first.is_ok(), second.is_ok());
        assert_eq!(
            first.err().or(second.err()).unwrap().kind(),
            ErrorKind::Unauthorized
        );
        let (status, revoked): (String, bool) = sqlx::query_as("SELECT refresh_status, revoked_at IS NOT NULL FROM application_sessions WHERE project_id=$1 AND id=$2")
            .bind(project).bind(id1).fetch_one(&pool).await.unwrap();
        assert_eq!(status, "compromised");
        assert!(revoked);
        let mut read = read_snapshot(&pool).await.unwrap();
        let next = PresentedRefresh {
            session: id1,
            generation: 2,
            secret: b"winner-token",
        };
        assert!(
            matches!(prepare_refresh(&mut read,&keys,project,"app_test",&next,now).await, Err(error) if error.kind()==ErrorKind::Unauthorized)
        );
    }
}

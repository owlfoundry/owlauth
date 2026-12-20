//! Read models and admission share one `PostgreSQL` MVCC snapshot.
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

pub(crate) async fn snapshot(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

#[derive(FromRow)]
pub(crate) struct CredentialRow {
    pub public_id: String,
    pub digest_version: i32,
    pub credential_digest: Vec<u8>,
    pub touch_due: bool,
}

pub(crate) async fn credential(
    db: &mut PgConnection,
    project: Uuid,
    key_id: &str,
) -> Result<Option<CredentialRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.public_id, k.digest_version, k.credential_digest,
            (k.last_used_at IS NULL OR k.last_used_at <= now() - interval '15 minutes') AS touch_due
         FROM project_server_keys k JOIN projects p ON p.id = k.project_id
         WHERE k.key_id = $1 AND k.project_id = $2 AND k.revoked_at IS NULL AND p.status = 'active'",
    )
    .bind(key_id)
    .bind(project)
    .fetch_optional(db)
    .await
}

pub(crate) async fn touch_key(pool: &PgPool, project: Uuid, key: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE project_server_keys SET last_used_at=now() WHERE project_id=$1 AND key_id=$2 AND revoked_at IS NULL
        AND (last_used_at IS NULL OR last_used_at <= now() - interval '15 minutes')")
        .bind(project).bind(key).execute(pool).await?;
    Ok(())
}

#[derive(FromRow)]
pub(crate) struct UserRow {
    pub id: Uuid,
    pub status: String,
    pub security_revision: i64,
    pub merged_into: Option<Uuid>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

pub(crate) async fn users(
    db: &mut PgConnection,
    project: Uuid,
    after: Option<(OffsetDateTime, Uuid)>,
    limit: i64,
) -> Result<Vec<UserRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, status, security_revision, NULL::uuid AS merged_into, created_at, updated_at
         FROM project_users WHERE project_id = $1 AND ($2::timestamptz IS NULL OR (created_at,id) > ($2,$3))
         ORDER BY created_at,id LIMIT $4",
    )
    .bind(project)
    .bind(after.map(|cursor| cursor.0))
    .bind(after.map(|cursor| cursor.1))
    .bind(limit)
    .fetch_all(db)
    .await
}

pub(crate) async fn user(
    db: &mut PgConnection,
    project: Uuid,
    user: Uuid,
) -> Result<Option<UserRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, status, security_revision, NULL::uuid AS merged_into, created_at, updated_at
         FROM project_users WHERE project_id = $1 AND id = $2
         UNION ALL
         SELECT merged_user_id, 'merged', 1::bigint, surviving_user_id, merged_at, merged_at
         FROM user_merge_tombstones WHERE project_id = $1 AND merged_user_id = $2",
    )
    .bind(project)
    .bind(user)
    .fetch_optional(db)
    .await
}

pub(crate) async fn user_by_email(
    db: &mut PgConnection,
    project: Uuid,
    versions: &[i32],
    digests: &[Vec<u8>],
) -> Result<Option<UserRow>, sqlx::Error> {
    // Fail closed if inconsistent generations point to distinct users.
    let mut found = sqlx::query_as(
        "SELECT DISTINCT u.id, u.status, u.security_revision, NULL::uuid AS merged_into,
                         u.created_at, u.updated_at
         FROM unnest($2::int[], $3::bytea[]) AS d(version, digest)
         JOIN email_identity_aliases e ON e.project_id = $1
             AND e.digest_version = d.version AND e.address_digest = d.digest
         JOIN user_identities i ON (i.project_id, i.id) = (e.project_id, e.identity_id)
         JOIN project_users u ON (u.project_id, u.id) = (i.project_id, i.user_id)
         LIMIT 2",
    )
    .bind(project)
    .bind(versions)
    .bind(digests)
    .fetch_all(db)
    .await?;
    Ok(if found.len() == 1 { found.pop() } else { None })
}

#[derive(FromRow)]
pub(crate) struct ProjectionRow {
    pub projection_revision: i64,
    pub display_name: Option<String>,
    pub picture_url: Option<String>,
    pub locale: Option<String>,
    pub verified_email_envelope: Option<Vec<u8>>,
}

pub(crate) async fn projection(
    db: &mut PgConnection,
    project: Uuid,
    app: Uuid,
    user: Uuid,
) -> Result<Option<ProjectionRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT b.projection_revision, b.projection->>'display_name' AS display_name,
                b.projection->>'picture_url' AS picture_url, b.projection->>'locale' AS locale,
                b.verified_email_envelope
         FROM application_user_bindings b
         JOIN applications a ON (a.project_id, a.id) = (b.project_id, b.application_id)
         WHERE b.project_id = $1 AND b.application_id = $2 AND b.user_id = $3 AND a.status = 'active'",
    )
    .bind(project)
    .bind(app)
    .bind(user)
    .fetch_optional(db)
    .await
}

pub(crate) async fn verification_key(
    db: &mut PgConnection,
    project: Uuid,
    kid: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT public_key FROM project_signing_keys WHERE project_id = $1 AND key_id = $2
         AND (status = 'active' OR (status = 'verify_only' AND verify_until > now()))",
    )
    .bind(project)
    .bind(kid)
    .fetch_optional(db)
    .await
}

pub(crate) async fn active_session(
    db: &mut PgConnection,
    project: Uuid,
    session: Uuid,
    user: Uuid,
    audience: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT a.id
         FROM application_sessions s
         JOIN projects p ON p.id = s.project_id
         JOIN applications a ON (a.project_id, a.id) = (s.project_id, s.application_id)
         JOIN project_users u ON (u.project_id, u.id) = (s.project_id, s.user_id)
         LEFT JOIN project_browser_sessions b ON (b.project_id, b.id) = (s.project_id, s.browser_session_id)
         WHERE s.project_id = $1 AND s.id = $2 AND s.user_id = $3 AND a.public_id = $4
           AND s.refresh_status = 'active' AND s.revoked_at IS NULL AND s.expires_at > now() AND s.refresh_expires_at > now()
           AND p.status = 'active' AND a.status = 'active' AND u.status = 'active'
           AND (s.project_revision, s.application_revision, s.user_revision)
               = (p.security_revision, a.security_revision, u.security_revision)
           AND (s.session_policy_revision IS NULL OR s.session_policy_revision = a.session_policy_revision)
           AND (s.browser_session_id IS NULL OR
                (s.browser_revision = b.security_revision AND b.user_id = s.user_id
                 AND b.revoked_at IS NULL AND (s.session_policy_revision IS NOT NULL OR b.expires_at > now())
                 AND (b.project_revision, b.user_revision) = (p.security_revision, u.security_revision)))",
    )
    .bind(project)
    .bind(session)
    .bind(user)
    .bind(audience)
    .fetch_optional(db)
    .await
}

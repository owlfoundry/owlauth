//! Control transactions use fixed SQL and explicit, credential-free response projections.
use serde_json::{Value, json};
use sqlx::{Arguments as _, FromRow, PgConnection, postgres::PgArguments};
use uuid::Uuid;

use crate::{
    error::{AppError, ErrorKind},
    service::server_api::Page,
};

macro_rules! args {
    () => { sqlx::postgres::PgArguments::default() };
    ($($arg:expr),+ $(,)?) => {{
        let mut args = sqlx::postgres::PgArguments::default();
        $( $crate::db::control::add(&mut args, $arg)?; )*
        args
    }};
}
pub(crate) use args;

pub(crate) fn add<'q, T>(args: &mut PgArguments, value: T) -> Result<(), AppError>
where
    T: sqlx::Encode<'q, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>,
{
    args.add(value)
        .map_err(|_| AppError::new(ErrorKind::Internal, "encode Control query"))
}

#[derive(Clone, Copy)]
pub(crate) struct Resource {
    source: &'static str,
    fields: &'static str,
}

macro_rules! resources {
    ($($name:ident: $source:literal => $fields:literal;)*) => {
        $(pub(crate) const $name: Resource = Resource { source: $source, fields: $fields };)*
    };
}

resources! {
    PROJECT: "projects" => "id, public_id, name, belongs_to, status, security_revision AS revision,
        deletion_requested_at, created_at, updated_at";
    PRESENTATION: "projects" => "accent_theme, color_scheme, surface_style, show_powered_by, default_locale, presentation_revision";
    POLICY: "projects" => "access_token_ttl_seconds, application_session_ttl_seconds,
        browser_session_ttl_seconds, security_revision AS revision";
    APPLICATION: "applications" => "id, project_id, public_id, name, status, created_at,
        jsonb_build_object('allowed_origins', allowed_origins, 'redirect_uris', redirect_uris,
        'projection_fields', projection_fields, 'revision', security_revision) AS configuration,
        ARRAY(SELECT public_key FROM application_publishable_keys k WHERE k.project_id = r.project_id
          AND k.application_id = r.id AND k.revoked_at IS NULL ORDER BY k.public_key) AS publishable_keys";
    APPLICATION_CONFIG: "applications" => "allowed_origins, redirect_uris, projection_fields, security_revision AS revision";
    APPLICATION_SESSION_POLICY: "applications" => "session_idle_seconds AS idle_window_seconds,
        session_max_seconds AS absolute_lifetime_seconds, session_unbounded AS unbounded,
        session_policy_revision AS revision,
        (SELECT application_session_ttl_seconds FROM projects WHERE id = r.project_id) AS project_lifetime_seconds";
    SIGNING: "project_signing_keys" => "id, key_id, provider_id, status, created_at, activates_at, verify_until";
    PROVIDER: "provider_configurations" => "id, provider_key AS key, kind, display_name, issuer,
        client_id, scopes, status, security_revision AS revision, pkce_metadata_policy, token_endpoint_auth_method, expected_tenant_key";
    EGRESS: "projects" => "provider_egress_mode AS mode, provider_egress_allowed_origins AS allowed_origins,
        ARRAY(SELECT c::text FROM unnest(provider_egress_allowlist) c) AS allowed_cidrs, security_revision AS revision";
    SERVER_KEY: "project_server_keys" => "id, key_id, display_prefix, name, created_at, revoked_at, last_used_at";
    EMAIL_POLICY: "projects" => "email_enabled AS enabled, email_otp_enabled AS otp_enabled,
        email_magic_link_enabled AS magic_link_enabled, security_revision AS revision";
    EMAIL_ASSIGNMENT: "applications" => "id AS application_id, email_enabled AS enabled, security_revision AS revision";
    SMTP: "smtp_configurations" => "id, project_id, name, host, port, tls_mode, sender_address, username,
        status, security_revision AS revision, last_test_status, last_test_at";
    USER: "project_users" => "id, project_id, status, security_revision AS revision, NULL::uuid AS merged_into_user_id,
        created_at, updated_at";
    IDENTITY: "user_identities" => "id, kind, provider_issuer AS issuer, provider_subject AS subject, created_at, primary_profile";
    SESSION: "" => "id, kind, application_id, created_at, expires_at, revoked_at";
    INTENT: "identity_mutation_intents" => "id, kind, status, user_id, other_user_id, identity_id, expires_at, ready_at";
    ENDPOINT: "webhook_endpoints" => "id, application_id, url, event_types, status, security_revision AS revision,
        secret_generation, previous_secret_expires_at, last_test_at";
    EVENT: "webhook_events" => "id, application_id, event_type, payload, created_at";
    DELIVERY: "webhook_deliveries" => "id, endpoint_id, event_id, replay_of, status, attempts, next_attempt_at,
        last_http_status, created_at";
}

pub(crate) async fn get(
    conn: &mut PgConnection,
    resource: Resource,
    predicate: &'static str,
    args: PgArguments,
) -> Result<Value, AppError> {
    let sql = format!(
        "SELECT to_jsonb(data) FROM (SELECT {} FROM {} r WHERE {predicate}) data",
        resource.fields, resource.source
    );
    optional(conn, &sql, args)
        .await?
        .ok_or_else(|| AppError::new(ErrorKind::NotFound, "Control resource"))
}

pub(crate) async fn page(
    conn: &mut PgConnection,
    resource: Resource,
    filter: &'static str,
    mut args: PgArguments,
    page: Page,
) -> Result<Value, AppError> {
    let after = args.len() + 1;
    let limit = after + 1;
    add(&mut args, page.after)?;
    add(&mut args, i64::from(page.limit) + 1)?;
    // All fragments are static literals, and every request value is a PostgreSQL bind.
    let sql = format!("SELECT candidate, id FROM (SELECT to_jsonb(data) AS candidate, r.id FROM {} r
        CROSS JOIN LATERAL (SELECT {}) data WHERE ({filter}) AND
        (${after}::uuid IS NULL OR r.id > ${after}) ORDER BY r.id LIMIT ${limit}) ordered ORDER BY id",
        resource.source, resource.fields);
    let mut rows: Vec<(Value, Uuid)> = sqlx::query_as_with(sqlx::AssertSqlSafe(sql), args)
        .fetch_all(conn)
        .await?;
    let next = page.trim(&mut rows, |row| row.1.to_string());
    Ok(json!({"items": rows.into_iter().map(|row| row.0).collect::<Vec<_>>(), "next_cursor": next}))
}

pub(crate) async fn application_providers(
    conn: &mut PgConnection,
    project: Uuid,
    application: Uuid,
) -> Result<Value, AppError> {
    sqlx::query_scalar(
        "SELECT jsonb_build_object('items', COALESCE((SELECT jsonb_agg(
             jsonb_build_object('application_id', a.id, 'provider_id', m.provider_id)
             ORDER BY m.provider_id) FROM application_provider_assignments m
             WHERE m.project_id=a.project_id AND m.application_id=a.id), '[]'::jsonb))
         FROM applications a WHERE a.project_id=$1 AND a.id=$2",
    )
    .bind(project)
    .bind(application)
    .fetch_optional(conn)
    .await?
    .ok_or_else(|| AppError::new(ErrorKind::NotFound, "application"))
}

pub(crate) async fn provider_applications(
    conn: &mut PgConnection,
    project: Uuid,
    provider: Uuid,
    page: Page,
) -> Result<Value, AppError> {
    let mut rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT application_id
        FROM application_provider_assignments WHERE project_id=$1 AND provider_id=$2
        AND ($3::uuid IS NULL OR application_id > $3) ORDER BY application_id LIMIT $4",
    )
    .bind(project)
    .bind(provider)
    .bind(page.after)
    .bind(i64::from(page.limit) + 1)
    .fetch_all(conn)
    .await?;
    let next = page.trim(&mut rows, Uuid::to_string);
    let items: Vec<_> = rows
        .into_iter()
        .map(|application| json!({"application_id": application.to_string(), "provider_id": provider.to_string()}))
        .collect();
    Ok(json!({"items": items, "next_cursor": next}))
}

/// Run a fixed resource mutation; caller checks project ownership before reaching this boundary.
pub(crate) async fn change(
    conn: &mut PgConnection,
    resource: Resource,
    statement: &'static str,
    args: PgArguments,
) -> Result<Value, AppError> {
    let sql = format!(
        "WITH changed AS ({statement}) SELECT to_jsonb(data) FROM
        (SELECT {} FROM changed r) data",
        resource.fields
    );
    optional(conn, &sql, args)
        .await?
        .ok_or_else(|| AppError::new(ErrorKind::Conflict, "Control revision or lifecycle"))
}

pub(crate) async fn optional(
    conn: &mut PgConnection,
    sql: &str,
    args: PgArguments,
) -> Result<Option<Value>, AppError> {
    Ok(sqlx::query_scalar_with(sqlx::AssertSqlSafe(sql), args)
        .fetch_optional(conn)
        .await?)
}

pub(crate) async fn required(
    conn: &mut PgConnection,
    sql: &str,
    args: PgArguments,
) -> Result<Value, AppError> {
    optional(conn, sql, args)
        .await?
        .ok_or_else(|| AppError::new(ErrorKind::NotFound, "Control resource"))
}

pub(crate) async fn execute(
    conn: &mut PgConnection,
    sql: &'static str,
    args: PgArguments,
) -> Result<u64, AppError> {
    Ok(sqlx::query_with(sql, args)
        .execute(conn)
        .await?
        .rows_affected())
}

pub(crate) async fn lock_project(
    conn: &mut PgConnection,
    project: Uuid,
    deleting_allowed: bool,
) -> Result<(), AppError> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM projects WHERE id=$1 FOR UPDATE")
            .bind(project)
            .fetch_optional(conn)
            .await?;
    match status.as_deref() {
        Some("deleting") if !deleting_allowed => Err(AppError::new(
            ErrorKind::Conflict,
            "project deletion staged",
        )),
        Some(_) => Ok(()),
        None => Err(AppError::new(ErrorKind::NotFound, "project")),
    }
}

#[derive(FromRow)]
pub(crate) struct Replay {
    pub request_fingerprint: Vec<u8>,
    pub fingerprint_version: i32,
    pub response_status: i16,
    pub response_body: Option<Value>,
}

pub(crate) async fn replay(
    conn: &mut PgConnection,
    project: Option<Uuid>,
    operation: &str,
    key: &str,
) -> Result<Option<Replay>, AppError> {
    // Project operations already serialize at the project row. The advisory lock also covers
    // deployment-level creates without adding a new idempotency reservation table or phase.
    let namespace = format!(
        "owlauth.control:{}:{operation}:{key}",
        project.map_or_else(String::new, |id| id.to_string())
    );
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(namespace)
        .execute(&mut *conn)
        .await?;
    execute(
        conn,
        "DELETE FROM control_idempotency_records WHERE project_id IS NOT DISTINCT FROM $1
        AND operation=$2 AND idempotency_key=$3 AND expires_at <= now()",
        args![project, operation, key],
    )
    .await?;
    Ok(sqlx::query_as("SELECT request_fingerprint, fingerprint_version, response_status, response_body
        FROM control_idempotency_records WHERE project_id IS NOT DISTINCT FROM $1 AND operation=$2 AND idempotency_key=$3")
        .bind(project).bind(operation).bind(key).fetch_optional(conn).await?)
}

pub(crate) async fn overview(conn: &mut PgConnection, p: Uuid) -> Result<Value, AppError> {
    let sql = format!(
        "SELECT jsonb_build_object('project', to_jsonb(data),
        'application_count', (SELECT count(*) FROM applications WHERE project_id=r.id),
        'provider_count', (SELECT count(*) FROM provider_configurations WHERE project_id=r.id),
         'user_count', (SELECT count(*) FROM project_users WHERE project_id=r.id),
        'redirect_configured', EXISTS(SELECT 1 FROM applications a WHERE a.project_id=r.id AND a.status='active'
          AND cardinality(a.redirect_uris)>0),
        'login_configured', EXISTS(SELECT 1 FROM applications a WHERE a.project_id=r.id AND a.status='active'
          AND cardinality(a.redirect_uris)>0 AND (
            (r.email_enabled AND a.email_enabled AND (r.email_otp_enabled OR r.email_magic_link_enabled)
              AND EXISTS(SELECT 1 FROM smtp_configurations s WHERE (s.project_id=r.id OR s.project_id IS NULL) AND s.status='active'))
            OR EXISTS(SELECT 1 FROM application_provider_assignments m JOIN provider_configurations p
              ON p.project_id=m.project_id AND p.id=m.provider_id WHERE m.project_id=a.project_id AND m.application_id=a.id
              AND p.status='active' AND p.secret_envelope IS NOT NULL))),
        'integration_keys_available', (EXISTS(SELECT 1 FROM application_publishable_keys k JOIN applications a
          ON a.project_id=k.project_id AND a.id=k.application_id WHERE a.project_id=r.id AND a.status='active'
          AND cardinality(a.redirect_uris)>0 AND k.revoked_at IS NULL)
          OR EXISTS(SELECT 1 FROM project_server_keys k WHERE k.project_id=r.id AND k.revoked_at IS NULL)))
        FROM projects r CROSS JOIN LATERAL (SELECT {}) data WHERE r.id=$1",
        PROJECT.fields
    );
    required(conn, &sql, args![p]).await
}

pub(crate) async fn control_user(
    conn: &mut PgConnection,
    p: Uuid,
    user: Uuid,
) -> Result<Value, AppError> {
    let sql = format!("SELECT to_jsonb(data) FROM (SELECT {} FROM project_users WHERE project_id=$1 AND id=$2
        UNION ALL SELECT merged_user_id, project_id, 'merged', 1::bigint, surviving_user_id, merged_at, merged_at
        FROM user_merge_tombstones WHERE project_id=$1 AND merged_user_id=$2) data", USER.fields);
    required(conn, &sql, args![p, user]).await
}

#[derive(Clone, Copy)]
pub(crate) enum EmailOwner {
    User,
    Identity { user: Uuid },
}

#[derive(FromRow)]
pub(crate) struct VerifiedEmail {
    pub owner_id: Uuid,
    pub identity_id: Uuid,
    pub envelope: Vec<u8>,
}

pub(crate) async fn verified_emails(
    conn: &mut PgConnection,
    project: Uuid,
    owner: EmailOwner,
    ids: &[Uuid],
) -> Result<Vec<VerifiedEmail>, AppError> {
    let rows = match owner {
        EmailOwner::User => sqlx::query_as(
            "SELECT DISTINCT ON (user_id) user_id AS owner_id, id AS identity_id,
                    verified_email_envelope AS envelope
             FROM user_identities
             WHERE project_id=$1 AND user_id=ANY($2) AND verified_email_envelope IS NOT NULL
             ORDER BY user_id, primary_profile DESC, (kind = 'email') DESC, created_at ASC, id ASC",
        )
        .bind(project)
        .bind(ids)
        .fetch_all(conn)
        .await?,
        EmailOwner::Identity { user } => sqlx::query_as(
            "SELECT id AS owner_id, id AS identity_id, verified_email_envelope AS envelope
             FROM user_identities
             WHERE project_id=$1 AND id=ANY($2) AND user_id=$3 AND verified_email_envelope IS NOT NULL",
        )
        .bind(project)
        .bind(ids)
        .bind(user)
        .fetch_all(conn)
        .await?,
    };
    Ok(rows)
}

pub(crate) async fn sessions(
    conn: &mut PgConnection,
    p: Uuid,
    user: Uuid,
    pg: Page,
) -> Result<Value, AppError> {
    let source = Resource { source: "(
        SELECT project_id,user_id,id,'application'::text AS kind,application_id,created_at,expires_at,revoked_at FROM application_sessions
        UNION ALL SELECT project_id,user_id,id,'browser',NULL::uuid,created_at,expires_at,revoked_at FROM project_browser_sessions)", ..SESSION };
    page(
        conn,
        source,
        "r.project_id=$1 AND r.user_id=$2",
        args![p, user],
        pg,
    )
    .await
}

pub(crate) async fn revoke_session(
    conn: &mut PgConnection,
    p: Uuid,
    user: Uuid,
    session: Uuid,
    browser: bool,
) -> Result<Value, AppError> {
    let sql = if browser {
        "UPDATE project_browser_sessions SET revoked_at=now(), security_revision=security_revision+1
         WHERE project_id=$1 AND user_id=$2 AND id=$3 AND revoked_at IS NULL
         RETURNING id,'browser'::text AS kind,NULL::uuid AS application_id,created_at,expires_at,revoked_at"
    } else {
        "UPDATE application_sessions SET revoked_at=now(), refresh_status='revoked'
         WHERE project_id=$1 AND user_id=$2 AND id=$3 AND revoked_at IS NULL
         RETURNING id,'application'::text AS kind,application_id,created_at,expires_at,revoked_at"
    };
    change(conn, SESSION, sql, args![p, user, session]).await
}

pub(crate) async fn revoke_signing_key(
    conn: &mut PgConnection,
    p: Uuid,
    key_id: &str,
) -> Result<Value, AppError> {
    let prior: Option<String> = sqlx::query_scalar(
        "SELECT status FROM project_signing_keys WHERE project_id=$1 AND key_id=$2 FOR UPDATE",
    )
    .bind(p)
    .bind(key_id)
    .fetch_optional(&mut *conn)
    .await?;
    if prior.as_deref() == Some("active") {
        execute(conn, "UPDATE projects SET security_revision=security_revision+1,updated_at=now() WHERE id=$1", args![p]).await?;
    }
    change(
        conn,
        SIGNING,
        "UPDATE project_signing_keys SET status='revoked',revoked_at=COALESCE(revoked_at,now())
        WHERE project_id=$1 AND key_id=$2 RETURNING *",
        args![p, key_id],
    )
    .await
}

#[derive(FromRow)]
pub(crate) struct IntentUsers {
    pub user_id: Uuid,
    pub other_user_id: Option<Uuid>,
}

pub(crate) async fn intent_users(
    c: &mut PgConnection,
    p: Uuid,
    id: Uuid,
) -> Result<IntentUsers, AppError> {
    sqlx::query_as("SELECT user_id,other_user_id FROM identity_mutation_intents WHERE project_id=$1 AND id=$2 AND status='pending'")
        .bind(p).bind(id).fetch_optional(c).await?.ok_or_else(|| AppError::new(ErrorKind::Conflict,"identity intent pending"))
}

#[derive(FromRow)]
pub(crate) struct IntentRow {
    pub kind: String,
    pub user_id: Uuid,
    pub other_user_id: Option<Uuid>,
    pub identity_id: Option<Uuid>,
    pub project_revision: i64,
    pub user_revision: i64,
    pub other_user_revision: Option<i64>,
    pub ready_at: Option<time::OffsetDateTime>,
}

pub(crate) async fn lock_pending_intent(
    c: &mut PgConnection,
    p: Uuid,
    id: Uuid,
) -> Result<IntentRow, AppError> {
    sqlx::query_as("SELECT kind,user_id,other_user_id,identity_id,project_revision,user_revision,other_user_revision,ready_at
        FROM identity_mutation_intents WHERE project_id=$1 AND id=$2 AND status='pending' AND expires_at>clock_timestamp() FOR UPDATE")
        .bind(p).bind(id).fetch_optional(c).await?.ok_or_else(|| AppError::new(ErrorKind::Conflict,"identity intent pending"))
}

pub(crate) async fn lock_users(
    c: &mut PgConnection,
    p: Uuid,
    users: &[Uuid],
) -> Result<Vec<(Uuid, i64)>, AppError> {
    Ok(sqlx::query_as("SELECT id,security_revision FROM project_users WHERE project_id=$1 AND id=ANY($2) AND status='active' ORDER BY id FOR UPDATE")
        .bind(p).bind(users).fetch_all(c).await?)
}

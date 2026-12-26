//! Project-scoped Runtime authority reads.
use owlauth_types::{
    control::{PkceMetadataPolicy, TokenEndpointAuthMethod},
    presentation::{HostedLocale, HostedPresentation},
};
use sqlx::{Postgres, Transaction, types::Json};
use uuid::Uuid;

use crate::error::{AppError, ErrorKind};

pub(crate) async fn project_id(
    tx: &mut Transaction<'_, Postgres>,
    public: &str,
) -> Result<Uuid, AppError> {
    sqlx::query_scalar("SELECT id FROM projects WHERE public_id=$1 AND status='active'")
        .bind(public)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorKind::NotFound, "runtime project not found"))
}

pub(crate) async fn presentation(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<HostedPresentation, AppError> {
    sqlx::query_scalar::<_, Json<HostedPresentation>>(
        "SELECT to_jsonb(p) FROM (SELECT accent_theme,color_scheme,surface_style,show_powered_by,default_locale
         FROM projects WHERE id=$1) p",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await
    .map(|Json(settings)| settings)
    .map_err(Into::into)
}

use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;

use crate::{
    db::sessions::{Digest, lock_project, unauthorized},
    providers::{OidcOptions, egress::EgressPolicy},
};

#[derive(FromRow)]
pub(crate) struct App {
    pub project: Uuid,
    pub project_public: String,
    pub project_name: String,
    pub application: Uuid,
    pub application_public: String,
    pub name: String,
    pub project_revision: i64,
    pub application_revision: i64,
    pub allowed_origins: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub otp: bool,
    pub magic: bool,
    pub browser_ttl: i32,
    pub session_policy_revision: i64,
    pub session_idle_seconds: Option<i32>,
    pub session_max_seconds: Option<i32>,
    pub session_unbounded: bool,
}

const SCOPE: &str = "SELECT p.id AS project,p.public_id AS project_public,p.name AS project_name,a.id AS application,a.public_id AS application_public,
    a.name,p.security_revision AS project_revision,a.security_revision AS application_revision,a.allowed_origins,a.redirect_uris,
    (p.email_enabled AND a.email_enabled AND p.email_otp_enabled) AS otp,
    (p.email_enabled AND a.email_enabled AND p.email_magic_link_enabled) AS magic,p.browser_session_ttl_seconds AS browser_ttl,
    a.session_policy_revision,a.session_idle_seconds,a.session_max_seconds,a.session_unbounded
    FROM projects p JOIN applications a ON a.project_id=p.id
    WHERE p.status='active' AND a.status='active' AND ((p.public_id=$1 AND a.public_id=$2) OR
    EXISTS (SELECT 1 FROM auth_interactions i WHERE i.id=$3 AND i.project_id=p.id AND i.application_id=a.id))";

pub(crate) async fn application(
    tx: &mut Transaction<'_, Postgres>,
    project: &str,
    application: &str,
) -> Result<App, AppError> {
    sqlx::query_as(SCOPE)
        .bind(project)
        .bind(application)
        .bind(None::<Uuid>)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| AppError::new(ErrorKind::NotFound, "runtime application not found"))
}

pub(crate) async fn interaction_app(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<App, AppError> {
    sqlx::query_as(SCOPE)
        .bind(None::<String>)
        .bind(None::<String>)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(unauthorized)
}

impl App {
    pub(crate) async fn lock(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
        lock_project(tx, self.project, self.project_revision).await?;
        sqlx::query_scalar::<_, bool>("SELECT true FROM applications WHERE project_id=$1 AND id=$2 AND security_revision=$3 AND status='active' FOR SHARE")
            .bind(self.project).bind(self.application).bind(self.application_revision).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
        Ok(())
    }
}

#[derive(FromRow)]
pub(crate) struct Method {
    pub id: Uuid,
    pub provider_key: String,
    pub kind: String,
    pub display_name: String,
    pub issuer: String,
    pub security_revision: i64,
}

#[derive(FromRow)]
pub(crate) struct Provider {
    #[sqlx(flatten)]
    pub method: Method,
    pub client_id: String,
    pub expected_tenant_key: Option<String>,
    pub scopes: Vec<String>,
    pkce_metadata_policy: String,
    token_endpoint_auth_method: String,
    pub secret_envelope: Vec<u8>,
    pub secret_provider_id: String,
    pub secret_format_version: i32,
    pub secret_generation: i64,
}

pub(crate) async fn methods(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    application: Option<Uuid>,
) -> Result<Vec<Method>, AppError> {
    Ok(sqlx::query_as("SELECT id,provider_key,kind,display_name,issuer,security_revision FROM provider_configurations c
        WHERE c.project_id=$1 AND c.status='active' AND c.secret_envelope IS NOT NULL AND ($2::uuid IS NULL OR EXISTS(
          SELECT 1 FROM application_provider_assignments x WHERE x.project_id=c.project_id AND x.provider_id=c.id AND x.application_id=$2))
        ORDER BY provider_key LIMIT 64").bind(project).bind(application).fetch_all(&mut **tx).await?)
}

pub(crate) async fn provider(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    application: Option<Uuid>,
    key: &str,
) -> Result<Provider, AppError> {
    sqlx::query_as("SELECT c.* FROM provider_configurations c WHERE c.project_id=$1 AND c.provider_key=$2 AND c.status='active'
        AND c.secret_envelope IS NOT NULL AND ($3::uuid IS NULL OR EXISTS (SELECT 1 FROM application_provider_assignments x
        WHERE x.project_id=c.project_id AND x.provider_id=c.id AND x.application_id=$3))")
        .bind(project).bind(key).bind(application).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

impl Provider {
    pub(crate) fn oidc_options(&self) -> Result<OidcOptions, AppError> {
        let invalid = || AppError::new(ErrorKind::Internal, "invalid stored OIDC provider option");
        Ok(OidcOptions {
            pkce: match self.pkce_metadata_policy.as_str() {
                "require_s256_metadata" => PkceMetadataPolicy::RequireS256Metadata,
                "operator_verified_s256" => PkceMetadataPolicy::OperatorVerifiedS256,
                _ => return Err(invalid()),
            },
            token_auth: match self.token_endpoint_auth_method.as_str() {
                "auto" => TokenEndpointAuthMethod::Auto,
                "client_secret_basic" => TokenEndpointAuthMethod::ClientSecretBasic,
                "client_secret_post" => TokenEndpointAuthMethod::ClientSecretPost,
                _ => return Err(invalid()),
            },
        })
    }

    pub(crate) async fn lock(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: Uuid,
        app: Option<Uuid>,
    ) -> Result<(), AppError> {
        self.method.lock(tx, project, app).await
    }
}

impl Method {
    pub(crate) async fn lock(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: Uuid,
        app: Option<Uuid>,
    ) -> Result<(), AppError> {
        let id = self.id;
        sqlx::query_scalar::<_, bool>("SELECT true FROM provider_configurations WHERE project_id=$1 AND id=$2 AND status='active' AND security_revision=$3 FOR SHARE")
            .bind(project).bind(id).bind(self.security_revision).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
        if let Some(app) = app {
            sqlx::query_scalar::<_, bool>("SELECT true FROM application_provider_assignments WHERE project_id=$1 AND application_id=$2 AND provider_id=$3 FOR SHARE")
                .bind(project).bind(app).bind(id).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
        }
        Ok(())
    }
}

pub(crate) async fn egress_policy(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<EgressPolicy, AppError> {
    let (mode, origins, nets): (String, Vec<String>, Vec<String>) = sqlx::query_as("SELECT provider_egress_mode,provider_egress_allowed_origins,
        ARRAY(SELECT unnest(provider_egress_allowlist)::text) FROM projects WHERE id=$1 AND status='active'")
        .bind(project).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
    Ok(EgressPolicy {
        origins: (mode == "allowlist").then_some(origins),
        ip_allowlist: nets
            .into_iter()
            .map(|net| net.parse())
            .collect::<Result<_, _>>()
            .map_err(|cause| {
                AppError::new(ErrorKind::Internal, "invalid stored egress network")
                    .with_cause(cause)
            })?,
    })
}

#[derive(FromRow)]
pub(crate) struct Interaction {
    pub id: Uuid,
    pub redirect_uri: String,
    pub client_state: String,
    pub browser_binding_version: Option<i32>,
    pub browser_binding_digest: Option<Vec<u8>>,
    pub bootstrap_digest_version: i32,
    pub bootstrap_digest: Vec<u8>,
    pub expires_at: OffsetDateTime,
}

pub(crate) async fn interaction(
    tx: &mut Transaction<'_, Postgres>,
    app: &App,
    id: Uuid,
    lock: bool,
) -> Result<Interaction, AppError> {
    const READ: &str = "SELECT * FROM auth_interactions WHERE project_id=$1 AND application_id=$2 AND id=$3
        AND project_revision=$4 AND application_revision=$5 AND status='started' AND expires_at>now()";
    const LOCK: &str = "SELECT * FROM auth_interactions WHERE project_id=$1 AND application_id=$2 AND id=$3
        AND project_revision=$4 AND application_revision=$5 AND status='started' AND expires_at>now() FOR UPDATE";
    sqlx::query_as(if lock { LOCK } else { READ })
        .bind(app.project)
        .bind(app.application)
        .bind(id)
        .bind(app.project_revision)
        .bind(app.application_revision)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(unauthorized)
}

#[derive(FromRow)]
pub(crate) struct TerminalInteraction {
    #[sqlx(flatten)]
    pub interaction: Interaction,
    pub consumed: bool,
}

/// Terminal recognition carries no authority to prove, resume, or exchange a login.
pub(crate) async fn terminal_interaction(
    tx: &mut Transaction<'_, Postgres>,
    app: &App,
    id: Uuid,
    lock: bool,
) -> Result<TerminalInteraction, AppError> {
    macro_rules! terminal_sql {
        ($suffix:literal) => {
            concat!("SELECT *, status='consumed' AS consumed FROM auth_interactions
                WHERE project_id=$1 AND application_id=$2 AND id=$3 AND project_revision=$4 AND application_revision=$5
                AND (status='consumed' OR (status='started' AND expires_at <= clock_timestamp()))", $suffix)
        };
    }
    sqlx::query_as(if lock {
        terminal_sql!(" FOR UPDATE")
    } else {
        terminal_sql!("")
    })
    .bind(app.project)
    .bind(app.application)
    .bind(id)
    .bind(app.project_revision)
    .bind(app.application_revision)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(unauthorized)
}

pub(crate) struct NewInteraction<'a> {
    pub id: Uuid,
    pub redirect: &'a str,
    pub publishable_key: &'a str,
    pub state: &'a str,
    pub challenge: &'a [u8],
    pub bootstrap: Digest,
    pub expires: OffsetDateTime,
}

pub(crate) async fn start(
    tx: &mut Transaction<'_, Postgres>,
    app: &App,
    new: NewInteraction<'_>,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>("SELECT true FROM application_publishable_keys WHERE project_id=$1 AND application_id=$2 AND public_key=$3 AND revoked_at IS NULL FOR SHARE")
        .bind(app.project).bind(app.application).bind(new.publishable_key).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)?;
    sqlx::query("INSERT INTO auth_interactions (project_id,id,application_id,redirect_uri,client_state,pkce_challenge,project_revision,
        application_revision,bootstrap_digest,bootstrap_digest_version,expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
        .bind(app.project).bind(new.id).bind(app.application).bind(new.redirect).bind(new.state).bind(new.challenge).bind(app.project_revision)
        .bind(app.application_revision).bind(new.bootstrap.value.as_slice()).bind(new.bootstrap.version).bind(new.expires).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn bind_interaction(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
    digest: Digest,
) -> Result<(), AppError> {
    sqlx::query("UPDATE auth_interactions SET browser_binding_digest=$3,browser_binding_version=$4 WHERE project_id=$1 AND id=$2")
        .bind(project).bind(id).bind(digest.value.as_slice()).bind(digest.version).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn cancel_interaction(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
) -> Result<(), AppError> {
    sqlx::query("UPDATE auth_interactions SET status='cancelled' WHERE project_id=$1 AND id=$2 AND status='started'")
        .bind(project).bind(id).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn allowed_origin(
    pool: &PgPool,
    project: &str,
    origin: &str,
) -> Result<bool, AppError> {
    Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM projects p JOIN applications a ON a.project_id=p.id
        WHERE p.public_id=$1 AND p.status='active' AND a.status='active' AND $2=ANY(a.allowed_origins))")
        .bind(project).bind(origin).fetch_one(pool).await?)
}

#[derive(Debug, FromRow)]
pub(crate) struct Browser {
    pub id: Uuid,
    pub user_id: Uuid,
    pub user_revision: i64,
    pub security_revision: i64,
}

pub(crate) async fn lookup_browser(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    digest: Digest,
) -> Result<Option<Browser>, AppError> {
    Ok(sqlx::query_as("SELECT b.id,b.user_id,b.user_revision,b.security_revision FROM project_browser_sessions b
       JOIN projects p ON p.id=b.project_id JOIN project_users u ON u.project_id=b.project_id AND u.id=b.user_id
       WHERE b.project_id=$1 AND b.digest_version=$2 AND b.cookie_digest=$3 AND b.revoked_at IS NULL AND b.idle_expires_at>now() AND b.expires_at>now()
        AND p.status='active' AND p.security_revision=b.project_revision AND u.status='active' AND u.security_revision=b.user_revision")
       .bind(project).bind(digest.version).bind(digest.value.as_slice()).fetch_optional(&mut **tx).await?)
}

pub(crate) async fn create_browser(
    tx: &mut Transaction<'_, Postgres>,
    app: &App,
    user: Uuid,
    revision: i64,
    digest: Digest,
    expires: OffsetDateTime,
) -> Result<Uuid, AppError> {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO project_browser_sessions (project_id,id,user_id,cookie_digest,digest_version,project_revision,user_revision,expires_at,idle_expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,LEAST(now()+interval '8 hours',$8))").bind(app.project).bind(id).bind(user).bind(digest.value.as_slice())
        .bind(digest.version).bind(app.project_revision).bind(revision).bind(expires).execute(&mut **tx).await?;
    Ok(id)
}

pub(crate) async fn refresh_browser_idle(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
) -> Result<(), AppError> {
    let updated = sqlx::query("UPDATE project_browser_sessions SET idle_expires_at=LEAST(now()+interval '8 hours',expires_at)
        WHERE project_id=$1 AND id=$2 AND revoked_at IS NULL AND idle_expires_at>now() AND expires_at>now()")
        .bind(project).bind(id).execute(&mut **tx).await?;
    if updated.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

pub(crate) async fn finish_interaction(
    tx: &mut Transaction<'_, Postgres>,
    app: &App,
    id: Uuid,
    user: Uuid,
    revision: i64,
    browser: Uuid,
    handoff: Digest,
) -> Result<(), AppError> {
    let claim = sqlx::query("UPDATE auth_interactions SET status='verified',user_id=$3,user_revision=$4,browser_session_id=$5,
        handoff_digest=$6,handoff_digest_version=$7,handoff_expires_at=now()+interval '90 seconds'
        WHERE project_id=$1 AND id=$2 AND status='started' AND expires_at>now() AND project_revision=$8 AND application_revision=$9")
        .bind(app.project).bind(id).bind(user).bind(revision).bind(browser).bind(handoff.value.as_slice()).bind(handoff.version)
        .bind(app.project_revision).bind(app.application_revision).execute(&mut **tx).await?;
    if claim.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

/// An upstream/email proof belongs to exactly one Runtime flow. A slot ID never carries
/// Control's raw bootstrap handle into a provider URL or a mail job.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Login(Uuid),
    Mutation(Uuid),
}

impl Target {
    pub(crate) fn fields(self) -> (Option<Uuid>, Option<Uuid>) {
        match self {
            Self::Login(id) => (Some(id), None),
            Self::Mutation(id) => (None, Some(id)),
        }
    }
}

pub(crate) async fn method_selected(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    target: Target,
    opposite_is_oauth: bool,
) -> Result<bool, AppError> {
    let (login, slot) = target.fields();
    let query = if opposite_is_oauth {
        "SELECT EXISTS (SELECT 1 FROM provider_callback_states WHERE project_id=$1 AND (interaction_id=$2 OR mutation_slot_id=$3))"
    } else {
        "SELECT EXISTS (SELECT 1 FROM email_challenges WHERE project_id=$1 AND (interaction_id=$2 OR mutation_slot_id=$3))"
    };
    Ok(sqlx::query_scalar(query)
        .bind(project)
        .bind(login)
        .bind(slot)
        .fetch_one(&mut **tx)
        .await?)
}

#[derive(FromRow)]
pub(crate) struct Callback {
    pub id: Uuid,
    pub provider_id: Uuid,
    pub interaction_id: Option<Uuid>,
    pub mutation_slot_id: Option<Uuid>,
    pub provider_revision: i64,
    pub digest_version: i32,
    pub state_digest: Vec<u8>,
    pub pkce_verifier_envelope: Vec<u8>,
    pub oidc_nonce_digest: Option<Vec<u8>>,
}

impl Callback {
    pub(crate) fn target(&self) -> Result<Target, AppError> {
        match (self.interaction_id, self.mutation_slot_id) {
            (Some(id), None) => Ok(Target::Login(id)),
            (None, Some(id)) => Ok(Target::Mutation(id)),
            _ => Err(AppError::new(
                ErrorKind::Internal,
                "invalid stored callback owner",
            )),
        }
    }
}

pub(crate) async fn callback(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
) -> Result<Callback, AppError> {
    sqlx::query_as("SELECT * FROM provider_callback_states WHERE project_id=$1 AND id=$2 AND consumed_at IS NULL AND expires_at>now()")
        .bind(project).bind(id).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

#[derive(FromRow)]
pub(crate) struct LoginCallbackState {
    pub interaction_id: Uuid,
    pub provider_id: Uuid,
    pub provider_revision: i64,
    pub digest_version: i32,
    pub state_digest: Vec<u8>,
    pub consumed: bool,
}

pub(crate) async fn login_callback_state(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
    by_interaction: bool,
) -> Result<Option<LoginCallbackState>, AppError> {
    Ok(sqlx::query_as(
        "SELECT interaction_id, provider_id, provider_revision, digest_version, state_digest,
        consumed_at IS NOT NULL AS consumed FROM provider_callback_states
        WHERE project_id=$1 AND interaction_id IS NOT NULL
        AND (($3 AND interaction_id=$2) OR (NOT $3 AND id=$2))",
    )
    .bind(project)
    .bind(id)
    .bind(by_interaction)
    .fetch_optional(&mut **tx)
    .await?)
}

pub(crate) async fn insert_callback(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    value: Callback,
    expires: OffsetDateTime,
) -> Result<(), AppError> {
    let target = value.target()?;
    let (login, slot) = target.fields();
    if method_selected(tx, project, target, true).await?
        || method_selected(tx, project, target, false).await?
    {
        return Err(unauthorized());
    }
    sqlx::query("INSERT INTO provider_callback_states (project_id,id,provider_id,interaction_id,mutation_slot_id,provider_revision,
        state_digest,digest_version,pkce_verifier_envelope,oidc_nonce_digest,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
        .bind(project).bind(value.id).bind(value.provider_id).bind(login).bind(slot).bind(value.provider_revision)
        .bind(value.state_digest).bind(value.digest_version).bind(value.pkce_verifier_envelope).bind(value.oidc_nonce_digest)
        .bind(expires).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn consume_callback(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
) -> Result<(), AppError> {
    let consumed = sqlx::query("UPDATE provider_callback_states SET consumed_at=now() WHERE project_id=$1 AND id=$2 AND expires_at>now() AND consumed_at IS NULL")
        .bind(project).bind(id).execute(&mut **tx).await?;
    if consumed.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

#[derive(FromRow)]
pub(crate) struct Smtp {
    pub id: Uuid,
    pub security_revision: i64,
}

pub(crate) async fn smtp(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
) -> Result<Smtp, AppError> {
    sqlx::query_as("SELECT id,security_revision FROM smtp_configurations WHERE (project_id=$1 OR project_id IS NULL)
        AND status='active' ORDER BY project_id NULLS LAST LIMIT 1 FOR SHARE")
        .bind(project).fetch_optional(&mut **tx).await?.ok_or_else(|| AppError::new(ErrorKind::Unavailable, "email is unavailable"))
}

pub(crate) async fn lock_smtp(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    smtp: &Smtp,
) -> Result<(), AppError> {
    sqlx::query_scalar::<_, bool>(
        "SELECT true FROM smtp_configurations WHERE id=$1 AND (project_id=$2 OR project_id IS NULL)
        AND security_revision=$3 AND status='active' FOR SHARE",
    )
    .bind(smtp.id)
    .bind(project)
    .bind(smtp.security_revision)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(unauthorized)?;
    Ok(())
}

#[derive(FromRow)]
pub(crate) struct Email {
    pub id: Uuid,
    pub method: String,
    pub smtp_configuration_id: Option<Uuid>,
    pub smtp_security_revision: Option<i64>,
    pub digest_version: i32,
    pub proof_digest: Vec<u8>,
    pub address_envelope: Vec<u8>,
    pub transfer_digest: Option<Vec<u8>>,
    pub transfer_digest_version: Option<i32>,
    pub transfer_live: bool,
}

impl Email {
    pub(crate) fn smtp(&self) -> Result<Smtp, AppError> {
        Ok(Smtp {
            id: self.smtp_configuration_id.ok_or_else(unauthorized)?,
            security_revision: self.smtp_security_revision.ok_or_else(unauthorized)?,
        })
    }
}

pub(crate) struct NewEmail {
    pub target: Target,
    pub id: Uuid,
    pub method: &'static str,
    pub lang: HostedLocale,
    pub envelope: Vec<u8>,
    pub proof: Digest,
    pub expires: OffsetDateTime,
    pub job_id: Uuid,
    pub message: Vec<u8>,
}

pub(crate) async fn insert_email(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    smtp: &Smtp,
    new: NewEmail,
) -> Result<(), AppError> {
    let (login, slot) = new.target.fields();
    if method_selected(tx, project, new.target, true).await? {
        return Err(unauthorized());
    }
    let permitted: bool = sqlx::query_scalar(
        "SELECT count(*) < 5
        AND COALESCE(max(created_at) <= clock_timestamp() - interval '30 seconds',true)
        AND COALESCE(bool_and(method=$4),true) FROM email_challenges
        WHERE project_id=$1 AND (interaction_id=$2 OR mutation_slot_id=$3)",
    )
    .bind(project)
    .bind(login)
    .bind(slot)
    .bind(new.method)
    .fetch_one(&mut **tx)
    .await?;
    if !permitted {
        return Err(AppError::new(ErrorKind::Conflict, "email challenge limit"));
    }
    sqlx::query("UPDATE email_challenges SET consumed_at=now() WHERE project_id=$1 AND (interaction_id=$2 OR mutation_slot_id=$3) AND consumed_at IS NULL")
        .bind(project).bind(login).bind(slot).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO email_challenges (project_id,id,interaction_id,mutation_slot_id,method,address_envelope,
        smtp_configuration_id,smtp_security_revision,proof_digest,digest_version,expires_at,lang) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)")
        .bind(project).bind(new.id).bind(login).bind(slot).bind(new.method).bind(new.envelope).bind(smtp.id).bind(smtp.security_revision)
        .bind(new.proof.value.as_slice()).bind(new.proof.version).bind(new.expires).bind(new.lang.as_str()).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO mail_jobs (project_id,id,challenge_id,smtp_configuration_id,smtp_security_revision,payload_envelope,expires_at)
        VALUES ($1,$2,$3,$4,$5,$6,$7)").bind(project).bind(new.job_id).bind(new.id).bind(smtp.id).bind(smtp.security_revision)
        .bind(new.message).bind(new.expires).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn email(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
    target: Target,
    method: &str,
) -> Result<Email, AppError> {
    let (login, slot) = target.fields();
    sqlx::query_as("SELECT *, COALESCE(transfer_expires_at > clock_timestamp(), false) AS transfer_live
        FROM email_challenges WHERE project_id=$1 AND id=$2 AND (interaction_id=$3 OR mutation_slot_id=$4)
        AND method=$5 AND expires_at>now() AND consumed_at IS NULL AND attempts<5")
        .bind(project).bind(id).bind(login).bind(slot).bind(method).fetch_optional(&mut **tx).await?.ok_or_else(unauthorized)
}

pub(crate) async fn bind_email_transfer(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    interaction: Uuid,
    challenge: Uuid,
    digest: Digest,
) -> Result<(), AppError> {
    let changed = sqlx::query(
        "UPDATE email_challenges SET transfer_digest=$4,transfer_digest_version=$5,
        transfer_expires_at=LEAST(now()+interval '5 minutes',expires_at)
        WHERE project_id=$1 AND interaction_id=$2 AND id=$3 AND method='magic_link'
          AND consumed_at IS NULL AND expires_at>now() AND attempts<5",
    )
    .bind(project)
    .bind(interaction)
    .bind(challenge)
    .bind(digest.value.as_slice())
    .bind(digest.version)
    .execute(&mut **tx)
    .await?;
    if changed.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

pub(crate) async fn finish_email(
    tx: &mut Transaction<'_, Postgres>,
    project: Uuid,
    id: Uuid,
    success: bool,
) -> Result<(), AppError> {
    let updated = sqlx::query("UPDATE email_challenges SET attempts=attempts+1,consumed_at=CASE WHEN $3 THEN now() ELSE NULL END
        WHERE project_id=$1 AND id=$2 AND expires_at>now() AND consumed_at IS NULL AND attempts<5")
        .bind(project).bind(id).bind(success).execute(&mut **tx).await?;
    if updated.rows_affected() != 1 {
        return Err(unauthorized());
    }
    Ok(())
}

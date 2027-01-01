//! Operator mutations own their `PostgreSQL` transaction, audit event, and replay record.
use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use owlauth_key_provider::{
    ContextVersion, DeploymentId, FieldPurpose, MaterialId, MaterialKind, OpaqueEnvelope,
    OpenSecretRequest, OperationId, OwnerId, OwnerKind, ProjectId, ProtectionContext,
    ProtectionContextParts, ProviderFormatVersion, ProviderId, ProvisionSigningKeyRequest,
    ProvisionedSigningKey, Scope, SealSecretRequest, SecretPlaintext, SigningAlgorithm,
    SigningProvisioningSemantics,
};
use owlauth_types::control::{
    ApplicationConfigurationUpdate, ApplicationSessionPolicyUpdate, CreateApplication,
    CreateIdentityMutationIntent, CreateProject, CreateProvider, CreateServerKey,
    CreateWebhookEndpoint, DrainMaintenance, EgressMode, EmailAssignmentUpdate, EmailPolicyUpdate,
    LookupUserByEmail, MutationKind, PkceMetadataPolicy, ProjectPolicyUpdate,
    ProjectPresentationUpdate, ProviderEgressPolicy, ProviderEgressPolicyUpdate, ProviderKind,
    ProviderPreflight, PruneMaintenance, ReplaceProviderSecret, RevisionRequest, RotateSigningKey,
    RotateWebhookSecret, SmtpConfigUpdate, SmtpConfiguration, SmtpStatus, SmtpTlsMode,
    TestSmtpConfiguration, TokenEndpointAuthMethod, UpdateApplication, UpdateProject,
    UpdateProvider, UpdateWebhookEndpoint,
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::server_api::{EmailData, Page, ServerCredential, canonical_email, random};
use crate::{
    ProviderRegistrations,
    crypto::{VersionedKeyRing, secret_eq},
    db::{
        audit,
        control::{self as db, EmailOwner, args},
        identities, projections,
        server_api::snapshot,
    },
    error::{AppError, ErrorKind},
    providers::{
        MailOutcome, MailTransport, OidcOptions, SmtpTarget, UpstreamProviderClient,
        egress::EgressPolicy, feishu::Region,
    },
};

#[derive(Clone)]
pub(crate) struct ControlService {
    pub wake: crate::workers::WorkerWake,
    pub drain: crate::workers::DrainService,
    pub pool: PgPool,
    pub registrations: Arc<ProviderRegistrations>,
    pub deployment_id: DeploymentId,
    pub auth_url: Url,
    pub server_keys: VersionedKeyRing,
    pub email: EmailData,
    pub upstream: Arc<dyn UpstreamProviderClient>,
    pub mail: Arc<dyn MailTransport>,
}

#[derive(Default, Deserialize)]
pub(crate) struct Query {
    cursor: Option<String>,
    limit: Option<u16>,
    belongs_to: Option<String>,
    user_id: Option<String>,
}

pub(crate) struct Call {
    pub operation: String,
    pub params: BTreeMap<String, String>,
    pub query: Query,
    pub status: u16,
    pub read_only: bool,
    pub idempotency: Option<String>,
    pub request_id: Uuid,
    pub body: Value,
}

impl Call {
    fn id(&self, name: &str) -> Result<Uuid, AppError> {
        self.params
            .get(name)
            .and_then(|s| Uuid::parse_str(s).ok())
            .ok_or_else(|| invalid("Control identifier"))
    }
    fn input<T: DeserializeOwned>(&self) -> Result<T, AppError> {
        serde_json::from_value(self.body.clone()).map_err(|_| invalid("Control input"))
    }
    fn page(&self) -> Result<Page, AppError> {
        Page::parse(self.query.cursor.as_deref(), self.query.limit)
    }
    fn revision(&self) -> Result<i64, AppError> {
        revision(self.input::<RevisionRequest>()?.expected_revision)
    }
    fn one_time(&self) -> bool {
        matches!(
            self.operation.as_str(),
            "createServerKey"
                | "createWebhookEndpoint"
                | "rotateWebhookSecret"
                | "createIdentityMutationIntent"
        )
    }
}

impl ControlService {
    #[expect(
        clippy::too_many_lines,
        reason = "transaction phases are reviewed in execution order"
    )]
    pub(crate) async fn invoke(&self, call: Call) -> Result<(u16, Value), AppError> {
        let project = call
            .params
            .get("project_id")
            .map(|_| call.id("project_id"))
            .transpose()?;
        match call.operation.as_str() {
            "drainMaintenance" => {
                let input: DrainMaintenance = call.input()?;
                let report = self
                    .drain
                    .drain_once(
                        input.max_items.unwrap_or(crate::workers::DEFAULT_MAX_ITEMS),
                        crate::workers::ManualDrain::Control,
                    )
                    .await?;
                return Ok((call.status, json!(report)));
            }
            "pruneMaintenance" => {
                let input: PruneMaintenance = call.input()?;
                let mut options = crate::maintenance::PruneOptions::default();
                if let Some(batch_size) = input.batch_size {
                    options.batch_size = batch_size;
                }
                let report =
                    crate::maintenance::prune(&self.pool, options, self.drain.metrics()).await?;
                return Ok((call.status, json!(report)));
            }
            _ => (),
        }
        if call.operation == "preflightProvider" {
            let project = project.ok_or_else(|| invalid("project"))?;
            let input: ProviderPreflight = call.input()?;
            let url = https_url(&input.issuer)?;
            if input.kind == ProviderKind::Feishu && Region::from_issuer(&input.issuer).is_none() {
                return Err(invalid("unsupported Feishu or Lark issuer"));
            }
            validate_tenant_key(input.kind, input.expected_tenant_key.as_deref())?;
            let policy = egress(&mut *self.pool.acquire().await?, Some(project)).await?;
            let options = oidc_options(
                input.kind,
                input.pkce_metadata_policy,
                input.token_endpoint_auth_method,
            )?;
            let mut result = self
                .upstream
                .preflight(input.kind, &url, options, &policy)
                .await?;
            result.issuer = input.issuer;
            return Ok((call.status, json!(result)));
        }
        if matches!(
            call.operation.as_str(),
            "testProjectSmtpConfiguration" | "testDeploymentSmtpConfiguration"
        ) {
            return self
                .smtp_test(&call, project)
                .await
                .map(|body| (call.status, body));
        }
        if matches!(
            call.operation.as_str(),
            "listUsers" | "lookupUserByEmail" | "getUser" | "listUserIdentities"
        ) {
            // Read directory rows and their verified emails from the same snapshot during merges.
            let mut tx = snapshot(&self.pool).await?;
            let body = self
                .read_user_directory(&mut tx, &call, project.ok_or_else(|| invalid("project"))?)
                .await?;
            tx.commit().await?;
            return Ok((call.status, body));
        }
        if call.read_only {
            let mut tx = self.pool.begin().await?;
            let body = self.read(&mut tx, &call, project).await?;
            tx.commit().await?;
            return Ok((call.status, body));
        }
        // Defer preparation errors until after checking the transaction's idempotency record.
        let prepared = self.prepare(&call, project).await;
        let mut tx = self.pool.begin().await?;
        if let Some(project) = project {
            db::lock_project(&mut tx, project, call.operation == "deleteProject").await?;
        }
        let idempotency = call.idempotency.as_deref();
        let fingerprint = |version| -> Result<[u8; 32], AppError> {
            let body = Zeroizing::new(
                serde_json::to_vec(&(&call.params, &call.body))
                    .map_err(|_| internal("encode Control request"))?,
            );
            self.server_keys
                .digest(
                    version,
                    b"control-idempotency",
                    &[call.operation.as_bytes()],
                    &body,
                )
                .map_err(|_| unavailable("Control idempotency key version"))
        };
        if let Some(key) = idempotency
            && let Some(prior) = db::replay(&mut tx, project, &call.operation, key).await?
        {
            if !secret_eq(
                &prior.request_fingerprint,
                &fingerprint(prior.fingerprint_version)?,
            ) || call.one_time()
            {
                return Err(conflict("Control idempotency replay"));
            }
            let mut body = prior.response_body.unwrap_or(Value::Null);
            self.add_user_mutation_email(&mut tx, &call, project, &mut body)
                .await?;
            tx.commit().await?;
            return Ok((
                u16::try_from(prior.response_status)
                    .map_err(|_| internal("Control replay status"))?,
                body,
            ));
        }
        let mut signing_enqueued = false;
        let mut body = if matches!(
            call.operation.as_str(),
            "createIdentityMutationIntent"
                | "cancelIdentityMutationIntent"
                | "confirmIdentityMutationIntent"
        ) {
            let p = project.ok_or_else(|| invalid("project"))?;
            match self.intent_mutation(&mut tx, &call, p).await? {
                IntentMutation::Applied(body) => body,
                IntentMutation::MergeBindingLimit(intent) => {
                    audit::record(
                        &mut tx,
                        Some(p),
                        "cancelMergeApplicationBindingLimit",
                        Some(intent),
                        call.request_id,
                    )
                    .await?;
                    tx.commit().await?;
                    return Err(conflict("merge application binding limit"));
                }
            }
        } else {
            match prepared? {
                Prepared::None => self.mutate(&mut tx, &call, project).await?,
                material => {
                    signing_enqueued = matches!(&material,
                        Prepared::CreateProject { signing, .. } | Prepared::RotateSigning(signing)
                        if signing.key.is_none());
                    self.persist_prepared(&mut tx, project, material).await?
                }
            }
        };
        let resource = resource_id(&body).or_else(|| {
            [
                "key_id",
                "config_id",
                "delivery_id",
                "endpoint_id",
                "intent_id",
                "session_id",
                "provider_id",
                "user_id",
                "application_id",
                "project_id",
            ]
            .iter()
            .find_map(|name| call.id(name).ok())
        });
        let audit_project = if call.operation == "createProject" {
            resource
        } else {
            project
        };
        audit::record(
            &mut tx,
            audit_project,
            &call.operation,
            resource,
            call.request_id,
        )
        .await?;
        if let Some(key) = idempotency {
            let version = self.server_keys.active_version();
            // Deliberately reconstruct safe one-time responses; never clone or persist the reveal.
            let safe = match call.operation.as_str() {
                "createServerKey" => json!({"key": body["key"]}),
                "createWebhookEndpoint" | "rotateWebhookSecret" => {
                    json!({"endpoint": body["endpoint"]})
                }
                "createIdentityMutationIntent" => json!({"intent": body["intent"]}),
                _ => body.clone(),
            };
            audit::remember(
                &mut tx,
                audit::IdempotencyResult {
                    project,
                    operation: &call.operation,
                    key,
                    fingerprint: &fingerprint(version)?,
                    version,
                    status: i16::try_from(call.status).map_err(|_| internal("Control status"))?,
                    body: &safe,
                },
            )
            .await?;
        }
        // Keep the verified email out of the durable idempotency response.
        self.add_user_mutation_email(&mut tx, &call, project, &mut body)
            .await?;
        tx.commit().await?;
        match call.operation.as_str() {
            "testWebhookEndpoint"
            | "replayWebhookDelivery"
            | "disableUser"
            | "enableUser"
            | "confirmIdentityMutationIntent" => self.wake.webhook(),
            "createProject" | "rotateSigningKey" if signing_enqueued => self.wake.signing_keys(),
            "deleteProject" => self.wake.deleting_projects(),
            _ => (),
        }
        Ok((call.status, body))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "flat Control read operation dispatch"
    )]
    async fn read(
        &self,
        conn: &mut PgConnection,
        call: &Call,
        project: Option<Uuid>,
    ) -> Result<Value, AppError> {
        let op = call.operation.as_str();
        if op.contains("SmtpConfiguration") {
            return if op.starts_with("list") {
                db::page(
                    conn,
                    db::SMTP,
                    "r.project_id IS NOT DISTINCT FROM $1",
                    args![project],
                    call.page()?,
                )
                .await
            } else {
                db::get(
                    conn,
                    db::SMTP,
                    "project_id IS NOT DISTINCT FROM $1 AND id=$2",
                    args![project, call.id("config_id")?],
                )
                .await
            };
        }
        if op == "listProjects" {
            return db::page(
                conn,
                db::PROJECT,
                "($1::text IS NULL OR r.belongs_to=$1)",
                args![call.query.belongs_to.as_deref()],
                call.page()?,
            )
            .await;
        }
        let p = project.ok_or_else(|| invalid("project"))?;
        match op {
            "getProject" => db::get(conn, db::PROJECT, "id=$1", args![p]).await,
            "getProjectPresentation" => db::get(conn, db::PRESENTATION, "id=$1", args![p]).await,
            "getProjectPolicy" => db::get(conn, db::POLICY, "id=$1", args![p]).await,
            "getProjectOverview" => db::overview(conn, p).await,
            "listApplications" => list_project(conn, call, p, db::APPLICATION).await,
            "getApplication" => {
                get_project_resource(conn, p, call.id("application_id")?, db::APPLICATION).await
            }
            "getApplicationConfiguration" => {
                get_project_resource(conn, p, call.id("application_id")?, db::APPLICATION_CONFIG)
                    .await
            }
            "getApplicationSessionPolicy" => {
                get_project_resource(
                    conn,
                    p,
                    call.id("application_id")?,
                    db::APPLICATION_SESSION_POLICY,
                )
                .await
            }
            "listApplicationProviders" => {
                db::application_providers(conn, p, call.id("application_id")?).await
            }
            "listSigningKeys" => list_project(conn, call, p, db::SIGNING).await,
            "listProviders" => {
                let mut body = list_project(conn, call, p, db::PROVIDER).await?;
                let public_id = project_public_id(conn, p).await?;
                for provider in body["items"]
                    .as_array_mut()
                    .ok_or_else(|| internal("provider page"))?
                {
                    self.provider_uri(provider, &public_id)?;
                }
                Ok(body)
            }
            "getProvider" => {
                let mut value =
                    get_project_resource(conn, p, call.id("provider_id")?, db::PROVIDER).await?;
                self.provider_uri(&mut value, &project_public_id(conn, p).await?)?;
                Ok(value)
            }
            "listProviderApplications" => {
                let provider = call.id("provider_id")?;
                get_project_resource(conn, p, provider, db::PROVIDER).await?;
                db::provider_applications(conn, p, provider, call.page()?).await
            }
            "getProviderEgressPolicy" => db::get(conn, db::EGRESS, "id=$1", args![p]).await,
            "listServerKeys" => list_project(conn, call, p, db::SERVER_KEY).await,
            "getServerKey" => {
                db::get(
                    conn,
                    db::SERVER_KEY,
                    "project_id=$1 AND key_id=$2",
                    args![p, param(call, "key_id")?],
                )
                .await
            }
            "getEmailPolicy" => db::get(conn, db::EMAIL_POLICY, "id=$1", args![p]).await,
            "getEmailAssignment" => {
                get_project_resource(conn, p, call.id("application_id")?, db::EMAIL_ASSIGNMENT)
                    .await
            }
            "listUserSessions" => db::sessions(conn, p, call.id("user_id")?, call.page()?).await,
            "listIdentityMutationIntents" => {
                let user = call
                    .query
                    .user_id
                    .as_deref()
                    .map(Uuid::parse_str)
                    .transpose()
                    .map_err(|_| invalid("Control user identifier"))?;
                db::page(
                    conn,
                    db::INTENT,
                    "r.project_id=$1 AND ($2::uuid IS NULL OR r.user_id=$2 OR r.other_user_id=$2)",
                    args![p, user],
                    call.page()?,
                )
                .await
            }
            "getIdentityMutationIntent" => {
                get_project_resource(conn, p, call.id("intent_id")?, db::INTENT).await
            }
            _ => webhook_read(conn, call, p).await,
        }
    }

    async fn read_user_directory(
        &self,
        conn: &mut PgConnection,
        call: &Call,
        project: Uuid,
    ) -> Result<Value, AppError> {
        let (mut body, owner, paged) = match call.operation.as_str() {
            "listUsers" => (
                list_project(conn, call, project, db::USER).await?,
                EmailOwner::User,
                true,
            ),
            "lookupUserByEmail" => {
                let input: LookupUserByEmail = call.input()?;
                let row = self.email.lookup(conn, project, &input.email).await?;
                (
                    get_project_resource(conn, project, row.id, db::USER).await?,
                    EmailOwner::User,
                    false,
                )
            }
            "getUser" => (
                db::control_user(conn, project, call.id("user_id")?).await?,
                EmailOwner::User,
                false,
            ),
            "listUserIdentities" => {
                let user = call.id("user_id")?;
                let page = db::page(
                    conn,
                    db::IDENTITY,
                    "r.project_id=$1 AND r.user_id=$2",
                    args![project, user],
                    call.page()?,
                )
                .await?;
                (page, EmailOwner::Identity { user }, true)
            }
            _ => return Err(missing("user directory operation")),
        };
        let rows = if paged {
            body["items"]
                .as_array_mut()
                .ok_or_else(|| internal("Control user directory page"))?
        } else {
            std::slice::from_mut(&mut body)
        };
        self.add_verified_emails(conn, project, owner, rows).await?;
        Ok(body)
    }

    async fn add_user_mutation_email(
        &self,
        conn: &mut PgConnection,
        call: &Call,
        project: Option<Uuid>,
        body: &mut Value,
    ) -> Result<(), AppError> {
        if !matches!(call.operation.as_str(), "enableUser" | "disableUser") {
            return Ok(());
        }
        let project = project.ok_or_else(|| invalid("project"))?;
        let user = call.id("user_id")?;
        let emails = db::verified_emails(conn, project, EmailOwner::User, &[user]).await?;
        let email = emails
            .first()
            .map(|email| self.open_verified_email(project, email))
            .transpose();
        // A directory field must not veto an account status change or hide a replayed result.
        body["email"] = match email {
            Ok(email) => json!(email),
            Err(error) => {
                tracing::warn!(request_id = %call.request_id, %error, "Control mutation response email unavailable");
                Value::Null
            }
        };
        Ok(())
    }

    fn open_verified_email(
        &self,
        project: Uuid,
        email: &db::VerifiedEmail,
    ) -> Result<String, AppError> {
        let plaintext = self
            .email
            .0
            .open(
                b"identity-email",
                &[project.as_bytes(), email.identity_id.as_bytes()],
                &email.envelope,
            )
            .map_err(|cause| unavailable("Control identity email").with_cause(cause))?;
        Ok(std::str::from_utf8(&plaintext)
            .map_err(|cause| internal("Control identity email").with_cause(cause))?
            .to_owned())
    }

    async fn add_verified_emails(
        &self,
        conn: &mut PgConnection,
        project: Uuid,
        owner: EmailOwner,
        rows: &mut [Value],
    ) -> Result<(), AppError> {
        if rows.is_empty() {
            return Ok(());
        }
        let ids = rows
            .iter()
            .map(|row| resource_id(row).ok_or_else(|| internal("Control directory identifier")))
            .collect::<Result<Vec<_>, _>>()?;
        let emails = db::verified_emails(conn, project, owner, &ids)
            .await?
            .into_iter()
            .map(|email| (email.owner_id, email))
            .collect::<BTreeMap<_, _>>();
        for (row, id) in rows.iter_mut().zip(ids) {
            let email = emails
                .get(&id)
                .map(|email| self.open_verified_email(project, email))
                .transpose()?;
            row["email"] = json!(email);
        }
        Ok(())
    }

    async fn mutate(
        &self,
        conn: &mut PgConnection,
        call: &Call,
        project: Option<Uuid>,
    ) -> Result<Value, AppError> {
        let op = call.operation.as_str();
        if op.contains("SmtpConfiguration") {
            return self.smtp_mutate(conn, call, project).await;
        }
        let p = project.ok_or_else(|| invalid("project"))?;
        if op.ends_with("Project")
            || op == "updateProjectPolicy"
            || op == "updateProjectPresentation"
            || op == "updateEmailPolicy"
            || op == "updateProviderEgressPolicy"
        {
            return project_mutation(conn, call, p).await;
        }
        if op.ends_with("Application")
            || op == "updateApplicationConfiguration"
            || op == "updateApplicationSessionPolicy"
            || op == "updateEmailAssignment"
        {
            return application_mutation(conn, call, p).await;
        }
        match op {
            "revokeSigningKey" => db::revoke_signing_key(conn, p, param(call, "key_id")?).await,
            "createServerKey" | "revokeServerKey" => self.server_key_mutation(conn, call, p).await,
            "updateProvider" | "deleteProvider" | "assignProvider" | "unassignProvider" => {
                self.provider_mutation(conn, call, p).await
            }
            "enableUser" | "disableUser" | "revokeApplicationSession" | "revokeBrowserSession" => {
                user_mutation(conn, &self.email.0, call, p).await
            }
            _ => self.webhook_mutation(conn, call, p).await,
        }
    }

    async fn server_key_mutation(
        &self,
        conn: &mut PgConnection,
        call: &Call,
        p: Uuid,
    ) -> Result<Value, AppError> {
        if call.operation == "revokeServerKey" {
            return db::change(conn, db::SERVER_KEY, "UPDATE project_server_keys SET revoked_at=COALESCE(revoked_at,now()) WHERE project_id=$1 AND key_id=$2 RETURNING *",
                args![p, param(call, "key_id")?]).await;
        }
        let input: CreateServerKey = call.input()?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM project_server_keys WHERE project_id=$1 AND revoked_at IS NULL",
        )
        .bind(p)
        .fetch_one(&mut *conn)
        .await?;
        if count >= 10 {
            return Err(conflict("active server key limit"));
        }
        let key = ServerCredential::generate()?;
        let version = self.server_keys.active_version();
        let digest = key.digest(&self.server_keys, version, p)?;
        let body = db::change(conn, db::SERVER_KEY, "INSERT INTO project_server_keys(project_id,id,key_id,display_prefix,name,digest_version,credential_digest)
            VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *", args![p, Uuid::new_v4(), key.key_id.as_str(), key.prefix(), label(&input.name)?, version, digest.as_slice()]).await?;
        Ok(json!({"key": body, "credential": key.reveal()}))
    }
}

fn resource_id(body: &Value) -> Option<Uuid> {
    body.get("id")
        .or_else(|| body.get("operation_id"))
        .or_else(|| {
            ["key", "intent", "endpoint"]
                .into_iter()
                .find_map(|key| body.get(key).and_then(|v| v.get("id")))
        })
        .and_then(Value::as_str)
        .and_then(|value| Uuid::parse_str(value).ok())
}

async fn list_project(
    conn: &mut PgConnection,
    call: &Call,
    p: Uuid,
    r: db::Resource,
) -> Result<Value, AppError> {
    db::page(conn, r, "r.project_id=$1", args![p], call.page()?).await
}

async fn get_project_resource(
    conn: &mut PgConnection,
    p: Uuid,
    id: Uuid,
    r: db::Resource,
) -> Result<Value, AppError> {
    db::get(conn, r, "project_id=$1 AND id=$2", args![p, id]).await
}

async fn project_public_id(conn: &mut PgConnection, p: Uuid) -> Result<String, AppError> {
    sqlx::query_scalar("SELECT public_id FROM projects WHERE id=$1")
        .bind(p)
        .fetch_optional(conn)
        .await?
        .ok_or_else(|| missing("project"))
}

fn param<'a>(call: &'a Call, name: &str) -> Result<&'a str, AppError> {
    let value = call
        .params
        .get(name)
        .ok_or_else(|| invalid("Control identifier"))?;
    text(value, 128)?;
    Ok(value)
}

fn oidc_options(
    kind: ProviderKind,
    pkce: Option<PkceMetadataPolicy>,
    token_auth: Option<TokenEndpointAuthMethod>,
) -> Result<OidcOptions, AppError> {
    let defaults = OidcOptions::default();
    let options = OidcOptions {
        pkce: pkce.unwrap_or(defaults.pkce),
        token_auth: token_auth.unwrap_or(defaults.token_auth),
    };
    if kind != ProviderKind::Oidc && options != defaults {
        return Err(invalid(
            "OIDC options are unavailable for this provider kind",
        ));
    }
    Ok(options)
}

fn validate_tenant_key(kind: ProviderKind, value: Option<&str>) -> Result<(), AppError> {
    if let Some(key) = value {
        if kind != ProviderKind::Feishu || key.trim() != key {
            return Err(invalid("invalid expected tenant key"));
        }
        text(key, 128)?;
    }
    Ok(())
}

fn https_url(input: &str) -> Result<Url, AppError> {
    text(input, 2048)?;
    let url = Url::parse(input).map_err(|_| invalid("destination URL"))?;
    if url.scheme() != "https"
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("destination URL"));
    }
    Ok(url)
}

fn public_id(prefix: &str) -> Result<String, AppError> {
    Ok(format!(
        "{prefix}{}",
        URL_SAFE_NO_PAD.encode(random::<16>()?)
    ))
}

fn label(input: &str) -> Result<String, AppError> {
    let value = input.trim();
    text(value, 64)?;
    Ok(value.to_owned())
}

fn text(input: &str, max: usize) -> Result<(), AppError> {
    if input.is_empty() || input.len() > max || input.chars().any(char::is_control) {
        return Err(invalid("bounded Control text"));
    }
    Ok(())
}

fn revision(rev: i64) -> Result<i64, AppError> {
    if rev <= 0 {
        return Err(invalid("expected revision"));
    }
    Ok(rev)
}

fn required_change(rows: u64) -> Result<Value, AppError> {
    if rows == 0 {
        return Err(conflict("Control revision or lifecycle"));
    }
    Ok(Value::Null)
}

fn invalid(at: &'static str) -> AppError {
    AppError::new(ErrorKind::Invalid, at)
}
fn missing(at: &'static str) -> AppError {
    AppError::new(ErrorKind::NotFound, at)
}
fn conflict(at: &'static str) -> AppError {
    AppError::new(ErrorKind::Conflict, at)
}
fn unavailable(at: &'static str) -> AppError {
    AppError::new(ErrorKind::Unavailable, at)
}
fn internal(at: &'static str) -> AppError {
    AppError::new(ErrorKind::Internal, at)
}

async fn project_mutation(
    conn: &mut PgConnection,
    call: &Call,
    p: Uuid,
) -> Result<Value, AppError> {
    match call.operation.as_str() {
        "updateProject" => {
            let input: UpdateProject = call.input()?;
            if let Some(owner) = &input.belongs_to {
                text(owner, 128)?;
            }
            db::change(conn, db::PROJECT, "UPDATE projects SET name=$3,belongs_to=$4,security_revision=security_revision+1,updated_at=now()
                WHERE id=$1 AND security_revision=$2 RETURNING *", args![p,revision(input.expected_revision)?,label(&input.name)?,input.belongs_to]).await
        }
        "updateProjectPresentation" => {
            let input: ProjectPresentationUpdate = call.input()?;
            db::change(conn, db::PRESENTATION, "UPDATE projects SET accent_theme=$3,color_scheme=$4,surface_style=$5,
                 show_powered_by=$6,default_locale=$7,presentation_revision=presentation_revision+1,updated_at=now()
                 WHERE id=$1 AND presentation_revision=$2 RETURNING *",
                 args![p,revision(input.expected_revision)?,input.accent_theme.as_str(),input.color_scheme.as_str(),
                     input.surface_style.as_str(),input.show_powered_by,input.default_locale.as_str()]).await
        }
        "updateProjectPolicy" => {
            let input: ProjectPolicyUpdate = call.input()?;
            let ttl = bounded(input.access_token_ttl_seconds, 60, 3600)?;
            let application = bounded(input.application_session_ttl_seconds, 60, 31_536_000)?;
            let browser = bounded(input.browser_session_ttl_seconds, 60, 31_536_000)?;
            db::change(conn, db::POLICY, "UPDATE projects SET access_token_ttl_seconds=$3,application_session_ttl_seconds=$4,
                browser_session_ttl_seconds=$5,security_revision=security_revision+1,updated_at=now() WHERE id=$1 AND security_revision=$2 RETURNING *",
                args![p,revision(input.expected_revision)?,ttl,application,browser]).await
        }
        "updateEmailPolicy" => {
            let input: EmailPolicyUpdate = call.input()?;
            if input.enabled && !input.otp_enabled && !input.magic_link_enabled {
                return Err(invalid("email methods"));
            }
            db::change(conn, db::EMAIL_POLICY, "UPDATE projects SET email_enabled=$3,email_otp_enabled=$4,email_magic_link_enabled=$5,
                security_revision=security_revision+1,updated_at=now() WHERE id=$1 AND security_revision=$2 RETURNING *",
                args![p,revision(input.expected_revision)?,input.enabled,input.otp_enabled,input.magic_link_enabled]).await
        }
        "updateProviderEgressPolicy" => {
            let input: ProviderEgressPolicyUpdate = call.input()?;
            let origins = origins(&input.allowed_origins)?;
            strings(&input.allowed_cidrs, 64, 64)?;
            for ip in &input.allowed_cidrs {
                ip.parse::<ipnet::IpNet>()
                    .map_err(|_| invalid("allowed CIDR"))?;
            }
            let mode = if input.mode == EgressMode::AllowAll {
                "allow_all"
            } else {
                "allowlist"
            };
            db::change(conn, db::EGRESS, "UPDATE projects SET provider_egress_mode=$3,provider_egress_allowed_origins=$4,
                provider_egress_allowlist=$5::text[]::cidr[],security_revision=security_revision+1,updated_at=now()
                WHERE id=$1 AND security_revision=$2 RETURNING *", args![p,revision(input.expected_revision)?,mode,origins,input.allowed_cidrs]).await
        }
        op => {
            let next = match op {
                "enableProject" => "active",
                "disableProject" => "disabled",
                "deleteProject" => "deleting",
                _ => return Err(missing("Control operation")),
            };
            let expected = call.revision()?;
            if next == "deleting" {
                let row = db::get(conn, db::PROJECT, "id=$1", args![p]).await?;
                if row["status"] == "deleting" {
                    return Ok(row);
                }
            }
            db::change(conn, db::PROJECT, "UPDATE projects SET status=$3,security_revision=security_revision+1,updated_at=now(),
                deletion_requested_at=CASE WHEN $3='deleting' THEN now() ELSE NULL END WHERE id=$1 AND security_revision=$2 RETURNING *",
                args![p,expected,next]).await
        }
    }
}

async fn application_mutation(
    conn: &mut PgConnection,
    call: &Call,
    p: Uuid,
) -> Result<Value, AppError> {
    if call.operation == "createApplication" {
        let input: CreateApplication = call.input()?;
        let app = Uuid::new_v4();
        let (origins, redirects, fields) = app_configuration(
            &input.allowed_origins,
            input.redirect_uris,
            input.projection_fields,
        )?;
        db::execute(conn, "INSERT INTO applications(project_id,id,public_id,name,allowed_origins,redirect_uris,projection_fields)
            VALUES ($1,$2,$3,$4,$5,$6,$7)", args![p,app,public_id("owl_app_")?,label(&input.name)?,origins,redirects,fields]).await?;
        db::execute(conn, "INSERT INTO application_publishable_keys(project_id,application_id,public_key) VALUES ($1,$2,$3)",
            args![p,app,public_id("owl_pk_")?]).await?;
        return get_project_resource(conn, p, app, db::APPLICATION).await;
    }
    let a = call.id("application_id")?;
    match call.operation.as_str() {
        "updateApplication" => {
            let i: UpdateApplication = call.input()?;
            db::change(conn, db::APPLICATION, "UPDATE applications SET name=$4,security_revision=security_revision+1,updated_at=now()
                WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *", args![p,a,revision(i.expected_revision)?,label(&i.name)?]).await
        }
        "deleteApplication" => required_change(db::execute(conn, "DELETE FROM applications WHERE project_id=$1 AND id=$2 AND security_revision=$3", args![p,a,call.revision()?]).await?),
        "disableApplication" => db::change(conn, db::APPLICATION, "UPDATE applications SET status='disabled',security_revision=security_revision+1,updated_at=now()
            WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *", args![p,a,call.revision()?]).await,
        "updateApplicationConfiguration" => {
            let i: ApplicationConfigurationUpdate = call.input()?;
            let (origins, redirects, fields) = app_configuration(&i.allowed_origins, i.redirect_uris, i.projection_fields)?;
            db::change(conn, db::APPLICATION_CONFIG, "UPDATE applications SET allowed_origins=$4,redirect_uris=$5,projection_fields=$6,security_revision=security_revision+1,updated_at=now()
                WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *", args![p,a,revision(i.expected_revision)?,origins,redirects,fields]).await
        }
        "updateApplicationSessionPolicy" => {
            let i: ApplicationSessionPolicyUpdate = call.input()?;
            let seconds = |value: Option<u32>| value.map(|value| bounded(value, 60, 31_536_000)).transpose();
            let idle = seconds(i.idle_window_seconds)?;
            let absolute = seconds(i.absolute_lifetime_seconds)?;
            if (idle.is_none() && (absolute.is_some() || i.unbounded))
                || absolute.is_some_and(|limit| i.unbounded || idle.is_some_and(|idle| limit < idle))
            {
                return Err(invalid("Application session lifetime"));
            }
            db::change(conn, db::APPLICATION_SESSION_POLICY, "UPDATE applications SET
                session_policy_revision=CASE WHEN (session_idle_seconds,session_max_seconds,session_unbounded)
                    IS DISTINCT FROM ($4::integer,$5::integer,$6::boolean) THEN session_policy_revision+1 ELSE session_policy_revision END,
                session_idle_seconds=$4,session_max_seconds=$5,session_unbounded=$6,updated_at=now()
                WHERE project_id=$1 AND id=$2 AND session_policy_revision=$3 RETURNING *",
                args![p,a,revision(i.expected_revision)?,idle,absolute,i.unbounded]).await
        }
        "updateEmailAssignment" => {
            let i: EmailAssignmentUpdate = call.input()?;
            db::change(conn, db::EMAIL_ASSIGNMENT, "UPDATE applications SET email_enabled=$4,security_revision=security_revision+1,updated_at=now()
                WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *", args![p,a,revision(i.expected_revision)?,i.enabled]).await
        }
        _ => Err(missing("application operation")),
    }
}

fn bounded(value: u32, min: u32, max: u32) -> Result<i32, AppError> {
    if !(min..=max).contains(&value) {
        return Err(invalid("Control duration"));
    }
    i32::try_from(value).map_err(|_| invalid("Control duration"))
}

fn strings(values: &[String], max_count: usize, max_len: usize) -> Result<(), AppError> {
    if values.len() > max_count {
        return Err(invalid("Control list length"));
    }
    for value in values {
        text(value, max_len)?;
    }
    Ok(())
}

fn origins(input: &[String]) -> Result<Vec<String>, AppError> {
    strings(input, 64, 512)?;
    input
        .iter()
        .map(|item| {
            let url = Url::parse(item).map_err(|_| invalid("origin"))?;
            let is_loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if !(url.scheme() == "https" || url.scheme() == "http" && is_loopback)
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.host().is_none()
            {
                return Err(invalid("origin"));
            }
            Ok(url.origin().ascii_serialization())
        })
        .collect()
}

type AppConfiguration = (Vec<String>, Vec<String>, Vec<String>);

fn app_configuration(
    input: &[String],
    redirects: Vec<String>,
    fields: Vec<String>,
) -> Result<AppConfiguration, AppError> {
    let allowed = origins(input)?;
    strings(&redirects, 64, 2048)?;
    for uri in &redirects {
        let url = Url::parse(uri).map_err(|_| invalid("redirect URI"))?;
        let is_loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || url.scheme() == "http" && is_loopback)
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.host().is_none()
        {
            return Err(invalid("redirect URI"));
        }
    }
    strings(&fields, 8, 64)?;
    if fields.iter().any(|field| {
        !matches!(
            field.as_str(),
            "display_name" | "picture_url" | "locale" | "verified_email"
        )
    }) {
        return Err(invalid("projection field"));
    }
    Ok((allowed, redirects, fields))
}

const PROVIDER_SECRET: &str = "provider-configuration";
const SMTP_SECRET: &str = "smtp-configuration";
const WEBHOOK_SECRET: &str = "webhook-endpoint";

struct Owner<'a> {
    project: Option<Uuid>,
    material: Uuid,
    kind: &'static str,
    purpose: &'static str,
    id: &'a str,
    generation: i64,
}

struct Sealed {
    bytes: Vec<u8>,
    provider: ProviderId,
    format: ProviderFormatVersion,
}

struct PreparedSigning {
    id: Uuid,
    provider: ProviderId,
    format: ProviderFormatVersion,
    delay: i32,
    key: Option<ProvisionedSigningKey>,
}

struct WebhookMaterial {
    reveal: Zeroizing<String>,
    secret: Sealed,
}

struct PreparedSmtp {
    id: Uuid,
    input: SmtpConfigUpdate,
    tls: &'static str,
    port: i32,
    expected: Option<i64>,
    secret: Option<Sealed>,
}

enum Prepared {
    None,
    CreateProject {
        id: Uuid,
        public_id: String,
        input: CreateProject,
        signing: PreparedSigning,
    },
    RotateSigning(PreparedSigning),
    CreateProvider {
        id: Uuid,
        input: CreateProvider,
        secret: Sealed,
    },
    ReplaceProvider {
        id: Uuid,
        client_id: String,
        expected: i64,
        generation: i64,
        secret: Sealed,
    },
    Smtp(PreparedSmtp),
    CreateWebhook {
        application: Uuid,
        id: Uuid,
        input: CreateWebhookEndpoint,
        material: WebhookMaterial,
    },
    RotateWebhook {
        application: Uuid,
        id: Uuid,
        expected: i64,
        prior_generation: i64,
        overlap: i32,
        material: WebhookMaterial,
    },
}

impl Owner<'_> {
    fn secret(
        project: Option<Uuid>,
        id: Uuid,
        kind: &'static str,
        purpose: &'static str,
        generation: i64,
    ) -> Self {
        Self {
            project,
            material: id,
            kind,
            purpose,
            id: "",
            generation,
        }
    }

    fn context(
        self,
        deployment_id: DeploymentId,
        provider_id: ProviderId,
        format: ProviderFormatVersion,
    ) -> Result<ProtectionContext, AppError> {
        let bad = |_| internal("custody context");
        let scope = self
            .project
            .map(|p| ProjectId::new(p.to_string()).map(Scope::Project))
            .transpose()
            .map_err(bad)?
            .unwrap_or(Scope::Deployment);
        let material = self.material.to_string();
        let id = if self.id.is_empty() {
            material.as_str()
        } else {
            self.id
        };
        ProtectionContext::new(ProtectionContextParts {
            version: ContextVersion::V1,
            deployment_id,
            scope,
            material_id: MaterialId::new(&material).map_err(bad)?,
            material_kind: if self.kind == "project-signing-key" {
                MaterialKind::SigningKey
            } else {
                MaterialKind::ConfigurationSecret
            },
            owner_kind: OwnerKind::new(self.kind).map_err(bad)?,
            owner_id: OwnerId::new(id).map_err(bad)?,
            generation: u64::try_from(self.generation)
                .map_err(|_| internal("custody generation"))?,
            field_purpose: FieldPurpose::new(self.purpose).map_err(bad)?,
            provider_id,
            provider_format_version: format,
        })
        .map_err(bad)
    }
}

impl ControlService {
    #[expect(
        clippy::too_many_lines,
        reason = "one preparation phase for every provider-backed write"
    )]
    async fn prepare(&self, call: &Call, project: Option<Uuid>) -> Result<Prepared, AppError> {
        let project_id = || project.ok_or_else(|| invalid("project"));
        match call.operation.as_str() {
            "createProject" => {
                let mut input: CreateProject = call.input()?;
                input.name = label(&input.name)?;
                if let Some(owner) = &input.belongs_to {
                    text(owner, 128)?;
                }
                let id = Uuid::new_v4();
                let public_id = public_id("owl_prj_")?;
                let signing = self.prepare_signing(id, 0).await?;
                Ok(Prepared::CreateProject {
                    id,
                    public_id,
                    input,
                    signing,
                })
            }
            "rotateSigningKey" => {
                let input: RotateSigningKey = call.input()?;
                Ok(Prepared::RotateSigning(
                    self.prepare_signing(
                        project_id()?,
                        input.activation_delay_seconds.unwrap_or(0),
                    )
                    .await?,
                ))
            }
            "createProvider" => {
                let p = project_id()?;
                let mut input: CreateProvider = call.input()?;
                text(&input.key, 64)?;
                if !input
                    .key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(invalid("provider key"));
                }
                let issuer = https_url(&input.issuer)?;
                if input.kind == ProviderKind::Oidc && issuer.query().is_some() {
                    return Err(invalid("invalid OIDC issuer"));
                }
                if input.kind == ProviderKind::Feishu {
                    input.issuer = Region::from_issuer(&input.issuer)
                        .ok_or_else(|| invalid("unsupported Feishu or Lark issuer"))?
                        .issuer()
                        .into();
                }
                validate_tenant_key(input.kind, input.expected_tenant_key.as_deref())?;
                oidc_options(
                    input.kind,
                    input.pkce_metadata_policy,
                    input.token_endpoint_auth_method,
                )?;
                text(&input.client_id, 512)?;
                strings(&input.scopes, 32, 128)?;
                input.display_name = label(&input.display_name)?;
                let id = Uuid::new_v4();
                let secret = self
                    .seal(
                        Owner::secret(Some(p), id, PROVIDER_SECRET, "client-secret", 1),
                        std::mem::take(&mut input.client_secret),
                    )
                    .await?;
                Ok(Prepared::CreateProvider { id, input, secret })
            }
            "replaceProviderSecret" => {
                let p = project_id()?;
                let id = call.id("provider_id")?;
                let input: ReplaceProviderSecret = call.input()?;
                text(&input.client_id, 512)?;
                let expected = revision(input.expected_revision)?;
                let generation = expected
                    .checked_add(1)
                    .ok_or_else(|| invalid("provider revision"))?;
                let secret = self
                    .seal(
                        Owner::secret(Some(p), id, PROVIDER_SECRET, "client-secret", generation),
                        input.client_secret,
                    )
                    .await?;
                Ok(Prepared::ReplaceProvider {
                    id,
                    client_id: input.client_id,
                    expected,
                    generation,
                    secret,
                })
            }
            "createProjectSmtpConfiguration"
            | "updateProjectSmtpConfiguration"
            | "createDeploymentSmtpConfiguration"
            | "updateDeploymentSmtpConfiguration" => {
                let mut input: SmtpConfigUpdate = call.input()?;
                let (tls, port) = smtp_values(&input)?;
                input.name = label(&input.name)?;
                let create = call.operation.starts_with("create");
                let id = if create {
                    Uuid::new_v4()
                } else {
                    call.id("config_id")?
                };
                let expected = input.expected_revision.map(revision).transpose()?;
                if create == expected.is_some() {
                    return Err(invalid("SMTP revision"));
                }
                if (create && input.username.is_some() && input.password.is_none())
                    || (input.password.is_some() && input.username.is_none())
                {
                    return Err(invalid("SMTP credentials"));
                }
                let secret = if let Some(password) = input.password.take() {
                    let generation = expected
                        .unwrap_or(0)
                        .checked_add(1)
                        .ok_or_else(|| invalid("SMTP revision"))?;
                    Some(
                        self.seal(
                            Owner::secret(project, id, SMTP_SECRET, "smtp-password", generation),
                            password,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                Ok(Prepared::Smtp(PreparedSmtp {
                    id,
                    input,
                    tls,
                    port,
                    expected,
                    secret,
                }))
            }
            "createWebhookEndpoint" => {
                let p = project_id()?;
                let application = call.id("application_id")?;
                let input: CreateWebhookEndpoint = call.input()?;
                webhook_settings(&input.url, &input.event_types)?;
                let id = Uuid::new_v4();
                let material = self.webhook_material(p, id, 1).await?;
                Ok(Prepared::CreateWebhook {
                    application,
                    id,
                    input,
                    material,
                })
            }
            "rotateWebhookSecret" => {
                let p = project_id()?;
                let application = call.id("application_id")?;
                let id = call.id("endpoint_id")?;
                let input: RotateWebhookSecret = call.input()?;
                let expected = revision(input.expected_revision)?;
                let overlap = bounded(input.overlap_seconds, 0, 86_400)?;
                let prior_generation: i64 = sqlx::query_scalar("SELECT secret_generation FROM webhook_endpoints
                    WHERE project_id=$1 AND application_id=$2 AND id=$3 AND security_revision=$4 AND secret_envelope IS NOT NULL
                    AND (previous_secret_expires_at IS NULL OR previous_secret_expires_at<=now())")
                    .bind(p).bind(application).bind(id).bind(expected).fetch_optional(&self.pool).await?
                    .ok_or_else(|| conflict("webhook revision or overlap"))?;
                let generation = prior_generation
                    .checked_add(1)
                    .ok_or_else(|| internal("webhook generation"))?;
                let material = self.webhook_material(p, id, generation).await?;
                Ok(Prepared::RotateWebhook {
                    application,
                    id,
                    expected,
                    prior_generation,
                    overlap,
                    material,
                })
            }
            _ => Ok(Prepared::None),
        }
    }

    async fn persist_prepared(
        &self,
        conn: &mut PgConnection,
        project: Option<Uuid>,
        prepared: Prepared,
    ) -> Result<Value, AppError> {
        let p = || project.ok_or_else(|| invalid("project"));
        match prepared {
            Prepared::CreateProject {
                id,
                public_id,
                input,
                signing,
            } => {
                let created = db::change(conn, db::PROJECT,
                    "INSERT INTO projects(id,public_id,name,belongs_to) VALUES ($1,$2,$3,$4) RETURNING *",
                    args![id,public_id,input.name,input.belongs_to]).await?;
                self.persist_signing(conn, id, signing).await?;
                Ok(created)
            }
            Prepared::RotateSigning(signing) => self.persist_signing(conn, p()?, signing).await,
            Prepared::CreateProvider { id, input, secret } => {
                let p = p()?;
                let kind = match input.kind {
                    ProviderKind::Oidc => "oidc",
                    ProviderKind::Github => "github",
                    ProviderKind::Feishu => "feishu",
                };
                let options = oidc_options(
                    input.kind,
                    input.pkce_metadata_policy,
                    input.token_endpoint_auth_method,
                )?;
                let mut value = db::change(conn, db::PROVIDER, "INSERT INTO provider_configurations(project_id,id,provider_key,kind,display_name,issuer,client_id,scopes,secret_envelope,secret_provider_id,secret_format_version,pkce_metadata_policy,token_endpoint_auth_method,expected_tenant_key)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *", args![p,id,input.key,kind,input.display_name,input.issuer,input.client_id,input.scopes,secret.bytes,secret.provider.as_str(),i32::from(secret.format.get()),OidcOptions::pkce_name(options.pkce),OidcOptions::auth_name(options.token_auth),input.expected_tenant_key]).await?;
                self.provider_uri(&mut value, &project_public_id(conn, p).await?)?;
                Ok(value)
            }
            Prepared::ReplaceProvider {
                id,
                client_id,
                expected,
                generation,
                secret,
            } => {
                let p = p()?;
                let mut value = db::change(conn, db::PROVIDER, "UPDATE provider_configurations SET client_id=$4,secret_envelope=$5,secret_provider_id=$6,secret_format_version=$7,
                    secret_generation=$8,security_revision=security_revision+1,updated_at=now()
                    WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *", args![p,id,expected,client_id,secret.bytes,secret.provider.as_str(),i32::from(secret.format.get()),generation]).await?;
                self.provider_uri(&mut value, &project_public_id(conn, p).await?)?;
                Ok(value)
            }
            Prepared::Smtp(smtp) => persist_smtp(conn, project, smtp).await,
            Prepared::CreateWebhook {
                application,
                id,
                input,
                material,
            } => {
                let WebhookMaterial { reveal, secret } = material;
                let endpoint = db::change(conn,db::ENDPOINT,"INSERT INTO webhook_endpoints(project_id,application_id,id,url,event_types,secret_envelope,secret_provider_id,secret_format_version)
                    VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *",args![p()?,application,id,input.url,input.event_types,secret.bytes,secret.provider.as_str(),i32::from(secret.format.get())]).await?;
                Ok(json!({"endpoint":endpoint,"secret":reveal.as_str()}))
            }
            Prepared::RotateWebhook {
                application,
                id,
                expected,
                prior_generation,
                overlap,
                material,
            } => {
                let WebhookMaterial { reveal, secret } = material;
                let endpoint=db::change(conn,db::ENDPOINT,"UPDATE webhook_endpoints SET previous_secret_envelope=CASE WHEN $6::int>0 THEN secret_envelope END,
                    previous_secret_provider_id=CASE WHEN $6::int>0 THEN secret_provider_id END,
                    previous_secret_format_version=CASE WHEN $6::int>0 THEN secret_format_version END,
                    previous_secret_expires_at=CASE WHEN $6::int>0 THEN now()+make_interval(secs=>$6::int) END,
                    secret_envelope=$5,secret_provider_id=$7,secret_format_version=$8,secret_generation=secret_generation+1,security_revision=security_revision+1,updated_at=now()
                    WHERE project_id=$1 AND application_id=$2 AND id=$3 AND security_revision=$4 AND secret_envelope IS NOT NULL
                      AND secret_generation=$9 AND (previous_secret_expires_at IS NULL OR previous_secret_expires_at<=now()) RETURNING *",
                    args![p()?,application,id,expected,secret.bytes,overlap,secret.provider.as_str(),i32::from(secret.format.get()),prior_generation]).await?;
                Ok(json!({"endpoint":endpoint,"secret":reveal.as_str()}))
            }
            Prepared::None => Err(internal("missing prepared Control mutation")),
        }
    }
}

impl ControlService {
    async fn seal(&self, owner: Owner<'_>, secret: String) -> Result<Sealed, AppError> {
        let (active, sealer) = self
            .registrations
            .active_secret()
            .map_err(|e| unavailable("secret provider").with_cause(e))?;
        let provider = active.provider_id().clone();
        let format = active.format_version();
        let context = owner.context(self.deployment_id.clone(), provider.clone(), format)?;
        let plaintext = SecretPlaintext::from_zeroizing(Zeroizing::new(secret.into_bytes()))
            .map_err(|_| invalid("configuration secret"))?;
        if plaintext.is_empty() {
            return Err(invalid("configuration secret"));
        }
        let result = sealer
            .seal(SealSecretRequest { context, plaintext })
            .await
            .map_err(|e| unavailable("seal configuration").with_cause(e))?;
        Ok(Sealed {
            bytes: result.envelope.expose(<[u8]>::to_vec),
            provider,
            format,
        })
    }

    async fn prepare_signing(&self, p: Uuid, delay: u32) -> Result<PreparedSigning, AppError> {
        let delay = bounded(delay, 0, 2_592_000)?;
        let (active, provisioner) = self
            .registrations
            .active_signing()
            .map_err(|cause| unavailable("signing provider").with_cause(cause))?;
        let provider = active.provider_id().clone();
        let format = active.format_version();
        let id = Uuid::new_v4();
        let key = if provisioner.provisioning_semantics()
            == SigningProvisioningSemantics::StableOperation
        {
            None
        } else {
            let kid = id.to_string();
            let context = Owner {
                project: Some(p),
                material: id,
                kind: "project-signing-key",
                purpose: "signing-key",
                id: &kid,
                generation: 1,
            }
            .context(self.deployment_id.clone(), provider.clone(), format)?;
            let request = ProvisionSigningKeyRequest {
                context,
                algorithm: SigningAlgorithm::Ed25519,
                operation_id: OperationId::new(kid)
                    .map_err(|_| internal("signing operation ID"))?,
            };
            Some(
                provisioner
                    .provision(request)
                    .await
                    .map_err(|cause| unavailable("provision signing key").with_cause(cause))?,
            )
        };
        Ok(PreparedSigning {
            id,
            provider,
            format,
            delay,
            key,
        })
    }

    async fn persist_signing(
        &self,
        conn: &mut PgConnection,
        p: Uuid,
        prepared: PreparedSigning,
    ) -> Result<Value, AppError> {
        let PreparedSigning {
            id,
            provider,
            format,
            delay,
            key,
        } = prepared;
        let format = i32::from(format.get());
        let Some(key) = key else {
            let fingerprint = self
                .server_keys
                .digest(
                    self.server_keys.active_version(),
                    b"signing-operation",
                    &[p.as_bytes(), id.as_bytes(), provider.as_str().as_bytes()],
                    &delay.to_be_bytes(),
                )
                .map_err(|_| unavailable("signing operation fingerprint"))?;
            db::execute(conn, "INSERT INTO signing_key_operations(project_id,id,provider_id,provider_format_version,request_fingerprint,status,next_attempt_at)
                VALUES ($1,$2,$3,$4,$5,'pending',now()+make_interval(secs=>$6::int))", args![p,id,provider.as_str(),format,fingerprint.as_slice(),delay]).await?;
            return Ok(json!({"key": null, "operation_id": id.to_string()}));
        };
        if delay == 0 {
            db::execute(conn, "UPDATE project_signing_keys SET status='verify_only',verify_until=now()+interval '3660 seconds'
                WHERE project_id=$1 AND status='active'", args![p]).await?;
        }
        let status = if delay == 0 { "active" } else { "pending" };
        let value = db::change(conn, db::SIGNING, "INSERT INTO project_signing_keys(project_id,id,key_id,provider_id,provider_format_version,signing_handle,public_key,status,activates_at)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now()+make_interval(secs=>$9::int)) RETURNING *", args![p,id,id.to_string(),provider.as_str(),format,
                key.handle.expose(<[u8]>::to_vec),key.public_key.as_bytes(),status,delay]).await?;
        Ok(json!({"key": value, "operation_id": null}))
    }

    fn provider_uri(&self, value: &mut Value, project: &str) -> Result<(), AppError> {
        let key = value["key"]
            .as_str()
            .ok_or_else(|| internal("provider key"))?;
        let target = format!(
            "{}/projects/{project}/auth/callback/{key}",
            self.auth_url.as_str().trim_end_matches('/')
        );
        value["callback_uri"] = Value::String(target);
        if value["expected_tenant_key"].is_null()
            && let Some(record) = value.as_object_mut()
        {
            record.remove("expected_tenant_key");
        }
        let issuer = value["issuer"]
            .as_str()
            .ok_or_else(|| internal("provider issuer"))?;
        let kind = value["kind"]
            .as_str()
            .ok_or_else(|| internal("provider kind"))?;
        if let Some(brand) = super::auth::provider_brand(super::auth::provider_kind(kind)?, issuer)
        {
            value["brand"] = Value::String(brand);
        }
        Ok(())
    }

    async fn provider_mutation(
        &self,
        c: &mut PgConnection,
        call: &Call,
        p: Uuid,
    ) -> Result<Value, AppError> {
        let op = call.operation.as_str();
        let d = call.id("provider_id")?;
        let mut value = match op {
            "updateProvider" => {
                let i: UpdateProvider = call.input()?;
                strings(&i.scopes, 32, 128)?;
                let expected = revision(i.expected_revision)?;
                if i.pkce_metadata_policy.is_some() || i.token_endpoint_auth_method.is_some() || i.expected_tenant_key.is_some() {
                    let provider = get_project_resource(c, p, d, db::PROVIDER).await?;
                    let kind = provider["kind"].as_str().ok_or_else(|| internal("provider kind"))?;
                    let kind = super::auth::provider_kind(kind)?;
                    oidc_options(kind, i.pkce_metadata_policy, i.token_endpoint_auth_method)?;
                    validate_tenant_key(kind, i.expected_tenant_key.as_ref().and_then(|value| value.as_deref()))?;
                }
                db::change(c, db::PROVIDER, "UPDATE provider_configurations SET display_name=$4,scopes=$5,
                    pkce_metadata_policy=COALESCE($6,pkce_metadata_policy),token_endpoint_auth_method=COALESCE($7,token_endpoint_auth_method),
                    expected_tenant_key=CASE WHEN $8 THEN $9 ELSE expected_tenant_key END,
                    security_revision=security_revision+1,updated_at=now()
                    WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *", args![p,d,expected,label(&i.display_name)?,i.scopes,i.pkce_metadata_policy.map(OidcOptions::pkce_name),i.token_endpoint_auth_method.map(OidcOptions::auth_name),i.expected_tenant_key.is_some(),i.expected_tenant_key.flatten()]).await?
            }
            "deleteProvider" => return required_change(db::execute(c,"DELETE FROM provider_configurations WHERE project_id=$1 AND id=$2 AND security_revision=$3",args![p,d,call.revision()?]).await?),
            "assignProvider" | "unassignProvider" => {
                let a = call.id("application_id")?;
                get_project_resource(c, p, a, db::APPLICATION_CONFIG).await?;
                get_project_resource(c, p, d, db::PROVIDER).await?;
                let assign = op == "assignProvider";
                let sql = if assign { "INSERT INTO application_provider_assignments(project_id,application_id,provider_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING" }
                    else { "DELETE FROM application_provider_assignments WHERE project_id=$1 AND application_id=$2 AND provider_id=$3" };
                if db::execute(c,sql,args![p,a,d]).await? != 0 {
                    db::execute(c,"UPDATE applications SET security_revision=security_revision+1,updated_at=now() WHERE project_id=$1 AND id=$2",args![p,a]).await?;
                }
                return Ok(if assign { json!({"application_id":a.to_string(),"provider_id":d.to_string()}) } else { Value::Null });
            }
            _ => return Err(missing("provider operation")),
        };
        self.provider_uri(&mut value, &project_public_id(c, p).await?)?;
        Ok(value)
    }
}

async fn egress(conn: &mut PgConnection, p: Option<Uuid>) -> Result<EgressPolicy, AppError> {
    let Some(p) = p else {
        return Ok(EgressPolicy::default());
    };
    let data: ProviderEgressPolicy =
        serde_json::from_value(db::get(conn, db::EGRESS, "id=$1", args![p]).await?)
            .map_err(|_| internal("stored egress policy"))?;
    let ip_allowlist = data
        .allowed_cidrs
        .iter()
        .map(|s| s.parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| internal("stored CIDR"))?;
    Ok(EgressPolicy {
        origins: (data.mode == EgressMode::Allowlist).then_some(data.allowed_origins),
        ip_allowlist,
    })
}

async fn user_mutation(
    conn: &mut PgConnection,
    keys: &VersionedKeyRing,
    call: &Call,
    p: Uuid,
) -> Result<Value, AppError> {
    let u = call.id("user_id")?;
    match call.operation.as_str() {
        "revokeApplicationSession" | "revokeBrowserSession" => {
            db::revoke_session(
                conn,
                p,
                u,
                call.id("session_id")?,
                call.operation == "revokeBrowserSession",
            )
            .await
        }
        "enableUser" | "disableUser" => {
            let status = if call.operation == "enableUser" {
                "active"
            } else {
                "disabled"
            };
            let user = db::change(conn, db::USER, "UPDATE project_users SET status=$4,security_revision=security_revision+1,user_revision=user_revision+1,updated_at=now()
                WHERE project_id=$1 AND id=$2 AND security_revision=$3 RETURNING *",args![p,u,call.revision()?,status]).await?;
            if status == "active" {
                projections::sync_existing(conn, keys, p, u, projections::Sync::Reenabled).await?;
            } else {
                projections::emit_disabled(conn, keys, p, u).await?;
            }
            Ok(user)
        }
        _ => Err(missing("user operation")),
    }
}

fn smtp_values(input: &SmtpConfigUpdate) -> Result<(&'static str, i32), AppError> {
    text(&input.host, 253)?;
    if !input
        .host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || input.port == 0
    {
        return Err(invalid("SMTP endpoint"));
    }
    canonical_email(&input.sender_address)?;
    if let Some(username) = &input.username {
        text(username, 512)?;
    }
    Ok((
        if input.tls_mode == SmtpTlsMode::ImplicitTls {
            "implicit_tls"
        } else {
            "starttls"
        },
        i32::from(input.port),
    ))
}

async fn persist_smtp(
    conn: &mut PgConnection,
    project: Option<Uuid>,
    smtp: PreparedSmtp,
) -> Result<Value, AppError> {
    let PreparedSmtp {
        id,
        input,
        tls,
        port,
        expected,
        secret,
    } = smtp;
    let provider = secret.as_ref().map(|s| s.provider.as_str().to_owned());
    let format = secret.as_ref().map(|s| i32::from(s.format.get()));
    let material = secret.map(|s| s.bytes);
    if let Some(expected) = expected {
        return db::change(conn,db::SMTP,"UPDATE smtp_configurations SET name=$4,host=$5,port=$6,tls_mode=$7,sender_address=$8,username=$9,
            secret_provider_id=CASE WHEN $9::text IS NULL THEN NULL ELSE COALESCE($10,secret_provider_id) END,
            secret_format_version=CASE WHEN $9::text IS NULL THEN NULL ELSE COALESCE($11,secret_format_version) END,
            secret_envelope=CASE WHEN $9::text IS NULL THEN NULL ELSE COALESCE($12,secret_envelope) END,
            secret_generation=CASE WHEN $12::bytea IS NOT NULL THEN security_revision+1 ELSE secret_generation END,
            security_revision=security_revision+1,last_test_status=NULL,last_test_at=NULL,status='draft',updated_at=now()
            WHERE project_id IS NOT DISTINCT FROM $1 AND id=$2 AND security_revision=$3 AND status<>'compromised'
              AND ($9::text IS NULL OR $12::bytea IS NOT NULL OR (username=$9 AND secret_envelope IS NOT NULL)) RETURNING *",
            args![project,id,expected,input.name,input.host,port,tls,input.sender_address,input.username,provider,format,material]).await;
    }
    db::change(conn,db::SMTP,"INSERT INTO smtp_configurations(project_id,id,name,host,port,tls_mode,sender_address,username,secret_provider_id,secret_format_version,secret_envelope)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *", args![project,id,input.name,input.host,port,tls,input.sender_address,input.username,provider,format,material]).await
}

impl ControlService {
    async fn smtp_mutate(
        &self,
        conn: &mut PgConnection,
        call: &Call,
        p: Option<Uuid>,
    ) -> Result<Value, AppError> {
        let op = call.operation.as_str();
        let id = call.id("config_id")?;
        let expected = call.revision()?;
        if op.starts_with("delete") {
            return required_change(db::execute(conn,"DELETE FROM smtp_configurations WHERE project_id IS NOT DISTINCT FROM $1 AND id=$2 AND security_revision=$3 AND status<>'active'",args![p,id,expected]).await?);
        }
        if op.starts_with("activate") {
            // Serialize slot replacement, including the deployment-default (NULL) slot.
            if p.is_none() {
                db::execute(
                    conn,
                    "SELECT pg_advisory_xact_lock(64391520427110715)",
                    args![],
                )
                .await?;
            }
            db::execute(conn,"UPDATE smtp_configurations SET status='disabled',security_revision=security_revision+1,last_test_status=NULL,last_test_at=NULL,updated_at=now()
                WHERE project_id IS NOT DISTINCT FROM $1 AND id<>$2 AND status='active'",args![p,id]).await?;
            return db::change(conn,db::SMTP,"UPDATE smtp_configurations SET status='active',updated_at=now()
                WHERE project_id IS NOT DISTINCT FROM $1 AND id=$2 AND security_revision=$3 AND last_test_status='succeeded' AND status IN ('draft','disabled','active') RETURNING *",args![p,id,expected]).await;
        }
        db::change(conn,db::SMTP,"UPDATE smtp_configurations SET status='disabled',security_revision=security_revision+1,
            last_test_at=NULL,last_test_status=NULL,updated_at=now() WHERE project_id IS NOT DISTINCT FROM $1 AND id=$2 AND security_revision=$3 AND status<>'compromised' RETURNING *",args![p,id,expected]).await
    }

    async fn smtp_test(&self, call: &Call, p: Option<Uuid>) -> Result<Value, AppError> {
        let input: TestSmtpConfiguration = call.input()?;
        let recipient = canonical_email(&input.recipient)?;
        let expected = revision(input.expected_revision)?;
        let id = call.id("config_id")?;
        let (data, policy, material) = {
            let mut conn = self.pool.acquire().await?;
            let raw = db::get(
                &mut conn,
                db::SMTP,
                "project_id IS NOT DISTINCT FROM $1 AND id=$2",
                args![p, id],
            )
            .await?;
            let data: SmtpConfiguration =
                serde_json::from_value(raw).map_err(|_| internal("SMTP row"))?;
            if data.revision != expected || data.status == SmtpStatus::Compromised {
                return Err(conflict("SMTP test revision"));
            }
            let material: Option<(Vec<u8>,String,i32,i64)> = sqlx::query_as("SELECT secret_envelope,secret_provider_id,secret_format_version,secret_generation FROM smtp_configurations
                WHERE project_id IS NOT DISTINCT FROM $1 AND id=$2 AND security_revision=$3 AND secret_envelope IS NOT NULL")
                .bind(p).bind(id).bind(expected).fetch_optional(&mut *conn).await?;
            (data, egress(&mut conn, p).await?, material)
        };
        let credentials = match (data.username, material) {
            (None, None) => None,
            (Some(name), Some((bytes, provider, format, generation))) => {
                let provider =
                    ProviderId::new(provider).map_err(|_| internal("SMTP secret provider ID"))?;
                let opener = self
                    .registrations
                    .secret_openers()
                    .get(&provider)
                    .ok_or_else(|| unavailable("SMTP secret provider"))?;
                let format = ProviderFormatVersion::new(
                    u16::try_from(format).map_err(|_| internal("SMTP secret format"))?,
                )
                .map_err(|_| internal("SMTP secret format"))?;
                let context = Owner::secret(p, id, SMTP_SECRET, "smtp-password", generation)
                    .context(self.deployment_id.clone(), provider, format)?;
                let envelope = OpaqueEnvelope::new(bytes).map_err(|_| internal("SMTP envelope"))?;
                let secret = opener
                    .open(OpenSecretRequest { context, envelope })
                    .await
                    .map_err(|e| unavailable("open SMTP password").with_cause(e))?
                    .into_zeroizing();
                Some((
                    name,
                    Zeroizing::new(
                        std::str::from_utf8(&secret)
                            .map_err(|_| internal("SMTP password encoding"))?
                            .to_owned(),
                    ),
                ))
            }
            _ => return Err(conflict("SMTP configuration changed")),
        };
        let message = lettre::Message::builder()
            .from(
                data.sender_address
                    .parse()
                    .map_err(|_| invalid("SMTP sender"))?,
            )
            .to(recipient.parse().map_err(|_| invalid("SMTP recipient"))?)
            .subject("OwlAuth SMTP verification")
            .body("This message confirms receipt of an OwlAuth SMTP test.".to_owned())
            .map_err(|_| invalid("SMTP message"))?;
        let target = SmtpTarget {
            hostname: data.host,
            port: data.port,
            implicit_tls: data.tls_mode == SmtpTlsMode::ImplicitTls,
            envelope_from: data.sender_address,
            recipient,
            credentials,
        };
        let result = self.mail.send(target, message, &policy).await;
        if let Err(error) = &result {
            error.log();
        }
        let status = if matches!(result, Ok(MailOutcome::Sent)) {
            "succeeded"
        } else {
            "failed"
        };
        let mut tx = self.pool.begin().await?;
        if let Some(p) = p {
            db::lock_project(&mut tx, p, false).await?;
        }
        let body = db::change(&mut tx,db::SMTP,"UPDATE smtp_configurations SET last_test_status=$4,last_test_at=now(),updated_at=now()
            WHERE project_id IS NOT DISTINCT FROM $1 AND id=$2 AND security_revision=$3 AND status<>'compromised' RETURNING *",args![p,id,expected,status]).await?;
        audit::record(&mut tx, p, &call.operation, Some(id), call.request_id).await?;
        tx.commit().await?;
        Ok(body)
    }
}

async fn webhook_read(c: &mut PgConnection, call: &Call, p: Uuid) -> Result<Value, AppError> {
    let a = call.id("application_id")?;
    match call.operation.as_str() {
        "listWebhookEndpoints" => {
            db::page(
                c,
                db::ENDPOINT,
                "r.project_id=$1 AND r.application_id=$2",
                args![p, a],
                call.page()?,
            )
            .await
        }
        "getWebhookEndpoint" => {
            db::get(
                c,
                db::ENDPOINT,
                "project_id=$1 AND application_id=$2 AND id=$3",
                args![p, a, call.id("endpoint_id")?],
            )
            .await
        }
        "listWebhookEvents" => {
            db::page(
                c,
                db::EVENT,
                "r.project_id=$1 AND r.application_id=$2",
                args![p, a],
                call.page()?,
            )
            .await
        }
        "getWebhookEvent" => {
            db::get(
                c,
                db::EVENT,
                "project_id=$1 AND application_id=$2 AND id=$3",
                args![p, a, call.id("event_id")?],
            )
            .await
        }
        "listWebhookDeliveries" => {
            db::page(
                c,
                db::DELIVERY,
                "r.project_id=$1 AND r.application_id=$2 AND r.endpoint_id=$3",
                args![p, a, call.id("endpoint_id")?],
                call.page()?,
            )
            .await
        }
        "getWebhookDelivery" => {
            db::get(
                c,
                db::DELIVERY,
                "project_id=$1 AND application_id=$2 AND endpoint_id=$3 AND id=$4",
                args![p, a, call.id("endpoint_id")?, call.id("delivery_id")?],
            )
            .await
        }
        _ => Err(missing("webhook operation")),
    }
}

fn webhook_settings(url: &str, events: &[String]) -> Result<(), AppError> {
    https_url(url)?;
    strings(events, 16, 64)?;
    if events.is_empty()
        || events.iter().any(|event| {
            !matches!(
                event.as_str(),
                "user.projection.created" | "user.projection.updated" | "user.projection.disabled"
            )
        })
    {
        return Err(invalid("webhook event types"));
    }
    Ok(())
}

impl ControlService {
    async fn webhook_material(
        &self,
        project: Uuid,
        id: Uuid,
        generation: i64,
    ) -> Result<WebhookMaterial, AppError> {
        let raw = Zeroizing::new(random::<32>()?);
        let reveal = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_ref()));
        let secret = self
            .seal(
                Owner::secret(
                    Some(project),
                    id,
                    WEBHOOK_SECRET,
                    "webhook-secret",
                    generation,
                ),
                reveal.to_string(),
            )
            .await?;
        Ok(WebhookMaterial { reveal, secret })
    }

    async fn webhook_mutation(
        &self,
        c: &mut PgConnection,
        call: &Call,
        p: Uuid,
    ) -> Result<Value, AppError> {
        let a = call.id("application_id")?;
        let op = call.operation.as_str();
        let id = call.id("endpoint_id")?;
        match op {
            "updateWebhookEndpoint" => {
                let i:UpdateWebhookEndpoint=call.input()?;
                webhook_settings(&i.url,&i.event_types)?;
                // Keeping the destination immutable also keeps delayed and replayed deliveries on their original endpoint.
                db::change(c,db::ENDPOINT,"UPDATE webhook_endpoints SET event_types=$6,security_revision=security_revision+1,updated_at=now()
                    WHERE project_id=$1 AND application_id=$2 AND id=$3 AND security_revision=$4 AND url=$5 RETURNING *",
                    args![p,a,id,revision(i.expected_revision)?,i.url,i.event_types]).await
            }
            "deleteWebhookEndpoint" => required_change(db::execute(c,"DELETE FROM webhook_endpoints WHERE project_id=$1 AND application_id=$2 AND id=$3 AND security_revision=$4",args![p,a,id,call.revision()?]).await?),
            "activateWebhookEndpoint" | "disableWebhookEndpoint" => {
                let status = if op == "activateWebhookEndpoint" {"active"} else {"disabled"};
                db::change(c,db::ENDPOINT,"UPDATE webhook_endpoints SET status=$5,security_revision=security_revision+1,updated_at=now()
                    WHERE project_id=$1 AND application_id=$2 AND id=$3 AND security_revision=$4 AND secret_envelope IS NOT NULL RETURNING *",args![p,a,id,call.revision()?,status]).await
            }
            "testWebhookEndpoint" => {
                db::get(c,db::ENDPOINT,"project_id=$1 AND application_id=$2 AND id=$3 AND security_revision=$4 AND secret_envelope IS NOT NULL",args![p,a,id,call.revision()?]).await?;
                let event=Uuid::new_v4();
                db::execute(c,"INSERT INTO webhook_events(project_id,application_id,id,event_type,payload) VALUES($1,$2,$3,'webhook.test',$4)",
                    args![p,a,event,json!({"event_id":event.to_string(),"event_type":"webhook.test","application_id":a.to_string()})]).await?;
                db::change(c,db::DELIVERY,"INSERT INTO webhook_deliveries(project_id,application_id,endpoint_id,id,event_id)
                    VALUES($1,$2,$3,$4,$5) RETURNING *",args![p,a,id,Uuid::new_v4(),event]).await
            }
            "replayWebhookDelivery" => db::change(c,db::DELIVERY,"INSERT INTO webhook_deliveries(project_id,application_id,endpoint_id,id,event_id,replay_of)
                    SELECT project_id,application_id,endpoint_id,$5,event_id,id FROM webhook_deliveries WHERE project_id=$1 AND application_id=$2 AND endpoint_id=$3 AND id=$4 RETURNING *",
                    args![p,a,id,call.id("delivery_id")?,Uuid::new_v4()]).await,
            _ => Err(missing("webhook operation")),
        }
    }
}

async fn cancel_intent(c: &mut PgConnection, project: Uuid, id: Uuid) -> Result<Value, AppError> {
    db::change(c, db::INTENT, "UPDATE identity_mutation_intents SET status='cancelled',completed_at=now() WHERE project_id=$1 AND id=$2 AND status='pending' RETURNING *", args![project,id]).await
}

enum IntentMutation {
    Applied(Value),
    MergeBindingLimit(Uuid),
}

impl ControlService {
    #[expect(
        clippy::too_many_lines,
        reason = "keep atomic proof and mutation steps in order"
    )]
    async fn intent_mutation(
        &self,
        c: &mut PgConnection,
        call: &Call,
        p: Uuid,
    ) -> Result<IntentMutation, AppError> {
        if call.operation == "createIdentityMutationIntent" {
            return self
                .create_intent(c, call, p)
                .await
                .map(IntentMutation::Applied);
        }
        let id = call.id("intent_id")?;
        let users = db::intent_users(c, p, id).await?;
        let ids = [Some(users.user_id), users.other_user_id]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        let revisions: BTreeMap<_, _> = db::lock_users(c, p, &ids).await?.into_iter().collect();
        if call.operation == "cancelIdentityMutationIntent" {
            return cancel_intent(c, p, id).await.map(IntentMutation::Applied);
        }
        let intent = db::lock_pending_intent(c, p, id).await?;
        if intent.ready_at.is_none() {
            return Err(conflict("identity intent requires Hosted confirmation"));
        }
        if active_project_revision(c, p).await? != intent.project_revision
            || revisions.get(&intent.user_id) != Some(&intent.user_revision)
            || intent
                .other_user_id
                .is_some_and(|other| revisions.get(&other).copied() != intent.other_user_revision)
        {
            return Err(conflict("identity intent revision"));
        }
        let slots =
            identities::confirmation_slots(c, p, id, if intent.kind == "unlink" { 1 } else { 2 })
                .await?;
        for slot in &slots {
            if slot.purpose != "existing_identity" {
                continue;
            }
            let identity = slot
                .verified_identity_id
                .ok_or_else(|| conflict("existing identity proof"))?;
            let owner = slot
                .expected_user_id
                .ok_or_else(|| conflict("existing identity owner"))?;
            if slot
                .expected_identity_id
                .is_some_and(|expected| expected != identity)
            {
                return Err(conflict("identity proof target"));
            }
            let found:Option<i64>=sqlx::query_scalar("SELECT security_revision FROM user_identities WHERE project_id=$1 AND id=$2 AND user_id=$3 FOR UPDATE")
                .bind(p).bind(identity).bind(owner).fetch_optional(&mut *c).await?;
            if found.is_none()
                || slot
                    .expected_identity_revision
                    .is_some_and(|rev| found != Some(rev))
            {
                return Err(conflict("identity proof revision"));
            }
        }
        let winner = intent.user_id;
        if intent.kind == "merge" {
            let loser = intent
                .other_user_id
                .ok_or_else(|| conflict("merge source"))?;
            let count:i64=sqlx::query_scalar("SELECT count(DISTINCT application_id) FROM application_user_bindings WHERE project_id=$1 AND user_id IN($2,$3)")
                .bind(p).bind(winner).bind(loser).fetch_one(&mut *c).await?;
            if count > 64 {
                cancel_intent(c, p, id).await?;
                return Ok(IntentMutation::MergeBindingLimit(id));
            }
        }
        db::execute(c,"UPDATE project_users SET security_revision=security_revision+1,user_revision=user_revision+1,updated_at=now() WHERE project_id=$1 AND id=$2",args![p,winner]).await?;
        match intent.kind.as_str() {
            "unlink" => {
                let identity = intent
                    .identity_id
                    .ok_or_else(|| conflict("unlink identity"))?;
                let alternate:Option<Uuid>=sqlx::query_scalar("SELECT id FROM user_identities WHERE project_id=$1 AND user_id=$2 AND id<>$3 ORDER BY primary_profile DESC,id LIMIT 1")
                    .bind(p).bind(winner).bind(identity).fetch_optional(&mut *c).await?;
                let alternate = alternate.ok_or_else(|| conflict("last user identity"))?;
                required_change(
                    db::execute(
                        c,
                        "DELETE FROM user_identities WHERE project_id=$1 AND user_id=$2 AND id=$3",
                        args![p, winner, identity],
                    )
                    .await?,
                )?;
                db::execute(c,"UPDATE user_identities SET primary_profile=true WHERE project_id=$1 AND id=$2 AND NOT EXISTS
                    (SELECT 1 FROM user_identities WHERE project_id=$1 AND user_id=$3 AND primary_profile)",args![p,alternate,winner]).await?;
                projections::sync_existing(
                    c,
                    &self.email.0,
                    p,
                    winner,
                    projections::Sync::Existing,
                )
                .await?;
            }
            "link" => {
                self.attach_identity(
                    c,
                    p,
                    winner,
                    slots
                        .iter()
                        .find(|s| s.purpose == "new_identity")
                        .ok_or_else(|| conflict("new identity proof"))?,
                )
                .await?;
            }
            "merge" => {
                self.merge_users(
                    c,
                    p,
                    winner,
                    intent
                        .other_user_id
                        .ok_or_else(|| conflict("merge source"))?,
                )
                .await?;
            }
            _ => return Err(internal("identity intent kind")),
        }
        db::execute(c,"UPDATE application_sessions SET refresh_status='revoked',revoked_at=COALESCE(revoked_at,now()) WHERE project_id=$1 AND user_id=$2",args![p,winner]).await?;
        db::execute(c,"UPDATE project_browser_sessions SET security_revision=security_revision+1,revoked_at=COALESCE(revoked_at,now()) WHERE project_id=$1 AND user_id=$2 AND revoked_at IS NULL",args![p,winner]).await?;
        db::change(c,db::INTENT,"UPDATE identity_mutation_intents SET status='confirmed',completed_at=now() WHERE project_id=$1 AND id=$2 RETURNING *",args![p,id]).await.map(IntentMutation::Applied)
    }

    async fn create_intent(
        &self,
        c: &mut PgConnection,
        call: &Call,
        p: Uuid,
    ) -> Result<Value, AppError> {
        let input: CreateIdentityMutationIntent = call.input()?;
        let user = parse_id(&input.user_id)?;
        let other = input.other_user_id.as_deref().map(parse_id).transpose()?;
        let target = input.identity_id.as_deref().map(parse_id).transpose()?;
        let kind = match (input.kind, other, target) {
            (MutationKind::Link, None, None) => "link",
            (MutationKind::Unlink, None, Some(_)) => "unlink",
            (MutationKind::Merge, Some(other), None) if other != user => "merge",
            _ => return Err(invalid("identity intent targets")),
        };
        let mut users = vec![user];
        if let Some(other) = other {
            users.push(other);
        }
        let revisions: BTreeMap<_, _> = db::lock_users(c, p, &users).await?.into_iter().collect();
        if revisions.len() != users.len() {
            return Err(missing("identity intent user"));
        }
        let expected_identity = if let Some(identity) = target {
            let v:Option<i64>=sqlx::query_scalar("SELECT security_revision FROM user_identities WHERE project_id=$1 AND user_id=$2 AND id=$3")
                .bind(p).bind(user).bind(identity).fetch_optional(&mut *c).await?;
            Some(v.ok_or_else(|| missing("identity intent target"))?)
        } else {
            None
        };
        let id = Uuid::new_v4();
        let secret = Zeroizing::new(random::<32>()?);
        let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(secret.as_ref()));
        let version = self.email.0.active_version();
        let digest = self
            .email
            .0
            .digest(
                version,
                b"mutation-bootstrap",
                &[p.as_bytes(), id.as_bytes()],
                encoded.as_bytes(),
            )
            .map_err(|_| unavailable("intent bootstrap digest"))?;
        let project_rev = active_project_revision(c, p).await?;
        let intent=db::change(c,db::INTENT,"INSERT INTO identity_mutation_intents(project_id,id,kind,user_id,other_user_id,identity_id,project_revision,user_revision,
            other_user_revision,bootstrap_digest,bootstrap_digest_version,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now()+interval '15 minutes') RETURNING *",
            args![p,id,kind,user,other,target,project_rev,revisions[&user],other.and_then(|oid|revisions.get(&oid).copied()),digest.as_slice(),version]).await?;
        db::execute(c,"INSERT INTO identity_mutation_slots(project_id,id,intent_id,ordinal,purpose,expected_user_id,expected_identity_id,expected_identity_revision)
            VALUES($1,$2,$3,1,'existing_identity',$4,$5,$6)",args![p,Uuid::new_v4(),id,user,target,expected_identity]).await?;
        if kind != "unlink" {
            let purpose = if kind == "merge" {
                "existing_identity"
            } else {
                "new_identity"
            };
            db::execute(c,"INSERT INTO identity_mutation_slots(project_id,id,intent_id,ordinal,purpose,expected_user_id) VALUES($1,$2,$3,2,$4,$5)",
                args![p,Uuid::new_v4(),id,purpose,other]).await?;
        }
        let hosted_url = format!(
            "{}/auth/identity-mutations/{id}.{}",
            self.auth_url.as_str().trim_end_matches('/'),
            encoded.as_str()
        );
        Ok(json!({"intent":intent,"hosted_url":hosted_url}))
    }

    async fn attach_identity(
        &self,
        conn: &mut PgConnection,
        project: Uuid,
        user: Uuid,
        slot: &identities::Slot,
    ) -> Result<(), AppError> {
        if slot.verified_identity_id.is_some() {
            return Err(conflict("identity already linked"));
        }
        let issuer = slot
            .proof_issuer
            .as_deref()
            .ok_or_else(|| conflict("proof issuer"))?;
        let subject = slot
            .proof_subject
            .as_deref()
            .ok_or_else(|| conflict("proof subject"))?;
        let proof = slot
            .proof_profile
            .as_ref()
            .ok_or_else(|| conflict("identity proof profile"))?;
        let kind = proof["kind"]
            .as_str()
            .filter(|s| matches!(*s, "email" | "oidc" | "github" | "feishu"))
            .ok_or_else(|| conflict("proof kind"))?;
        if (kind == "email") != (issuer == "urn:owlauth:email") {
            return Err(conflict("proof kind and issuer"));
        }
        let provider = slot.proof_provider_id;
        let id = Uuid::new_v4();
        let address = slot
            .verified_email_envelope
            .as_deref()
            .map(|bytes| {
                let plain = self
                    .email
                    .0
                    .open(
                        b"mutation-email",
                        &[project.as_bytes(), slot.id.as_bytes()],
                        bytes,
                    )
                    .map_err(|_| conflict("identity proof email"))?;
                canonical_email(
                    std::str::from_utf8(&plain).map_err(|_| conflict("identity proof email"))?,
                )
                .map(Zeroizing::new)
            })
            .transpose()?;
        if kind == "email" && address.is_none() {
            return Err(conflict("missing email proof"));
        }
        let material = address
            .as_ref()
            .map(|address| {
                self.email.0.seal(
                    b"identity-email",
                    &[project.as_bytes(), id.as_bytes()],
                    address.as_bytes(),
                )
            })
            .transpose()
            .map_err(|_| unavailable("identity email"))?;
        db::execute(conn,"INSERT INTO user_identities(project_id,id,user_id,provider_issuer,provider_subject,kind,provider_id,profile,verified_email_envelope)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",args![project,id,user,issuer,subject,kind,provider,&proof["profile"],material]).await?;
        if kind == "email"
            && let Some(address) = address
        {
            let mut versions: Vec<_> = self.email.0.versions().collect();
            versions.sort_unstable();
            for version in versions {
                let digest = self
                    .email
                    .0
                    .digest(
                        version,
                        b"email-lookup",
                        &[project.as_bytes()],
                        address.as_bytes(),
                    )
                    .map_err(|_| unavailable("identity email alias"))?;
                db::execute(conn,"INSERT INTO email_identity_aliases(project_id,identity_id,digest_version,address_digest) VALUES($1,$2,$3,$4)",args![project,id,version,digest.as_slice()]).await?;
            }
        }
        Ok(())
    }

    async fn merge_users(
        &self,
        c: &mut PgConnection,
        p: Uuid,
        winner: Uuid,
        loser: Uuid,
    ) -> Result<(), AppError> {
        let chained: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_merge_tombstones WHERE project_id=$1 AND surviving_user_id=$2)")
            .bind(p).bind(loser).fetch_one(&mut *c).await?;
        if chained {
            return Err(conflict("chained user merge"));
        }
        db::execute(c,"UPDATE project_users SET security_revision=security_revision+1,user_revision=user_revision+1 WHERE project_id=$1 AND id=$2",args![p,loser]).await?;
        projections::emit_disabled(c, &self.email.0, p, loser).await?;
        let bindings: Vec<(Uuid, i64, time::OffsetDateTime)> = sqlx::query_as(
            "SELECT application_id,projection_revision,created_at FROM application_user_bindings
            WHERE project_id=$1 AND user_id=$2 ORDER BY application_id",
        )
        .bind(p)
        .bind(loser)
        .fetch_all(&mut *c)
        .await?;
        for (app, rev, created_at) in bindings {
            db::execute(c,"INSERT INTO application_user_bindings(project_id,application_id,user_id,projection_revision,created_at)
                VALUES($1,$2,$3,$4,$5) ON CONFLICT(project_id,application_id,user_id) DO NOTHING",args![p,app,winner,rev,created_at]).await?;
            projections::sync_binding(
                c,
                &self.email.0,
                p,
                app,
                winner,
                projections::Sync::EmitUpdate,
            )
            .await?;
        }
        db::execute(c,"UPDATE user_identities SET user_id=$2,primary_profile=false,security_revision=security_revision+1 WHERE project_id=$1 AND user_id=$3",args![p,winner,loser]).await?;
        db::execute(c,"INSERT INTO user_merge_tombstones(project_id,merged_user_id,surviving_user_id) VALUES($1,$2,$3)",args![p,loser,winner]).await?;
        db::execute(
            c,
            "DELETE FROM project_users WHERE project_id=$1 AND id=$2",
            args![p, loser],
        )
        .await?;
        Ok(())
    }
}

async fn active_project_revision(c: &mut PgConnection, p: Uuid) -> Result<i64, AppError> {
    sqlx::query_scalar("SELECT security_revision FROM projects WHERE id=$1 AND status='active'")
        .bind(p)
        .fetch_optional(c)
        .await?
        .ok_or_else(|| conflict("inactive project"))
}

fn parse_id(s: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(s).map_err(|_| invalid("Control identifier"))
}

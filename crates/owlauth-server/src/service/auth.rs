//! Runtime application flow dependencies and proof primitives.
mod terminal;
pub(crate) use terminal::LoginEnded;

use std::sync::Arc;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use owlauth_key_provider::DeploymentId;
use sqlx::PgPool;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use url::Url;
use uuid::Uuid;

use crate::{
    ProviderRegistrations,
    crypto::VersionedKeyRing,
    db::sessions::{Digest, unauthorized},
    error::{AppError, ErrorKind},
    providers::{Clock, UpstreamProviderClient},
};

pub(crate) struct Runtime {
    pub wake: crate::workers::WorkerWake,
    pub pool: PgPool,
    pub keys: VersionedKeyRing,
    pub clock: Arc<dyn Clock>,
    pub upstream: Arc<dyn UpstreamProviderClient>,
    pub custody: Arc<ProviderRegistrations>,
    pub deployment: DeploymentId,
    pub origin: Url,
}

impl Runtime {
    pub(crate) fn digest(
        &self,
        purpose: &[u8],
        context: &[&[u8]],
        secret: &[u8],
    ) -> Result<Digest, AppError> {
        let version = self.keys.active_version();
        Ok(Digest {
            version,
            value: self
                .keys
                .digest(version, purpose, context, secret)
                .map_err(internal)?,
        })
    }

    pub(crate) fn issuer(&self, project: &str) -> String {
        format!(
            "{}/projects/{project}",
            self.origin.as_str().trim_end_matches('/')
        )
    }
}

pub(crate) fn internal(cause: impl std::error::Error + Send + Sync + 'static) -> AppError {
    AppError::new(ErrorKind::Internal, "runtime protection operation failed").with_cause(cause)
}

pub(crate) fn secret() -> Result<String, AppError> {
    let mut bytes = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes.as_ref()))
}

pub(crate) fn parse_handle(value: &str) -> Result<(Uuid, &str), AppError> {
    let (id, secret) = value.split_once('.').ok_or_else(unauthorized)?;
    Ok((
        Uuid::parse_str(id).map_err(|_| unauthorized())?,
        check_secret(secret)?,
    ))
}

pub(crate) fn check_secret(value: &str) -> Result<&str, AppError> {
    if value.len() != 43
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(unauthorized());
    }
    Ok(value)
}

pub(crate) fn timestamp(value: OffsetDateTime) -> Result<String, AppError> {
    value.format(&Rfc3339).map_err(internal)
}

use owlauth_key_provider::{
    ContextVersion, FieldPurpose, MaterialId, MaterialKind, OpaqueEnvelope, OpenSecretRequest,
    OwnerId, OwnerKind, ProjectId, ProtectionContext, ProtectionContextParts,
    ProviderFormatVersion, ProviderId, Scope,
};
use owlauth_types::presentation::{HostedLocale, HostedPresentation};
use owlauth_types::{
    control,
    runtime::{
        self, EmailChallengeResponse, EmailProofMode, InteractionBootstrap, InteractionStatus,
        JwksDocument, LastUsedMethod, LoginStartRequest, LoginStartResponse,
        PublicApplicationConfig, PublicJwk, PublicProvider,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{Postgres, Transaction};
use time::Duration;
use zeroize::Zeroizing;

use crate::{
    crypto::{CryptoError, secret_eq},
    db::{
        auth::{self as db, App, Callback, Email, Interaction, Method, Provider, Target},
        identities::{self, IdentityProof},
        sessions::{self, Owner, check_digest},
    },
    providers::{UpstreamAuthRequest, UpstreamIdentity, UpstreamProof, egress::EgressPolicy},
};

const LOGIN_TTL: Duration = Duration::minutes(10);
const EMAIL_TTL: Duration = Duration::minutes(5);
// A legacy reader cannot decode the tagged form as base64 or open it in the legacy domain.
const PINNED_MEMO_PREFIX: &str = "pinned.";
const PINNED_MEMO_PURPOSE: &[u8] = b"login-memo-pinned";
const LEGACY_MEMO_PURPOSE: &[u8] = b"login-memo";

#[derive(Serialize, Deserialize)]
struct Memo {
    state: String,
    methods: Vec<(String, i64)>,
    otp: bool,
    magic: bool,
    #[serde(default)]
    ui_locale: Option<HostedLocale>,
    #[serde(default)]
    selected: Option<SelectedProvider>,
}

#[derive(Serialize, Deserialize)]
struct SelectedProvider {
    key: String,
    id: String,
    revision: i64,
}

impl SelectedProvider {
    fn matches(&self, method: &Method) -> bool {
        self.key == method.provider_key
            && self.id == method.id.to_string()
            && self.revision == method.security_revision
    }
}

pub(crate) enum BrowserCookie {
    None,
    Retired,
    Present { version: i32, secret: String },
}

pub(crate) struct Bootstrap {
    pub project: String,
    pub id: Uuid,
    pub page: BootstrapPage,
    pub binding: Option<String>,
}

pub(crate) enum BootstrapPage {
    Interaction(Box<InteractionBootstrap>),
    Redirect { url: String, unavailable: bool },
    Expired(String),
    Ended(LoginEnded),
}

#[derive(Clone, Copy)]
struct BootstrapProof<'a> {
    id: Uuid,
    secret: &'a str,
    cookie: Option<&'a str>,
}

pub(crate) enum ProviderCallback<'a> {
    Code(&'a str),
    Error(&'a str),
}

pub(crate) enum CallbackPage {
    Navigation(CallbackCompletion),
    Ended(LoginEnded),
}

pub(crate) struct CallbackCompletion {
    pub completion: Completion,
    pub error_kind: Option<ErrorKind>,
}

struct LoginReturn {
    url: Url,
    state: String,
}

impl LoginReturn {
    fn failure(mut self, code: &'static str) -> String {
        if self.url.query_pairs().any(|(key, _)| key == "error") {
            let query: Vec<_> = self
                .url
                .query_pairs()
                .filter(|(key, _)| key != "error")
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();
            self.url.query_pairs_mut().clear().extend_pairs(query);
        }
        self.url
            .query_pairs_mut()
            .append_pair("error", code)
            .append_pair("state", &self.state);
        self.url.into()
    }

    fn provider_denial(self, error: &str) -> CallbackCompletion {
        let code = if error == "access_denied" {
            "access_denied"
        } else {
            "provider_error"
        };
        self.callback_failure(code, ErrorKind::Unauthorized)
    }

    fn callback_failure(self, code: &'static str, kind: ErrorKind) -> CallbackCompletion {
        CallbackCompletion {
            completion: Completion {
                url: self.failure(code),
                browser_cookie: None,
                last_used: None,
            },
            error_kind: Some(kind),
        }
    }
}

pub(crate) struct Completion {
    pub url: String,
    pub browser_cookie: Option<String>,
    pub last_used: Option<LastUsedMethod>,
}

#[derive(Clone, Copy)]
pub(crate) struct BrowserProof<'a> {
    pub cookie: &'a str,
    pub csrf: &'a str,
}

#[derive(Clone, Copy)]
pub(crate) struct EmailBrowserProof<'a> {
    pub interaction: Option<&'a str>,
    pub transfer: Option<&'a str>,
    pub csrf: &'a str,
}

impl Runtime {
    pub(crate) async fn public_config(
        &self,
        project: &str,
        app: &str,
        origin: Option<&str>,
    ) -> Result<PublicApplicationConfig, AppError> {
        let mut tx = sessions::read_snapshot(&self.pool).await?;
        let app = db::application(&mut tx, project, app).await?;
        self.application_origin(&app, origin)?;
        let methods = db::methods(&mut tx, app.project, Some(app.application)).await?;
        Ok(PublicApplicationConfig {
            project_id: app.project_public,
            application_id: app.application_public,
            application_name: app.name,
            providers: public_methods(&methods)?,
            email_proof_modes: modes(app.otp, app.magic),
        })
    }

    pub(crate) async fn jwks(&self, project: &str) -> Result<JwksDocument, AppError> {
        let keys: Vec<(String, Vec<u8>)> = sqlx::query_as("SELECT k.key_id,k.public_key FROM project_signing_keys k JOIN projects p ON p.id=k.project_id
            WHERE p.public_id=$1 AND p.status='active' AND (k.status='active' OR (k.status='verify_only' AND k.verify_until>now())) ORDER BY k.key_id")
            .bind(project).fetch_all(&self.pool).await?;
        Ok(JwksDocument {
            keys: keys
                .into_iter()
                .map(|(kid, key)| PublicJwk {
                    kty: "OKP".into(),
                    crv: "Ed25519".into(),
                    alg: "EdDSA".into(),
                    key_use: "sig".into(),
                    kid,
                    x: URL_SAFE_NO_PAD.encode(key),
                })
                .collect(),
        })
    }

    pub(crate) async fn start(
        &self,
        project: &str,
        origin: Option<&str>,
        request: LoginStartRequest,
    ) -> Result<LoginStartResponse, AppError> {
        let challenge = URL_SAFE_NO_PAD
            .decode(&request.pkce_challenge)
            .map_err(|_| invalid("invalid S256 challenge"))?;
        if challenge.len() != 32
            || request.state.len() > 1024
            || request.redirect_uri.len() > 2048
            || request.publishable_key.len() > 256
        {
            return Err(invalid("invalid login input"));
        }
        let mut tx = self.pool.begin().await?;
        let app = db::application(&mut tx, project, &request.application_id).await?;
        self.application_origin(&app, origin)?;
        app.lock(&mut tx).await?;
        if !app.redirect_uris.contains(&request.redirect_uri) {
            return Err(invalid("unregistered login redirect"));
        }
        self.redirect(&request.redirect_uri)?;
        let methods = db::methods(&mut tx, app.project, Some(app.application)).await?;
        let selected = request
            .provider_key
            .as_deref()
            .map(|key| {
                let method = methods
                    .iter()
                    .find(|method| method.provider_key == key)
                    .ok_or_else(|| invalid("unavailable login provider"))?;
                Ok::<_, AppError>(SelectedProvider {
                    key: method.provider_key.clone(),
                    id: method.id.to_string(),
                    revision: method.security_revision,
                })
            })
            .transpose()?;
        let id = Uuid::new_v4();
        let proof = secret()?;
        let context: &[&[u8]] = &[app.project.as_bytes(), id.as_bytes()];
        let memo = Memo {
            state: request.state,
            methods: methods
                .into_iter()
                .map(|method| (method.id.to_string(), method.security_revision))
                .collect(),
            otp: app.otp,
            magic: app.magic,
            ui_locale: request
                .ui_locale
                .as_deref()
                .and_then(HostedLocale::normalize),
            selected,
        };
        let (prefix, purpose) = if memo.selected.is_some() {
            (PINNED_MEMO_PREFIX, PINNED_MEMO_PURPOSE)
        } else {
            ("", LEGACY_MEMO_PURPOSE)
        };
        let sealed = self
            .keys
            .seal(
                purpose,
                context,
                &serde_json::to_vec(&memo).map_err(internal)?,
            )
            .map_err(internal)?;
        let state = format!("{prefix}{}", URL_SAFE_NO_PAD.encode(sealed));
        let expires = self.clock.now() + LOGIN_TTL;
        let bootstrap = self.digest(b"interaction-bootstrap", context, proof.as_bytes())?;
        db::start(
            &mut tx,
            &app,
            db::NewInteraction {
                id,
                redirect: &request.redirect_uri,
                publishable_key: &request.publishable_key,
                state: &state,
                challenge: &challenge,
                bootstrap,
                expires,
            },
        )
        .await?;
        tx.commit().await?;
        Ok(LoginStartResponse {
            hosted_url: self.hosted(&format!("/auth/interactions/{id}.{proof}")),
            expires_at: timestamp(expires)?,
        })
    }

    pub(crate) async fn bootstrap(
        &self,
        handle: &str,
        cookie: Option<&str>,
        browser: &BrowserCookie,
        navigate: bool,
    ) -> Result<Bootstrap, AppError> {
        let (id, secret) = parse_handle(handle)?;
        let proof = BootstrapProof { id, secret, cookie };
        let result = self.bootstrap_live(proof, browser, navigate).await;
        match result {
            Err(error)
                if error.kind() == ErrorKind::Unauthorized && navigate && cookie.is_some() =>
            {
                self.terminal_bootstrap(proof).await
            }
            result => result,
        }
    }

    async fn bootstrap_live(
        &self,
        proof: BootstrapProof<'_>,
        browser: &BrowserCookie,
        navigate: bool,
    ) -> Result<Bootstrap, AppError> {
        let id = proof.id;
        let mut tx = self.pool.begin().await?;
        let app = db::interaction_app(&mut tx, id).await?;
        app.lock(&mut tx).await?;
        let interaction = db::interaction(&mut tx, &app, id, true).await?;
        self.bootstrap_proof(&app, &interaction, proof)?;
        let memo = self.memo(app.project, &interaction)?;
        if navigate && let Some(selected) = &memo.selected {
            self.interaction_redirect(&app, &interaction)?;
            let provider = match db::provider(
                &mut tx,
                app.project,
                Some(app.application),
                &selected.key,
            )
            .await
            {
                Ok(provider) if selected.matches(&provider.method) => {
                    let policy = db::egress_policy(&mut tx, app.project).await?;
                    Some((provider, policy))
                }
                Ok(_) => None,
                Err(error) if error.kind() == ErrorKind::Unauthorized => None,
                Err(error) => return Err(error),
            };
            tx.commit().await?;
            return self.launch_pinned(app, proof, memo.state, provider).await;
        }
        let context: &[&[u8]] = &[app.project.as_bytes(), id.as_bytes()];
        let (version, binding) = self.bind_bootstrap(&mut tx, &app, &interaction).await?;
        let csrf_secret = binding
            .as_deref()
            .or(proof.cookie)
            .ok_or_else(unauthorized)?;
        let csrf = self.csrf(b"interaction-csrf", context, version, csrf_secret)?;
        let mut methods = db::methods(&mut tx, app.project, Some(app.application)).await?;
        methods.retain(|method| {
            memo.methods
                .contains(&(method.id.to_string(), method.security_revision))
        });
        let reused =
            memo.selected.is_none() && self.browser(&mut tx, app.project, browser).await?.is_some();
        let dto = InteractionBootstrap {
            project_public_id: app.project_public.clone(),
            project_name: app.project_name,
            interaction_id: id.to_string(),
            application_id: app.application_public,
            application_name: app.name,
            status: InteractionStatus::Started,
            providers: public_methods(&methods)?,
            email_proof_modes: if memo.selected.is_some() {
                Vec::new()
            } else {
                modes(app.otp && memo.otp, app.magic && memo.magic)
            },
            session_reuse_available: reused,
            presentation: db::presentation(&mut tx, app.project).await?,
            ui_locale: memo.ui_locale,
            selected_provider_key: memo.selected.map(|selected| selected.key),
            last_used_method: None,
            csrf,
            expires_at: timestamp(interaction.expires_at)?,
        };
        tx.commit().await?;
        Ok(Bootstrap {
            project: app.project_public,
            id,
            page: BootstrapPage::Interaction(Box::new(dto)),
            binding,
        })
    }

    fn bootstrap_proof(
        &self,
        app: &App,
        interaction: &Interaction,
        proof: BootstrapProof<'_>,
    ) -> Result<(), AppError> {
        if interaction.expires_at <= self.clock.now() {
            return Err(unauthorized());
        }
        if interaction.browser_binding_version.is_some() {
            return self
                .login_binding(app, interaction, proof.cookie.ok_or_else(unauthorized)?)
                .map(|_| ());
        }
        self.check_bootstrap_handle(app, interaction, proof)
    }

    fn check_bootstrap_handle(
        &self,
        app: &App,
        interaction: &Interaction,
        proof: BootstrapProof<'_>,
    ) -> Result<(), AppError> {
        let context: &[&[u8]] = &[app.project.as_bytes(), proof.id.as_bytes()];
        if !check_digest(
            &self.keys,
            b"interaction-bootstrap",
            context,
            interaction.bootstrap_digest_version,
            proof.secret.as_bytes(),
            &interaction.bootstrap_digest,
        )? {
            return Err(unauthorized());
        }
        Ok(())
    }

    async fn bind_bootstrap(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        app: &App,
        interaction: &Interaction,
    ) -> Result<(i32, Option<String>), AppError> {
        if let Some(version) = interaction.browser_binding_version {
            return Ok((version, None));
        }
        let value = secret()?;
        let context: &[&[u8]] = &[app.project.as_bytes(), interaction.id.as_bytes()];
        let digest = self.digest(b"interaction-binding", context, value.as_bytes())?;
        db::bind_interaction(tx, app.project, interaction.id, digest).await?;
        Ok((digest.version, Some(value)))
    }

    async fn launch_pinned(
        &self,
        app: App,
        proof: BootstrapProof<'_>,
        state: String,
        provider: Option<(Provider, EgressPolicy)>,
    ) -> Result<Bootstrap, AppError> {
        let target = Target::Login(proof.id);
        // Provider discovery may do network I/O; hold no database locks across it.
        let authorization = if let Some((provider, policy)) = provider {
            match self
                .provider_authorization(
                    &app.project_public,
                    app.project,
                    target,
                    &provider,
                    &policy,
                )
                .await
            {
                Ok((url, callback)) => Some((provider, url, callback)),
                Err(error) => {
                    error.log();
                    None
                }
            }
        } else {
            None
        };
        let mut tx = self.pool.begin().await?;
        app.lock(&mut tx).await?;
        let authorization = if let Some((provider, url, callback)) = authorization {
            match provider
                .lock(&mut tx, app.project, Some(app.application))
                .await
            {
                Ok(()) => Some((url, callback)),
                Err(error) if error.kind() == ErrorKind::Unauthorized => None,
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let interaction = db::interaction(&mut tx, &app, proof.id, true).await?;
        self.bootstrap_proof(&app, &interaction, proof)?;
        let url = self.interaction_redirect(&app, &interaction)?;
        let unavailable = authorization.is_none();
        let (url, binding) = if let Some((url, callback)) = authorization {
            let (_, binding) = self.bind_bootstrap(&mut tx, &app, &interaction).await?;
            db::insert_callback(&mut tx, app.project, callback, interaction.expires_at).await?;
            (url, binding)
        } else {
            if db::method_selected(&mut tx, app.project, target, true).await?
                || db::method_selected(&mut tx, app.project, target, false).await?
            {
                return Err(unauthorized());
            }
            db::cancel_interaction(&mut tx, app.project, proof.id).await?;
            (
                LoginReturn { url, state }.failure("provider_unavailable"),
                None,
            )
        };
        tx.commit().await?;
        Ok(Bootstrap {
            project: app.project_public,
            id: proof.id,
            page: BootstrapPage::Redirect { url, unavailable },
            binding,
        })
    }

    pub(crate) async fn select_provider(
        &self,
        project: &str,
        id: Uuid,
        browser: BrowserProof<'_>,
        provider_key: &str,
    ) -> Result<String, AppError> {
        let mut tx = sessions::read_snapshot(&self.pool).await?;
        let app = self.interaction_project(&mut tx, project, id).await?;
        let interaction = db::interaction(&mut tx, &app, id, false).await?;
        self.login_proof(&app, &interaction, browser)?;
        let provider =
            db::provider(&mut tx, app.project, Some(app.application), provider_key).await?;
        let memo = self.memo(app.project, &interaction)?;
        if !memo.methods.contains(&(
            provider.method.id.to_string(),
            provider.method.security_revision,
        )) || memo
            .selected
            .is_some_and(|selected| !selected.matches(&provider.method))
        {
            return Err(unauthorized());
        }
        let policy = db::egress_policy(&mut tx, app.project).await?;
        tx.commit().await?;
        let (url, callback) = self
            .provider_authorization(project, app.project, Target::Login(id), &provider, &policy)
            .await?;
        let mut tx = self.pool.begin().await?;
        app.lock(&mut tx).await?;
        provider
            .lock(&mut tx, app.project, Some(app.application))
            .await?;
        let latest = db::interaction(&mut tx, &app, id, true).await?;
        self.login_proof(&app, &latest, browser)?;
        db::insert_callback(&mut tx, app.project, callback, latest.expires_at).await?;
        tx.commit().await?;
        Ok(url)
    }

    pub(crate) async fn provider_authorization(
        &self,
        project_public: &str,
        project: Uuid,
        target: Target,
        provider: &Provider,
        policy: &EgressPolicy,
    ) -> Result<(String, Callback), AppError> {
        let id = Uuid::new_v4();
        let state = Zeroizing::new(secret()?);
        let verifier = Zeroizing::new(secret()?);
        let kind = provider_kind(&provider.method.kind)?;
        let digest = self.digest(b"oauth-state", &[project.as_bytes()], state.as_bytes())?;
        let nonce = if kind == control::ProviderKind::Oidc {
            Some(self.nonce(project, id, digest.version, &state)?)
        } else {
            None
        };
        let nonce_digest = nonce
            .as_ref()
            .map(|nonce| {
                self.keys
                    .digest(
                        digest.version,
                        b"oidc-nonce",
                        &[project.as_bytes(), id.as_bytes()],
                        nonce.as_bytes(),
                    )
                    .map(|d| d.to_vec())
            })
            .transpose()
            .map_err(internal)?;
        let issuer = Url::parse(&provider.method.issuer).map_err(internal)?;
        let url = self
            .upstream
            .authorization_url(
                UpstreamAuthRequest {
                    kind,
                    options: provider.oidc_options()?,
                    issuer,
                    client_id: provider.client_id.clone(),
                    callback_uri: self
                        .callback_uri(project_public, &provider.method.provider_key)?,
                    scopes: provider.scopes.clone(),
                    state: format!("{id}.{}", state.as_str()),
                    pkce_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                    nonce,
                },
                policy,
            )
            .await?;
        let (interaction_id, mutation_slot_id) = target.fields();
        let value = Callback {
            id,
            provider_id: provider.method.id,
            interaction_id,
            mutation_slot_id,
            provider_revision: provider.method.security_revision,
            digest_version: digest.version,
            state_digest: digest.value.to_vec(),
            oidc_nonce_digest: nonce_digest,
            pkce_verifier_envelope: self
                .keys
                .seal(
                    b"pkce-verifier",
                    &[project.as_bytes(), id.as_bytes()],
                    verifier.as_bytes(),
                )
                .map_err(internal)?,
        };
        Ok((url.to_string(), value))
    }

    pub(crate) async fn callback(
        &self,
        project: &str,
        provider_key: &str,
        state: &str,
        input: ProviderCallback<'_>,
        browser: Option<&str>,
        mutation: Option<&str>,
    ) -> Result<CallbackPage, AppError> {
        if matches!(input, ProviderCallback::Code(code) if code.is_empty() || code.len() > 4096) {
            return Err(unauthorized());
        }
        let parsed = parse_handle(state)?;
        match self
            .callback_live(project, provider_key, parsed, input, browser, mutation)
            .await
        {
            Ok(completion) => Ok(CallbackPage::Navigation(completion)),
            Err(error) if error.kind() == ErrorKind::Unauthorized && browser.is_some() => {
                self.terminal_callback(project, provider_key, state, browser)
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn callback_live(
        &self,
        project: &str,
        provider_key: &str,
        (state_id, state): (Uuid, &str),
        input: ProviderCallback<'_>,
        browser: Option<&str>,
        mutation: Option<&str>,
    ) -> Result<CallbackCompletion, AppError> {
        let mut tx = self.pool.begin().await?;
        let project_id = db::project_id(&mut tx, project).await?;
        let callback = self
            .callback_state(&mut tx, project_id, state_id, state)
            .await?;
        let target = callback.target()?;
        if matches!(
            (target, &input),
            (Target::Mutation(_), ProviderCallback::Error(_))
        ) {
            return Err(unauthorized());
        }
        let (app, intent) = match target {
            Target::Login(id) => (
                Some(self.interaction_project(&mut tx, project, id).await?),
                None,
            ),
            Target::Mutation(slot) => (
                None,
                Some(
                    self.mutation_slot(
                        &mut tx,
                        project_id,
                        slot,
                        mutation.ok_or_else(unauthorized)?,
                    )
                    .await?,
                ),
            ),
        };
        let application = app.as_ref().map(|app| app.application);
        let provider = db::provider(&mut tx, project_id, application, provider_key).await?;
        if provider.method.id != callback.provider_id
            || provider.method.security_revision != callback.provider_revision
        {
            return Err(unauthorized());
        }
        if let Some(app) = &app {
            app.lock(&mut tx).await?;
        }
        if let Some(intent) = &intent {
            sessions::lock_project(&mut tx, project_id, intent.project_revision).await?;
        }
        provider.lock(&mut tx, project_id, application).await?;
        if let Some(intent) = &intent {
            identities::lock_intent(&mut tx, intent).await?;
        }
        let login = if let (Target::Login(id), Some(app)) = (target, &app) {
            let destination = self.login_return(&mut tx, app, id, browser).await?;
            Some((id, destination))
        } else {
            None
        };
        db::consume_callback(&mut tx, project_id, state_id).await?;
        let code = match input {
            ProviderCallback::Code(code) => code,
            ProviderCallback::Error(error) => {
                let (id, login) = login.ok_or_else(unauthorized)?;
                db::cancel_interaction(&mut tx, project_id, id).await?;
                tx.commit().await?;
                return Ok(login.provider_denial(error));
            }
        };
        let policy = db::egress_policy(&mut tx, project_id).await?;
        tx.commit().await?;
        let proof = self
            .provider_proof(
                (project, project_id),
                &provider,
                &callback,
                state,
                code,
                &policy,
            )
            .await;
        let completion = match (target, app, intent) {
            (Target::Login(id), Some(app), None) => {
                return self
                    .finish_login_callback(&app, id, &provider, browser, proof)
                    .await;
            }
            (Target::Mutation(slot), None, Some(intent)) => {
                self.complete_slot(&intent, slot, Some(&provider), None, &proof?)
                    .await?;
                Completion {
                    url: self.hosted(&format!("/auth/identity-mutations/{}", intent.id)),
                    browser_cookie: None,
                    last_used: None,
                }
            }
            _ => return Err(unauthorized()),
        };
        Ok(CallbackCompletion {
            completion,
            error_kind: None,
        })
    }

    async fn callback_state(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: Uuid,
        id: Uuid,
        state: &str,
    ) -> Result<Callback, AppError> {
        let callback = db::callback(tx, project, id).await?;
        if !check_digest(
            &self.keys,
            b"oauth-state",
            &[project.as_bytes()],
            callback.digest_version,
            state.as_bytes(),
            &callback.state_digest,
        )? {
            return Err(unauthorized());
        }
        Ok(callback)
    }

    async fn finish_login_callback(
        &self,
        app: &App,
        id: Uuid,
        provider: &Provider,
        browser: Option<&str>,
        proof: Result<IdentityProof, AppError>,
    ) -> Result<CallbackCompletion, AppError> {
        let failure = match proof {
            Ok(proof) => match self
                .complete_login(app, id, Some(provider), None, &proof)
                .await
            {
                Ok(completion) => {
                    return Ok(CallbackCompletion {
                        completion,
                        error_kind: None,
                    });
                }
                Err(error) if error.kind() == ErrorKind::Unauthorized => None,
                Err(error) => return Err(error),
            },
            Err(error) => {
                error.log();
                Some(error.kind())
            }
        };
        // Only this request owns the state it consumed before the upstream I/O.
        let mut tx = self.pool.begin().await?;
        app.lock(&mut tx).await?;
        provider
            .lock(&mut tx, app.project, Some(app.application))
            .await?;
        if let Some(kind) = failure {
            match self.login_return(&mut tx, app, id, browser).await {
                Ok(login) => {
                    db::cancel_interaction(&mut tx, app.project, id).await?;
                    tx.commit().await?;
                    let code = if kind == ErrorKind::Unavailable {
                        "provider_unavailable"
                    } else {
                        "provider_error"
                    };
                    return Ok(login.callback_failure(code, kind));
                }
                Err(error) if error.kind() == ErrorKind::Unauthorized => {}
                Err(error) => return Err(error),
            }
        }
        let terminal = db::terminal_interaction(&mut tx, app, id, true).await?;
        if terminal.consumed {
            return Err(unauthorized());
        }
        let (login, _) = self.verify_terminal(app, &terminal, browser)?;
        tx.commit().await?;
        Ok(login.callback_failure("expired", ErrorKind::Unauthorized))
    }

    async fn login_return(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        app: &App,
        id: Uuid,
        browser: Option<&str>,
    ) -> Result<LoginReturn, AppError> {
        let interaction = db::interaction(tx, app, id, true).await?;
        if interaction.expires_at <= self.clock.now() {
            return Err(unauthorized());
        }
        self.login_binding(app, &interaction, browser.ok_or_else(unauthorized)?)?;
        let url = self.interaction_redirect(app, &interaction)?;
        let state = self.memo(app.project, &interaction)?.state;
        Ok(LoginReturn { url, state })
    }

    async fn provider_proof(
        &self,
        (public, project): (&str, Uuid),
        provider: &Provider,
        callback: &Callback,
        state: &str,
        code: &str,
        policy: &EgressPolicy,
    ) -> Result<IdentityProof, AppError> {
        let kind = provider_kind(&provider.method.kind)?;
        let context: &[&[u8]] = &[project.as_bytes(), callback.id.as_bytes()];
        let expected_nonce = if kind == control::ProviderKind::Oidc {
            let nonce = self.nonce(project, callback.id, callback.digest_version, state)?;
            let digest = callback
                .oidc_nonce_digest
                .as_deref()
                .ok_or_else(|| invalid("missing stored nonce"))?;
            if !check_digest(
                &self.keys,
                b"oidc-nonce",
                context,
                callback.digest_version,
                nonce.as_bytes(),
                digest,
            )? {
                return Err(unauthorized());
            }
            Some(nonce)
        } else {
            None
        };
        let verifier = self
            .keys
            .open(b"pkce-verifier", context, &callback.pkce_verifier_envelope)
            .map_err(internal)?;
        let profile = self
            .upstream
            .verify(
                UpstreamProof {
                    kind,
                    options: provider.oidc_options()?,
                    issuer: Url::parse(&provider.method.issuer).map_err(internal)?,
                    client_id: provider.client_id.clone(),
                    client_secret: self.provider_secret(project, provider).await?,
                    expected_tenant_key: provider.expected_tenant_key.clone(),
                    callback_uri: self.callback_uri(public, &provider.method.provider_key)?,
                    required_scopes: provider.scopes.clone(),
                    code: Zeroizing::new(code.to_owned()),
                    pkce_verifier: Zeroizing::new(
                        std::str::from_utf8(&verifier).map_err(internal)?.to_owned(),
                    ),
                    expected_nonce,
                },
                policy,
            )
            .await?;
        let UpstreamIdentity {
            issuer,
            subject,
            name,
            avatar_url,
            locale,
            verified_email,
            preserve_missing_profile,
        } = profile;
        let mut profile = serde_json::json!({"display_name": name, "picture_url": avatar_url.map(|value| value.to_string()), "locale": locale});
        if preserve_missing_profile {
            profile
                .as_object_mut()
                .expect("profile object")
                .retain(|_, value| !value.is_null());
        }
        Ok(IdentityProof {
            issuer,
            subject,
            kind: provider.method.kind.clone(),
            provider: Some(provider.method.id),
            profile,
            email: verified_email
                .as_deref()
                .and_then(|value| canonical_email(value).ok()),
            aliases: vec![],
        })
    }

    async fn provider_secret(
        &self,
        project: Uuid,
        provider: &Provider,
    ) -> Result<Zeroizing<String>, AppError> {
        let id = provider.method.id.to_string();
        let provider_id = ProviderId::new(&provider.secret_provider_id).map_err(internal)?;
        let opener = self
            .custody
            .secret_openers()
            .get(&provider_id)
            .ok_or_else(|| {
                AppError::new(
                    ErrorKind::Unavailable,
                    "provider secret custody unavailable",
                )
            })?;
        let context = ProtectionContext::new(ProtectionContextParts {
            version: ContextVersion::V1,
            deployment_id: self.deployment.clone(),
            scope: Scope::Project(ProjectId::new(project.to_string()).map_err(internal)?),
            material_id: MaterialId::new(&id).map_err(internal)?,
            material_kind: MaterialKind::ConfigurationSecret,
            owner_kind: OwnerKind::new("provider-configuration").map_err(internal)?,
            owner_id: OwnerId::new(&id).map_err(internal)?,
            generation: u64::try_from(provider.secret_generation).map_err(internal)?,
            field_purpose: FieldPurpose::new("client-secret").map_err(internal)?,
            provider_id,
            provider_format_version: ProviderFormatVersion::new(
                u16::try_from(provider.secret_format_version).map_err(internal)?,
            )
            .map_err(internal)?,
        })
        .map_err(internal)?;
        let secret = opener
            .open(OpenSecretRequest {
                context,
                envelope: OpaqueEnvelope::new(provider.secret_envelope.clone())
                    .map_err(internal)?,
            })
            .await
            .map_err(internal)?;
        Ok(Zeroizing::new(
            secret
                .expose(|bytes| std::str::from_utf8(bytes).map(str::to_owned))
                .map_err(internal)?,
        ))
    }

    pub(crate) async fn create_email(
        &self,
        project: &str,
        id: Uuid,
        browser: BrowserProof<'_>,
        input: &runtime::EmailChallengeRequest,
    ) -> Result<EmailChallengeResponse, AppError> {
        let mut tx = self.pool.begin().await?;
        let app = self.interaction_project(&mut tx, project, id).await?;
        app.lock(&mut tx).await?;
        let smtp = db::smtp(&mut tx, app.project).await?;
        let interaction = db::interaction(&mut tx, &app, id, true).await?;
        self.login_proof(&app, &interaction, browser)?;
        let memo = self.memo(app.project, &interaction)?;
        if memo.selected.is_some()
            || !modes(app.otp && memo.otp, app.magic && memo.magic).contains(&input.method)
        {
            return Err(unauthorized());
        }
        let new = self.email_job(
            app.project,
            Target::Login(id),
            &input.email,
            input.method,
            interaction.expires_at,
            input
                .lang
                .as_deref()
                .and_then(HostedLocale::normalize)
                .or(memo.ui_locale)
                .unwrap_or(db::presentation(&mut tx, app.project).await?.default_locale),
        )?;
        let response = EmailChallengeResponse {
            challenge_id: new.id.to_string(),
            expires_at: timestamp(new.expires)?,
        };
        db::insert_email(&mut tx, app.project, &smtp, new).await?;
        tx.commit().await?;
        self.wake.mail();
        Ok(response)
    }

    pub(crate) fn email_job(
        &self,
        project: Uuid,
        target: Target,
        email: &str,
        mode: EmailProofMode,
        deadline: OffsetDateTime,
        lang: HostedLocale,
    ) -> Result<db::NewEmail, AppError> {
        let recipient = canonical_email(email)?;
        let id = Uuid::new_v4();
        let job_id = Uuid::new_v4();
        let context: &[&[u8]] = &[project.as_bytes(), id.as_bytes()];
        let envelope = self
            .keys
            .seal(b"challenge-email", context, recipient.as_bytes())
            .map_err(internal)?;
        let (value, displayed_proof, label) = match mode {
            EmailProofMode::Otp => {
                let code = generate_otp()?;
                (code.clone(), code, "otp")
            }
            EmailProofMode::MagicLink => {
                let token = secret()?;
                let prefix = if matches!(target, Target::Login(_)) {
                    "/auth/email/confirm"
                } else {
                    "/auth/identity-mutations/email/confirm"
                };
                let url = self.hosted(&format!("{prefix}/{id}?lang={}#{token}", lang.as_str()));
                (token, url, "magic_link")
            }
        };
        let (subject, text_body) = super::mail::proof_copy(lang, mode, &displayed_proof);
        let proof = self.digest(b"email-proof", context, value.as_bytes())?;
        let json = Zeroizing::new(
            serde_json::to_vec(
                &serde_json::json!({"message_id": format!("<{job_id}@owlauth.invalid>"),
            "recipient": recipient, "subject": subject, "text_body": text_body}),
            )
            .map_err(internal)?,
        );
        let message = self
            .keys
            .seal(
                b"mail-job-payload",
                &[project.as_bytes(), job_id.as_bytes()],
                &json,
            )
            .map_err(internal)?;
        Ok(db::NewEmail {
            target,
            id,
            method: label,
            lang,
            envelope,
            proof,
            expires: deadline.min(self.clock.now() + EMAIL_TTL),
            job_id,
            message,
        })
    }

    pub(crate) async fn verify_email(
        &self,
        project: &str,
        id: Uuid,
        browser: EmailBrowserProof<'_>,
        proof: PresentedEmail<'_>,
    ) -> Result<Completion, AppError> {
        let mut tx = sessions::read_snapshot(&self.pool).await?;
        let app = self.interaction_project(&mut tx, project, id).await?;
        let interaction = db::interaction(&mut tx, &app, id, false).await?;
        let challenge = db::email(
            &mut tx,
            app.project,
            proof.id,
            Target::Login(id),
            proof.method,
        )
        .await?;
        self.login_email_proof(&app, &interaction, &challenge, browser)?;
        tx.commit().await?;
        if let Some(proof) = self.email_proof(app.project, &challenge, proof.value)? {
            self.complete_login(&app, id, None, Some((&challenge, browser)), &proof)
                .await
        } else {
            let mut tx = self.pool.begin().await?;
            app.lock(&mut tx).await?;
            db::lock_smtp(&mut tx, app.project, &challenge.smtp()?).await?;
            let interaction = db::interaction(&mut tx, &app, id, true).await?;
            let latest = db::email(
                &mut tx,
                app.project,
                challenge.id,
                Target::Login(id),
                &challenge.method,
            )
            .await?;
            self.login_email_proof(&app, &interaction, &latest, browser)?;
            db::finish_email(&mut tx, app.project, challenge.id, false).await?;
            tx.commit().await?;
            Err(unauthorized())
        }
    }

    fn login_email_proof(
        &self,
        app: &App,
        interaction: &Interaction,
        challenge: &Email,
        browser: EmailBrowserProof<'_>,
    ) -> Result<(), AppError> {
        let enabled = match challenge.method.as_str() {
            "otp" => app.otp,
            "magic_link" => app.magic,
            _ => false,
        };
        if !enabled {
            return Err(unauthorized());
        }
        if browser.interaction.is_some_and(|cookie| {
            self.login_proof(
                app,
                interaction,
                BrowserProof {
                    cookie,
                    csrf: browser.csrf,
                },
            )
            .is_ok()
        }) {
            return Ok(());
        }
        let cookie = browser
            .transfer
            .filter(|_| challenge.method == "magic_link")
            .ok_or_else(unauthorized)?;
        let expected = self.transfer_csrf(app.project, interaction.id, challenge, cookie)?;
        if !secret_eq(expected.as_bytes(), browser.csrf.as_bytes()) {
            return Err(unauthorized());
        }
        Ok(())
    }

    fn transfer_csrf(
        &self,
        project: Uuid,
        interaction: Uuid,
        challenge: &Email,
        cookie: &str,
    ) -> Result<String, AppError> {
        let (version, digest) = challenge
            .transfer_digest_version
            .zip(challenge.transfer_digest.as_deref())
            .filter(|_| challenge.transfer_live)
            .ok_or_else(unauthorized)?;
        let context: &[&[u8]] = &[
            project.as_bytes(),
            interaction.as_bytes(),
            challenge.id.as_bytes(),
        ];
        if !check_digest(
            &self.keys,
            b"email-transfer",
            context,
            version,
            check_secret(cookie)?.as_bytes(),
            digest,
        )? {
            return Err(unauthorized());
        }
        self.csrf(b"email-transfer-csrf", context, version, cookie)
    }

    pub(crate) fn email_proof(
        &self,
        project: Uuid,
        challenge: &Email,
        value: &str,
    ) -> Result<Option<IdentityProof>, AppError> {
        let correct_shape = (challenge.method == "otp"
            && value.len() == 6
            && value.bytes().all(|b| b.is_ascii_digit()))
            || (challenge.method == "magic_link" && check_secret(value).is_ok());
        let context: &[&[u8]] = &[project.as_bytes(), challenge.id.as_bytes()];
        if !correct_shape
            || !check_digest(
                &self.keys,
                b"email-proof",
                context,
                challenge.digest_version,
                value.as_bytes(),
                &challenge.proof_digest,
            )?
        {
            return Ok(None);
        }
        let address = self
            .keys
            .open(b"challenge-email", context, &challenge.address_envelope)
            .map_err(internal)?;
        let email = std::str::from_utf8(&address).map_err(internal)?.to_owned();
        let aliases = self
            .keys
            .versions()
            .map(|version| {
                self.keys
                    .digest(
                        version,
                        b"email-lookup",
                        &[project.as_bytes()],
                        email.as_bytes(),
                    )
                    .map(|value| Digest { version, value })
                    .map_err(internal)
            })
            .collect::<Result<_, _>>()?;
        Ok(Some(IdentityProof {
            issuer: identities::EMAIL_ISSUER.into(),
            subject: Uuid::new_v4().to_string(),
            kind: "email".into(),
            provider: None,
            profile: serde_json::json!({}),
            email: Some(email),
            aliases,
        }))
    }

    async fn complete_login(
        &self,
        app: &App,
        id: Uuid,
        provider: Option<&Provider>,
        email: Option<(&Email, EmailBrowserProof<'_>)>,
        proof: &IdentityProof,
    ) -> Result<Completion, AppError> {
        // If another first login installed the same identity between lookup and insert, retry
        // the local transaction once with the already-verified proof, never the upstream RPC.
        for attempt in 0..2 {
            let mut tx = self.pool.begin().await?;
            app.lock(&mut tx).await?;
            if let Some(provider) = provider {
                provider
                    .lock(&mut tx, app.project, Some(app.application))
                    .await?;
            }
            if let Some((email, _)) = email {
                db::lock_smtp(&mut tx, app.project, &email.smtp()?).await?;
            }
            let owner = match identities::resolve(&mut tx, &self.keys, app.project, proof).await {
                Err(error) if attempt == 0 && error.kind() == ErrorKind::Conflict => {
                    tx.rollback().await?;
                    continue;
                }
                result => result?,
            };
            let browser_secret = secret()?;
            let digest = self.digest(
                b"browser-session",
                &[app.project.as_bytes()],
                browser_secret.as_bytes(),
            )?;
            let browser = db::create_browser(
                &mut tx,
                app,
                owner.user_id,
                owner.revision,
                digest,
                self.clock.now() + Duration::seconds(i64::from(app.browser_ttl)),
            )
            .await?;
            let interaction = db::interaction(&mut tx, app, id, true).await?;
            if provider.is_some() && interaction.expires_at <= self.clock.now() {
                return Err(unauthorized());
            }
            if let Some((email, browser)) = email {
                let latest = db::email(
                    &mut tx,
                    app.project,
                    email.id,
                    Target::Login(id),
                    &email.method,
                )
                .await?;
                self.login_email_proof(app, &interaction, &latest, browser)?;
                db::finish_email(&mut tx, app.project, email.id, true).await?;
            }
            let url = self
                .handoff(
                    &mut tx,
                    app,
                    &interaction,
                    owner.user_id,
                    owner.revision,
                    browser,
                )
                .await?;
            tx.commit().await?;
            self.wake.webhook();
            return Ok(Completion {
                url,
                browser_cookie: Some(format!("{}.{browser_secret}", digest.version)),
                last_used: provider
                    .map(|provider| LastUsedMethod::provider(provider.method.provider_key.clone()))
                    .or_else(|| match email?.0.method.as_str() {
                        "otp" => Some(LastUsedMethod::email(EmailProofMode::Otp)),
                        "magic_link" => Some(LastUsedMethod::email(EmailProofMode::MagicLink)),
                        _ => None,
                    }),
            });
        }
        Err(unauthorized())
    }

    pub(crate) async fn reuse(
        &self,
        project: &str,
        id: Uuid,
        proof: BrowserProof<'_>,
        browser: &BrowserCookie,
    ) -> Result<Completion, AppError> {
        let mut tx = self.pool.begin().await?;
        let app = self.interaction_project(&mut tx, project, id).await?;
        app.lock(&mut tx).await?;
        let browser = self
            .browser(&mut tx, app.project, browser)
            .await?
            .ok_or_else(unauthorized)?;
        sessions::lock_user(&mut tx, app.project, browser.user_id, browser.user_revision).await?;
        sessions::lock_browser(
            &mut tx,
            Owner {
                project_id: app.project,
                application_id: app.application,
                user_id: browser.user_id,
                browser_session_id: Some(browser.id),
                project_revision: app.project_revision,
                application_revision: app.application_revision,
                user_revision: browser.user_revision,
                browser_revision: Some(browser.security_revision),
            },
            sessions::BrowserValidity::Live,
        )
        .await?;
        let interaction = db::interaction(&mut tx, &app, id, true).await?;
        self.login_proof(&app, &interaction, proof)?;
        if self.memo(app.project, &interaction)?.selected.is_some() {
            return Err(unauthorized());
        }
        let target = Target::Login(id);
        if db::method_selected(&mut tx, app.project, target, true).await?
            || db::method_selected(&mut tx, app.project, target, false).await?
        {
            return Err(unauthorized());
        }
        db::refresh_browser_idle(&mut tx, app.project, browser.id).await?;
        let url = self
            .handoff(
                &mut tx,
                &app,
                &interaction,
                browser.user_id,
                browser.user_revision,
                browser.id,
            )
            .await?;
        tx.commit().await?;
        Ok(Completion {
            url,
            browser_cookie: None,
            last_used: None,
        })
    }

    async fn handoff(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        app: &App,
        interaction: &Interaction,
        user: Uuid,
        rev: i64,
        browser: Uuid,
    ) -> Result<String, AppError> {
        let id = interaction.id;
        let memo = self.memo(app.project, interaction)?;
        let mut url = self.interaction_redirect(app, interaction)?;
        let code = secret()?;
        let digest = self.digest(
            b"handoff-code",
            &[app.project.as_bytes(), id.as_bytes()],
            code.as_bytes(),
        )?;
        db::finish_interaction(tx, app, id, user, rev, browser, digest).await?;
        url.query_pairs_mut()
            .append_pair("handoff_code", &format!("{id}.{code}"))
            .append_pair("state", &memo.state);
        Ok(url.to_string())
    }

    pub(crate) fn browser_cookie(&self, cookie: Option<&str>) -> BrowserCookie {
        let Some((version, value)) = cookie.and_then(|cookie| cookie.split_once('.')) else {
            return BrowserCookie::None;
        };
        let Ok(version) = version.parse::<i32>() else {
            return BrowserCookie::None;
        };
        if !self.keys.versions().any(|readable| readable == version) {
            return BrowserCookie::Retired;
        }
        if check_secret(value).is_err() {
            return BrowserCookie::None;
        }
        BrowserCookie::Present {
            version,
            secret: value.to_owned(),
        }
    }

    pub(crate) async fn browser(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: Uuid,
        cookie: &BrowserCookie,
    ) -> Result<Option<db::Browser>, AppError> {
        let BrowserCookie::Present { version, secret } = cookie else {
            return Ok(None);
        };
        let derived = self.keys.digest(
            *version,
            b"browser-session",
            &[project.as_bytes()],
            secret.as_bytes(),
        );
        match derived {
            Ok(value) => {
                db::lookup_browser(
                    tx,
                    project,
                    Digest {
                        version: *version,
                        value,
                    },
                )
                .await
            }
            Err(CryptoError::UnknownVersion) => Ok(None),
            Err(cause) => Err(internal(cause)),
        }
    }

    pub(crate) fn hosted(&self, path: &str) -> String {
        format!("{}{path}", self.origin.as_str().trim_end_matches('/'))
    }

    fn callback_uri(&self, project: &str, provider: &str) -> Result<Url, AppError> {
        let mut url = self.origin.clone();
        url.path_segments_mut()
            .map_err(|()| invalid("invalid runtime URL"))?
            .pop_if_empty()
            .extend(["projects", project, "auth", "callback", provider]);
        Ok(url)
    }

    pub(crate) fn csrf(
        &self,
        purpose: &[u8],
        context: &[&[u8]],
        version: i32,
        cookie: &str,
    ) -> Result<String, AppError> {
        let value = self
            .keys
            .digest(version, purpose, context, cookie.as_bytes())
            .map_err(internal)?;
        Ok(URL_SAFE_NO_PAD.encode(value))
    }

    pub(crate) fn login_proof(
        &self,
        app: &App,
        interaction: &Interaction,
        presented: BrowserProof<'_>,
    ) -> Result<(), AppError> {
        let version = self.login_binding(app, interaction, presented.cookie)?;
        let expected = self.csrf(
            b"interaction-csrf",
            &[app.project.as_bytes(), interaction.id.as_bytes()],
            version,
            presented.cookie,
        )?;
        if !secret_eq(expected.as_bytes(), presented.csrf.as_bytes()) {
            return Err(unauthorized());
        }
        Ok(())
    }

    fn login_binding(
        &self,
        app: &App,
        interaction: &Interaction,
        cookie: &str,
    ) -> Result<i32, AppError> {
        let version = interaction
            .browser_binding_version
            .ok_or_else(unauthorized)?;
        let digest = interaction
            .browser_binding_digest
            .as_deref()
            .ok_or_else(unauthorized)?;
        if !check_digest(
            &self.keys,
            b"interaction-binding",
            &[app.project.as_bytes(), interaction.id.as_bytes()],
            version,
            check_secret(cookie)?.as_bytes(),
            digest,
        )? {
            return Err(unauthorized());
        }
        Ok(version)
    }

    fn memo(&self, project: Uuid, interaction: &Interaction) -> Result<Memo, AppError> {
        let (encoded, purpose) = interaction
            .client_state
            .strip_prefix(PINNED_MEMO_PREFIX)
            .map_or(
                (interaction.client_state.as_str(), LEGACY_MEMO_PURPOSE),
                |encoded| (encoded, PINNED_MEMO_PURPOSE),
            );
        let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(internal)?;
        let data = self
            .keys
            .open(
                purpose,
                &[project.as_bytes(), interaction.id.as_bytes()],
                &bytes,
            )
            .map_err(internal)?;
        serde_json::from_slice(&data).map_err(internal)
    }

    async fn interaction_project(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: &str,
        id: Uuid,
    ) -> Result<App, AppError> {
        let app = db::interaction_app(tx, id).await?;
        if app.project_public != project {
            return Err(unauthorized());
        }
        Ok(app)
    }

    fn nonce(
        &self,
        project: Uuid,
        state_id: Uuid,
        version: i32,
        state: &str,
    ) -> Result<String, AppError> {
        // Derived with a purpose-separated key and transaction context so the proof is
        // independently unpredictable, yet only its digest needs storing across redirects.
        self.csrf(
            b"oidc-nonce-derive",
            &[project.as_bytes(), state_id.as_bytes()],
            version,
            state,
        )
    }

    fn interaction_redirect(&self, app: &App, interaction: &Interaction) -> Result<Url, AppError> {
        if !app.redirect_uris.contains(&interaction.redirect_uri) {
            return Err(unauthorized());
        }
        self.redirect(&interaction.redirect_uri)
    }

    pub(crate) async fn active_presentation(
        &self,
        project: &str,
    ) -> Result<HostedPresentation, AppError> {
        let mut tx = sessions::read_snapshot(&self.pool).await?;
        let id = db::project_id(&mut tx, project).await?;
        db::presentation(&mut tx, id).await
    }

    pub(crate) fn redirect(&self, value: &str) -> Result<Url, AppError> {
        let url = Url::parse(value).map_err(|_| invalid("invalid application redirect"))?;
        if url.cannot_be_a_base()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || !matches!(url.scheme(), "https" | "http")
            || (url.scheme() == "http"
                && !(self.origin.scheme() == "http"
                    && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))))
            || url
                .query_pairs()
                .any(|(key, _)| matches!(key.as_ref(), "handoff_code" | "state"))
        {
            return Err(invalid("invalid application redirect"));
        }
        Ok(url)
    }

    pub(crate) fn application_origin(
        &self,
        app: &App,
        origin: Option<&str>,
    ) -> Result<(), AppError> {
        if let Some(origin) = origin
            && self.origin.origin().ascii_serialization() != origin
            && !app.allowed_origins.iter().any(|allowed| allowed == origin)
        {
            return Err(AppError::new(
                ErrorKind::Forbidden,
                "invalid application origin",
            ));
        }
        Ok(())
    }
}

pub(crate) fn provider_kind(value: &str) -> Result<control::ProviderKind, AppError> {
    match value {
        "oidc" => Ok(control::ProviderKind::Oidc),
        "github" => Ok(control::ProviderKind::Github),
        "feishu" => Ok(control::ProviderKind::Feishu),
        _ => Err(AppError::new(
            ErrorKind::Internal,
            "invalid stored provider kind",
        )),
    }
}

pub(crate) fn provider_brand(kind: control::ProviderKind, issuer: &str) -> Option<String> {
    match kind {
        control::ProviderKind::Oidc
            if matches!(
                issuer,
                "https://accounts.google.com" | "https://accounts.google.com/"
            ) =>
        {
            Some("google".into())
        }
        control::ProviderKind::Feishu => crate::providers::feishu::Region::from_issuer(issuer)
            .map(|region| region.brand().into()),
        _ => None,
    }
}

pub(crate) fn public_methods(methods: &[Method]) -> Result<Vec<PublicProvider>, AppError> {
    methods
        .iter()
        .map(|m| {
            let kind = provider_kind(&m.kind)?;
            Ok(PublicProvider {
                key: m.provider_key.clone(),
                display_name: m.display_name.clone(),
                brand: provider_brand(kind, &m.issuer),
                kind: match kind {
                    control::ProviderKind::Oidc => runtime::ProviderKind::Oidc,
                    control::ProviderKind::Github => runtime::ProviderKind::Github,
                    control::ProviderKind::Feishu => runtime::ProviderKind::Feishu,
                },
            })
        })
        .collect()
}

#[test]
fn runtime_provider_brand_comes_only_from_the_canonical_oidc_issuer() {
    let methods = [
        ("work", "oidc", "https://accounts.google.com"),
        ("personal", "oidc", "https://accounts.google.com/"),
        ("google", "oidc", "https://accounts.google.com.example.com"),
        ("google", "oidc", "https://accounts.google.com/other"),
        ("google", "github", "https://accounts.google.com"),
    ]
    .map(|(key, kind, issuer)| Method {
        id: Uuid::nil(),
        provider_key: key.into(),
        kind: kind.into(),
        display_name: "Google".into(),
        issuer: issuer.into(),
        security_revision: 1,
    });
    let public = serde_json::to_value(public_methods(&methods).unwrap()).unwrap();
    for (i, method) in public.as_array().unwrap().iter().enumerate() {
        assert!(method.get("issuer").is_none());
        if i < 2 {
            assert_eq!(method["brand"], "google");
            assert_eq!(method["kind"], "oidc");
        } else {
            assert!(method.get("brand").is_none());
        }
    }
}

pub(crate) fn modes(otp: bool, magic: bool) -> Vec<EmailProofMode> {
    [
        (otp, EmailProofMode::Otp),
        (magic, EmailProofMode::MagicLink),
    ]
    .into_iter()
    .filter_map(|(enabled, mode)| enabled.then_some(mode))
    .collect()
}

pub(crate) fn invalid(label: &'static str) -> AppError {
    AppError::new(ErrorKind::Invalid, label)
}

fn canonical_email(value: &str) -> Result<String, AppError> {
    let value = value.trim_ascii();
    let (local, domain) = value
        .split_once('@')
        .ok_or_else(|| invalid("invalid email address"))?;
    if value.len() > 254
        || local.is_empty()
        || local.len() > 64
        || domain.is_empty()
        || domain.len() > 253
        || domain.contains('@')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>'))
    {
        return Err(invalid("invalid email address"));
    }
    Ok(value.to_ascii_lowercase())
}

fn generate_otp() -> Result<String, AppError> {
    const SPAN: u32 = 1_000_000;
    const MAX: u32 = u32::MAX - (u32::MAX % SPAN);
    loop {
        let mut bytes = [0; 4];
        getrandom::fill(&mut bytes).map_err(internal)?;
        let number = u32::from_be_bytes(bytes);
        if number < MAX {
            return Ok(format!("{:06}", number % SPAN));
        }
    }
}

pub(crate) struct PresentedEmail<'a> {
    pub id: Uuid,
    pub method: &'static str,
    pub value: &'a str,
}

#[derive(Serialize)]
pub(crate) struct MagicPage {
    pub mutation: bool,
    pub project_public_id: String,
    pub project_name: String,
    pub action: String,
    pub csrf: String,
    pub challenge_id: String,
    pub after: Option<String>,
    pub presentation: HostedPresentation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui_locale: Option<HostedLocale>,
}

#[derive(sqlx::FromRow)]
struct MagicContext {
    project_id: Uuid,
    project: String,
    project_name: String,
    interaction_id: Option<Uuid>,
    mutation_slot_id: Option<Uuid>,
    lang: Option<String>,
}

impl Runtime {
    pub(crate) async fn magic_page(
        &self,
        challenge: Uuid,
        mutation: bool,
        cookie: Option<&str>,
        transfer: Option<&str>,
    ) -> Result<(MagicPage, Option<String>), AppError> {
        let mut tx = self.pool.begin().await?;
        let row: MagicContext = sqlx::query_as(
            "SELECT c.project_id,p.public_id AS project,p.name AS project_name,c.interaction_id,c.mutation_slot_id,c.lang
             FROM email_challenges c JOIN projects p ON p.id=c.project_id
             WHERE c.id=$1 AND c.method='magic_link' AND c.expires_at>now() AND c.consumed_at IS NULL AND c.attempts<5 AND p.status='active'")
            .bind(challenge).fetch_optional(&mut *tx).await?.ok_or_else(unauthorized)?;
        let MagicContext {
            project_id,
            project,
            project_name,
            interaction_id,
            mutation_slot_id,
            lang,
        } = row;
        let (action, csrf, after, issued) = match (mutation, interaction_id, mutation_slot_id) {
            (false, Some(id), None) => {
                let app = self.interaction_project(&mut tx, &project, id).await?;
                if !app.magic {
                    return Err(unauthorized());
                }
                app.lock(&mut tx).await?;
                let interaction = db::interaction(&mut tx, &app, id, true).await?;
                let (csrf, issued) = self
                    .login_magic_binding(&mut tx, &app, &interaction, challenge, cookie, transfer)
                    .await?;
                (
                    format!("/v1/projects/{project}/auth/interactions/{id}/email/magic/confirm"),
                    csrf,
                    None,
                    issued,
                )
            }
            (true, None, Some(slot)) => {
                let cookie = cookie.ok_or_else(unauthorized)?;
                let intent = self
                    .mutation_slot(&mut tx, project_id, slot, cookie)
                    .await?;
                let id = intent.id;
                let csrf = self.csrf(
                    b"mutation-csrf",
                    &[project_id.as_bytes(), id.as_bytes()],
                    intent.bootstrap_digest_version,
                    cookie,
                )?;
                (
                    format!(
                        "/v1/projects/{project}/auth/identity-mutations/{id}/slots/{slot}/email/magic/confirm"
                    ),
                    csrf,
                    Some(format!("/auth/identity-mutations/{id}")),
                    None,
                )
            }
            _ => return Err(unauthorized()),
        };
        let presentation = db::presentation(&mut tx, project_id).await?;
        tx.commit().await?;
        Ok((
            MagicPage {
                mutation,
                project_public_id: project,
                project_name,
                action,
                csrf,
                challenge_id: challenge.to_string(),
                after,
                presentation,
                ui_locale: lang.as_deref().and_then(HostedLocale::normalize),
            },
            issued,
        ))
    }

    async fn login_magic_binding(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        app: &App,
        interaction: &Interaction,
        challenge: Uuid,
        cookie: Option<&str>,
        transfer: Option<&str>,
    ) -> Result<(String, Option<String>), AppError> {
        let id = interaction.id;
        let project = app.project;
        if let Some((cookie, version)) = cookie.and_then(|cookie| {
            self.login_binding(app, interaction, cookie)
                .ok()
                .map(|version| (cookie, version))
        }) {
            let csrf = self.csrf(
                b"interaction-csrf",
                &[project.as_bytes(), id.as_bytes()],
                version,
                cookie,
            )?;
            return Ok((csrf, None));
        }
        if let Some(token) = transfer {
            let email = db::email(tx, project, challenge, Target::Login(id), "magic_link").await?;
            if let Ok(csrf) = self.transfer_csrf(project, id, &email, token) {
                return Ok((csrf, None));
            }
        }
        let transfer = secret()?;
        let context: &[&[u8]] = &[project.as_bytes(), id.as_bytes(), challenge.as_bytes()];
        let digest = self.digest(b"email-transfer", context, transfer.as_bytes())?;
        db::bind_email_transfer(tx, project, id, challenge, digest).await?;
        let csrf = self.csrf(b"email-transfer-csrf", context, digest.version, &transfer)?;
        Ok((csrf, Some(transfer)))
    }
}

//! Browser and public Project Runtime HTTP contracts.
use crate::{
    contract::Contract,
    presentation::{HostedLocale, HostedPresentation},
};

values!(ProviderKind {
    Oidc,
    Github,
    Feishu
});
values!(EmailProofMode { Otp, MagicLink });
values!(LastUsedKind { Provider, Email });
values!(InteractionStatus {
    Started,
    Verified,
    Consumed,
    Cancelled
});
values!(MutationKind {
    Link,
    Unlink,
    Merge
});
values!(MutationStatus {
    Pending,
    Confirmed,
    Cancelled
});
values!(SlotPurpose {
    ExistingIdentity,
    NewIdentity
});

response!(RuntimeError {
    code: String,
    message: String,
    request_id: String
});
response!(PublicProvider {
    key: String,
    display_name: String,
    kind: ProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")] brand: Option<String>,
});
response!(PublicApplicationConfig {
    project_id: String, application_id: String, application_name: String,
    providers: Vec<PublicProvider>, email_proof_modes: Vec<EmailProofMode>,
});

#[derive(Clone, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub alg: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub kid: String,
    pub x: String,
}
response!(JwksDocument { keys: Vec<PublicJwk> });

request!(LoginStartRequest {
    application_id: String,
    publishable_key: String,
    redirect_uri: String,
    pkce_challenge: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] ui_locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] provider_key: Option<String>,
});
response!(LoginStartResponse {
    hosted_url: String,
    expires_at: String
});
response!(LastUsedMethod {
    kind: LastUsedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")] provider_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] email_mode: Option<EmailProofMode>,
});

impl LastUsedMethod {
    #[must_use]
    pub fn provider(key: String) -> Self {
        Self {
            kind: LastUsedKind::Provider,
            provider_key: Some(key),
            email_mode: None,
        }
    }

    #[must_use]
    pub fn email(mode: EmailProofMode) -> Self {
        Self {
            kind: LastUsedKind::Email,
            provider_key: None,
            email_mode: Some(mode),
        }
    }
}

response!(InteractionBootstrap {
    project_public_id: String,
    project_name: String,
    interaction_id: String, application_id: String, application_name: String,
    status: InteractionStatus, providers: Vec<PublicProvider>, email_proof_modes: Vec<EmailProofMode>,
    session_reuse_available: bool, csrf: String, expires_at: String,
    presentation: HostedPresentation,
    #[serde(skip_serializing_if = "Option::is_none")] ui_locale: Option<HostedLocale>,
    #[serde(skip_serializing_if = "Option::is_none")] selected_provider_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] last_used_method: Option<LastUsedMethod>,
});
request!(SelectProviderRequest {
    provider_key: String,
    csrf: String
});
response!(NavigationResponse { url: String });
request!(EmailChallengeRequest {
    email: String,
    method: EmailProofMode,
    csrf: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] lang: Option<String>,
});
response!(EmailChallengeResponse {
    challenge_id: String,
    expires_at: String
});
request!(OtpVerifyRequest {
    challenge_id: String,
    #[schema(write_only)]
    code: String,
    csrf: String,
});
request!(MagicConfirmRequest {
    challenge_id: String,
    #[schema(write_only)]
    transfer_token: String,
    csrf: String,
});
request!(BrowserAction { csrf: String });
request!(HandoffExchangeRequest {
    application_id: String,
    #[schema(write_only)]
    handoff_code: String,
    #[schema(write_only)]
    pkce_verifier: String,
});
request!(RefreshRequest {
    application_id: String,
    #[schema(write_only)]
    refresh_token: String
});
response!(SessionTokens {
    access_token: String,
    refresh_token: String,
    token_type: String,
    expires_in: u32,
    session_expires_at: String,
});
response!(SessionGrant {
    #[serde(flatten)] tokens: SessionTokens,
    /// Whether this session can extend its inactivity deadline via explicit renewal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    idle_renewal_available: Option<bool>,
});
response!(UserProjection {
    user_id: String, revision: i64, display_name: Option<String>,
    picture_url: Option<String>, locale: Option<String>, verified_email: Option<String>,
});
response!(CurrentUserResponse {
    project_id: String,
    application_id: String,
    user_id: String,
    projection: UserProjection,
    authenticated_at: String,
    session_expires_at: String,
});
request!(BrowserLogoutPrepareRequest {
    redirect_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] ui_locale: Option<String>,
});
response!(BrowserLogoutPreparation {
    hosted_url: String,
    expires_at: String
});
response!(BrowserLogoutBootstrap {
    project_public_id: String,
    project_name: String,
    preparation_id: String,
    csrf: String,
    expires_at: String,
    presentation: HostedPresentation,
    #[serde(skip_serializing_if = "Option::is_none")] ui_locale: Option<HostedLocale>,
});
response!(MutationSlot {
    id: String,
    purpose: SlotPurpose,
    verified: bool,
});
response!(MutationBootstrap {
    project_public_id: String,
    project_name: String,
    intent_id: String, kind: MutationKind, status: MutationStatus,
    slots: Vec<MutationSlot>, providers: Vec<PublicProvider>, email_proof_modes: Vec<EmailProofMode>,
    csrf: String, expires_at: String,
    presentation: HostedPresentation,
});
response!(MutationResult {
    intent_id: String, status: MutationStatus, surviving_user_id: Option<String>,
});
response!(MutationSlotResult { slot: MutationSlot });

/// Returns the public Runtime document, without Server API or Control credentials or schemas.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut api = Contract::new::<RuntimeError>("application/json");
    api.bearer("project_access_token");
    api.cookie("interaction_cookie", "owl_interaction");
    api.cookie("identity_proof_cookie", "owl_identity_proof");
    api.cookie("logout_cookie", "owl_logout");
    let browser = Some("interaction_cookie");
    let proof = Some("identity_proof_cookie");
    let logout = Some("logout_cookie");
    let token = Some("project_access_token");
    routes!(api;
        Get "/v1/projects/{project_public_id}/auth/config", "getPublicApplicationConfig", None, "200", _ => PublicApplicationConfig, &[("application_id", true)][..];
        Get "/projects/{project_public_id}/.well-known/jwks.json", "getJwks", None, "200", _ => JwksDocument;
        Post "/v1/projects/{project_public_id}/auth/login/start", "startLogin", None, "201", LoginStartRequest => LoginStartResponse;
        Get "/auth/interactions/{interaction}", "bootstrapInteraction", None, "200", _ => InteractionBootstrap;
        Post "/v1/projects/{project_public_id}/auth/interactions/{interaction}/provider", "selectProvider", browser, "200", SelectProviderRequest => NavigationResponse;
        Post "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/challenges", "createEmailChallenge", browser, "202", EmailChallengeRequest => EmailChallengeResponse;
        Post "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/otp/verify", "verifyEmailOtp", browser, "200", OtpVerifyRequest => NavigationResponse;
        Get "/auth/email/confirm/{challenge_id}", "openEmailMagicLink", None, "200", _ => _;
        Post "/v1/projects/{project_public_id}/auth/interactions/{interaction}/email/magic/confirm", "confirmEmailMagicLink", browser, "200", MagicConfirmRequest => NavigationResponse;
        Post "/v1/projects/{project_public_id}/auth/interactions/{interaction}/session/reuse", "reuseBrowserSession", browser, "200", BrowserAction => NavigationResponse;
        Get "/projects/{project_public_id}/auth/callback/{provider_key}", "providerCallback", None, "303", _ => _, &[("state", true), ("code", false), ("error", false)][..];
        Post "/v1/projects/{project_public_id}/auth/handoff/exchange", "exchangeHandoff", None, "200", HandoffExchangeRequest => SessionGrant;
        Post "/v1/projects/{project_public_id}/auth/sessions/refresh", "refreshSession", None, "200", RefreshRequest => SessionGrant;
        Post "/v1/projects/{project_public_id}/auth/sessions/renew", "renewSession", None, "200", RefreshRequest => SessionGrant;
        Get "/v1/projects/{project_public_id}/auth/users/me", "getCurrentUser", token, "200", _ => CurrentUserResponse;
        Post "/v1/projects/{project_public_id}/auth/sessions/logout", "logoutSession", token, "204", _ => _;
        Post "/v1/projects/{project_public_id}/auth/browser-logout/prepare", "prepareBrowserLogout", token, "201", BrowserLogoutPrepareRequest => BrowserLogoutPreparation;
        Get "/auth/browser-logout/{preparation}", "bootstrapBrowserLogout", None, "200", _ => BrowserLogoutBootstrap;
        Post "/v1/projects/{project_public_id}/auth/browser-logout/{preparation}/confirm", "confirmBrowserLogout", logout, "200", BrowserAction => NavigationResponse;
        Get "/auth/identity-mutations/{intent}", "bootstrapIdentityMutation", None, "200", _ => MutationBootstrap;
        Post "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/provider", "selectIdentityProofProvider", proof, "200", SelectProviderRequest => NavigationResponse;
        Post "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/challenges", "createIdentityProofEmailChallenge", proof, "202", EmailChallengeRequest => EmailChallengeResponse;
        Post "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/otp/verify", "verifyIdentityProofOtp", proof, "200", OtpVerifyRequest => MutationSlotResult;
        Get "/auth/identity-mutations/email/confirm/{challenge_id}", "openIdentityProofMagicLink", None, "200", _ => _;
        Post "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/slots/{slot}/email/magic/confirm", "confirmIdentityProofMagicLink", proof, "200", MagicConfirmRequest => MutationSlotResult;
        Post "/v1/projects/{project_public_id}/auth/identity-mutations/{intent}/confirm", "confirmIdentityMutation", proof, "200", BrowserAction => MutationResult;
    );
    let mut document = api.finish("OwlAuth Runtime API");
    if let Some(bootstrap) = document
        .paths
        .paths
        .get_mut("/auth/interactions/{interaction}")
        .and_then(|item| item.get.as_mut())
    {
        use utoipa::{
            PartialSchema,
            openapi::{ResponseBuilder, header::Header},
        };
        bootstrap.responses.responses.insert("303".into(), ResponseBuilder::new()
            .description("A pinned browser login continues to its provider, or a verified failed or expired login returns to its registered Application callback")
            .header("Location", Header::new(String::schema()))
            .build().into());
    }
    if let Some(callback) = document
        .paths
        .paths
        .get_mut("/projects/{project_public_id}/auth/callback/{provider_key}")
        .and_then(|item| item.get.as_mut())
    {
        use utoipa::{
            PartialSchema,
            openapi::{Content, ResponseBuilder},
        };
        callback.responses.responses.insert(
            "200".into(),
            ResponseBuilder::new()
                .description("The browser revisits an already completed login")
                .content("text/html", Content::new(Some(String::schema())))
                .build()
                .into(),
        );
    }
    for path in [
        "/auth/interactions/{interaction}",
        "/auth/browser-logout/{preparation}",
        "/auth/identity-mutations/{intent}",
        "/auth/email/confirm/{challenge_id}",
        "/auth/identity-mutations/email/confirm/{challenge_id}",
    ] {
        use utoipa::openapi::{Content, RefOr, schema::Type};
        let response = document
            .paths
            .paths
            .get_mut(path)
            .and_then(|item| item.get.as_mut())
            .and_then(|op| op.responses.responses.get_mut("200"));
        let Some(RefOr::T(response)) = response else {
            unreachable!("declared hosted GET")
        };
        response.content.insert(
            "text/html".into(),
            Content::new(Some(utoipa::openapi::Object::with_type(Type::String))),
        );
    }
    document
}

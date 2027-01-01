//! Operator-only Control HTTP contracts, also the source for Control `MCP` operations.
use crate::contract::{Contract, PAGINATION};

values!(ProjectStatus {
    Active,
    Disabled,
    Deleting
});
values!(ResourceStatus { Active, Disabled });
values!(ProviderKind {
    Oidc,
    Github,
    Feishu
});
values!(PkceMetadataPolicy {
    RequireS256Metadata,
    OperatorVerifiedS256
});
values!(TokenEndpointAuthMethod {
    Auto,
    ClientSecretBasic,
    ClientSecretPost
});
values!(ProviderPkceMetadata {
    S256,
    Omitted,
    Unsupported
});
values!(ProviderEndpointKind {
    Authorization,
    Token,
    Jwks,
    Userinfo
});
values!(ProviderPreflightStage {
    Discovery,
    Authorization,
    Token,
    Jwks,
    Userinfo,
    Configuration
});
values!(ProviderPreflightReason {
    InvalidConfiguration,
    BlockedEgress,
    UpstreamUnavailable,
    InvalidDiscovery,
    IssuerMismatch,
    AuthorizationCodeUnsupported,
    NoSupportedSigningAlgorithm,
    PkceMetadataOmitted,
    PkceS256Unsupported,
    TokenAuthMethodUnsupported,
    InvalidSigningKeys,
    NoSupportedSigningKey
});
values!(EgressMode {
    AllowAll,
    Allowlist
});
values!(SigningKeyStatus {
    Pending,
    Active,
    VerifyOnly,
    Revoked
});
values!(SmtpStatus {
    Draft,
    Active,
    Disabled,
    Compromised
});
values!(SmtpTlsMode {
    ImplicitTls,
    Starttls
});
values!(TestStatus { Succeeded, Failed });
values!(UserStatus {
    Active,
    Disabled,
    Merged
});
values!(IdentityKind {
    Oidc,
    Github,
    Feishu,
    Email
});
values!(SessionKind {
    Application,
    Browser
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
values!(WebhookStatus {
    Draft,
    Active,
    Disabled
});
values!(DeliveryStatus {
    Pending,
    Sending,
    Delivered,
    Failed,
    Cancelled
});

response!(ProblemDetails {
    #[serde(rename = "type")]
    type_uri: String,
    code: String,
    title: String,
    status: u16,
    detail: String,
    request_id: String,
});
response!(ServiceDescriptor {
    schema_version: String, product: String, instance_id: String, api_base_url: String,
    api_versions: Vec<String>, credential_class: String, mcp_url: Option<String>,
});
response!(SystemCapabilities { deployment_id: String, api_version: String, auth_url: String, capabilities: Vec<String> });

request!(DrainMaintenance { max_items: Option<u32> });
response!(MaintenanceDrainReport {
    mail_processed: u64, webhooks_processed: u64, signing_key_operations_processed: u64,
    deleting_projects_processed: u64, next_due_at: Option<String>,
});
request!(PruneMaintenance { batch_size: Option<u32> });
response!(MaintenancePruneReport {
    auth_interactions: u64,
    identity_mutation_intents: u64,
    email_challenges: u64,
    provider_callback_states: u64,
    browser_logout_preparations: u64,
    refresh_token_generations: u64,
    application_sessions: u64,
    project_browser_sessions: u64,
    mail_jobs: u64,
    webhook_deliveries: u64,
    webhook_events: u64,
    control_idempotency_records: u64,
});

pub use crate::presentation::{AccentTheme, ColorScheme, HostedLocale, SurfaceStyle};

request!(ProjectPresentationUpdate {
    accent_theme: AccentTheme,
    color_scheme: ColorScheme,
    surface_style: SurfaceStyle,
    show_powered_by: bool,
    default_locale: HostedLocale,
    expected_revision: i64,
});
response!(ProjectPresentation {
    accent_theme: AccentTheme,
    color_scheme: ColorScheme,
    surface_style: SurfaceStyle,
    show_powered_by: bool,
    default_locale: HostedLocale,
    presentation_revision: i64,
});

request!(CreateProject { name: String, belongs_to: Option<String> });
request!(UpdateProject { name: String, belongs_to: Option<String>, expected_revision: i64 });
request!(RevisionRequest {
    expected_revision: i64
});
response!(Project {
    id: String, public_id: String, name: String, belongs_to: Option<String>, status: ProjectStatus,
    revision: i64, deletion_requested_at: Option<String>, created_at: String, updated_at: String,
});
page!(Projects, Project);
response!(ProjectOverview {
    project: Project,
    application_count: u64,
    provider_count: u64,
    user_count: u64,
    #[serde(default)]
    redirect_configured: bool,
    #[serde(default)]
    login_configured: bool,
    #[serde(default)]
    integration_keys_available: bool,
});
request!(ProjectPolicyUpdate {
    access_token_ttl_seconds: u32,
    application_session_ttl_seconds: u32,
    browser_session_ttl_seconds: u32,
    expected_revision: i64
});
response!(ProjectPolicy {
    access_token_ttl_seconds: u32,
    application_session_ttl_seconds: u32,
    browser_session_ttl_seconds: u32,
    revision: i64
});

request!(CreateApplication { name: String, allowed_origins: Vec<String>, redirect_uris: Vec<String>, projection_fields: Vec<String> });
request!(UpdateApplication {
    name: String,
    expected_revision: i64
});
request!(ApplicationConfigurationUpdate { allowed_origins: Vec<String>, redirect_uris: Vec<String>, projection_fields: Vec<String>, expected_revision: i64 });
response!(ApplicationConfiguration { allowed_origins: Vec<String>, redirect_uris: Vec<String>, projection_fields: Vec<String>, revision: i64 });
request!(ApplicationSessionPolicyUpdate {
    /// Set an idle window to opt in; omit it to use fixed sessions.
    idle_window_seconds: Option<u32>,
    /// An explicit total lifetime. If absent, use the Project lifetime unless unbounded is selected.
    absolute_lifetime_seconds: Option<u32>,
    unbounded: bool,
    expected_revision: i64,
});
response!(ApplicationSessionPolicy {
    idle_window_seconds: Option<u32>,
    absolute_lifetime_seconds: Option<u32>,
    unbounded: bool,
    project_lifetime_seconds: u32,
    revision: i64,
});
response!(Application {
    id: String, project_id: String, public_id: String, name: String, status: ResourceStatus,
    publishable_keys: Vec<String>, configuration: ApplicationConfiguration, created_at: String,
});
page!(Applications, Application);

response!(SigningKey { id: String, key_id: String, provider_id: String, status: SigningKeyStatus, created_at: String, activates_at: Option<String>, verify_until: Option<String> });
page!(SigningKeys, SigningKey);
request!(RotateSigningKey { activation_delay_seconds: Option<u32> });
response!(SigningKeyRotation { key: Option<SigningKey>, operation_id: Option<String> });

#[expect(
    clippy::option_option,
    reason = "PATCH distinguishes omission from explicit null"
)]
fn present_tenant_key<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    <Option<String> as serde::Deserialize>::deserialize(deserializer).map(Some)
}

request!(CreateProvider {
    key: String, kind: ProviderKind, display_name: String, issuer: String,
    client_id: String, scopes: Vec<String>, #[schema(write_only)] client_secret: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_tenant_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pkce_metadata_policy: Option<PkceMetadataPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")] token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
});
request!(UpdateProvider {
    display_name: String, scopes: Vec<String>, expected_revision: i64,
    /// Omit to retain the configured tenant or send null to allow any tenant.
    #[serde(default, deserialize_with = "present_tenant_key", skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    expected_tenant_key: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")] pkce_metadata_policy: Option<PkceMetadataPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")] token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
});
request!(ReplaceProviderSecret {
    client_id: String,
    #[schema(write_only)]
    client_secret: String,
    expected_revision: i64
});
request!(ProviderPreflight {
    kind: ProviderKind,
    issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_tenant_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pkce_metadata_policy: Option<PkceMetadataPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")] token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
});
response!(ProviderEndpoint {
    kind: ProviderEndpointKind,
    url: String,
    origin: String,
});
response!(OidcPreflightMetadata {
    issuer: String,
    endpoints: Vec<ProviderEndpoint>,
    signing_algorithms: Vec<String>,
    token_auth_methods: Vec<TokenEndpointAuthMethod>,
    pkce_metadata: ProviderPkceMetadata,
    has_userinfo: bool,
});
response!(ProviderPreflightDiagnostic {
    stage: ProviderPreflightStage,
    reason: ProviderPreflightReason,
});
response!(ProviderPreflightResult {
    issuer: String,
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")] oidc: Option<OidcPreflightMetadata>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] diagnostics: Vec<ProviderPreflightDiagnostic>,
});
response!(Provider {
    id: String, key: String, kind: ProviderKind, display_name: String, issuer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] brand: Option<String>,
    client_id: String, scopes: Vec<String>, status: ResourceStatus, revision: i64, callback_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_tenant_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")] pkce_metadata_policy: Option<PkceMetadataPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")] token_endpoint_auth_method: Option<TokenEndpointAuthMethod>,
});
page!(Providers, Provider);
request!(ProviderEgressPolicyUpdate { mode: EgressMode, allowed_origins: Vec<String>, allowed_cidrs: Vec<String>, expected_revision: i64 });
response!(ProviderEgressPolicy { mode: EgressMode, allowed_origins: Vec<String>, allowed_cidrs: Vec<String>, revision: i64 });
response!(ProviderAssignment {
    application_id: String,
    provider_id: String
});
response!(ProviderAssignments { items: Vec<ProviderAssignment> });
page!(ProviderApplicationAssignments, ProviderAssignment);

request!(CreateServerKey { name: String });
response!(ServerKey { id: String, key_id: String, name: String, display_prefix: String, created_at: String, revoked_at: Option<String>, last_used_at: Option<String> });
/// The raw credential is returned only by creation, never by reads or idempotent replay.
#[derive(serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
pub struct CreatedServerKey {
    pub key: ServerKey,
    pub credential: String,
}
page!(ServerKeys, ServerKey);

request!(EmailPolicyUpdate {
    enabled: bool,
    otp_enabled: bool,
    magic_link_enabled: bool,
    expected_revision: i64
});
response!(EmailPolicy {
    enabled: bool,
    otp_enabled: bool,
    magic_link_enabled: bool,
    revision: i64
});
request!(EmailAssignmentUpdate {
    enabled: bool,
    expected_revision: i64
});
response!(EmailAssignment {
    application_id: String,
    enabled: bool,
    revision: i64
});
request!(SmtpConfigUpdate {
    name: String, host: String, port: u16, tls_mode: SmtpTlsMode, sender_address: String,
    username: Option<String>, #[schema(write_only)] password: Option<String>, expected_revision: Option<i64>,
});
request!(TestSmtpConfiguration {
    recipient: String,
    expected_revision: i64
});
response!(SmtpConfiguration {
    id: String, project_id: Option<String>, name: String, host: String, port: u16,
    tls_mode: SmtpTlsMode, sender_address: String, username: Option<String>, status: SmtpStatus,
    revision: i64, last_test_status: Option<TestStatus>, last_test_at: Option<String>,
});
page!(SmtpConfigurations, SmtpConfiguration);

request!(LookupUserByEmail { email: String });
response!(User {
    id: String, project_id: String, status: UserStatus, revision: i64,
    merged_into_user_id: Option<String>, email: Option<String>, created_at: String, updated_at: String,
});
page!(Users, User);
response!(UserIdentity {
    id: String,
    kind: IdentityKind,
    issuer: String,
    subject: String,
    email: Option<String>,
    created_at: String,
    primary_profile: bool
});
page!(UserIdentities, UserIdentity);
response!(UserSession {
    id: String, kind: SessionKind, application_id: Option<String>, created_at: String, expires_at: String, revoked_at: Option<String>,
});
page!(UserSessions, UserSession);

request!(CreateIdentityMutationIntent {
    kind: MutationKind, user_id: String, other_user_id: Option<String>, identity_id: Option<String>,
});
response!(IdentityMutationIntent {
    id: String, kind: MutationKind, status: MutationStatus, user_id: String,
    other_user_id: Option<String>, identity_id: Option<String>, expires_at: String, ready_at: Option<String>,
});
page!(IdentityMutationIntents, IdentityMutationIntent);
response!(CreatedIdentityMutationIntent {
    intent: IdentityMutationIntent,
    hosted_url: String
});

request!(CreateWebhookEndpoint { url: String, event_types: Vec<String> });
request!(UpdateWebhookEndpoint { url: String, event_types: Vec<String>, expected_revision: i64 });
request!(RotateWebhookSecret {
    expected_revision: i64,
    overlap_seconds: u32
});
response!(WebhookEndpoint {
    id: String, application_id: String, url: String, event_types: Vec<String>, status: WebhookStatus,
    revision: i64, secret_generation: i64, previous_secret_expires_at: Option<String>, last_test_at: Option<String>,
});
response!(WebhookSecret {
    endpoint: WebhookEndpoint,
    secret: String,
});
page!(WebhookEndpoints, WebhookEndpoint);
response!(WebhookEvent {
    id: String,
    application_id: String,
    event_type: String,
    payload: serde_json::Value,
    created_at: String
});
page!(WebhookEvents, WebhookEvent);
response!(WebhookDelivery {
    id: String, endpoint_id: String, event_id: String, replay_of: Option<String>, status: DeliveryStatus,
    attempts: u32, next_attempt_at: String, last_http_status: Option<u16>, created_at: String,
});
page!(WebhookDeliveries, WebhookDelivery);

macro_rules! project {
    ($suffix:literal) => {
        concat!("/v1/projects/{project_id}", $suffix)
    };
}
macro_rules! app {
    ($suffix:literal) => {
        concat!(
            "/v1/projects/{project_id}/applications/{application_id}",
            $suffix
        )
    };
}
macro_rules! provider {
    ($suffix:literal) => {
        concat!("/v1/projects/{project_id}/providers/{provider_id}", $suffix)
    };
}
macro_rules! user {
    ($suffix:literal) => {
        concat!("/v1/projects/{project_id}/users/{user_id}", $suffix)
    };
}
macro_rules! webhook { ($suffix:literal) => { concat!("/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}", $suffix) }; }

/// Returns the documented operator surface without Runtime or Server credential schemes.
#[must_use]
pub fn openapi() -> utoipa::openapi::OpenApi {
    let mut api = Contract::new::<ProblemDetails>("application/problem+json");
    api.bearer("operator_api_key");
    let key = Some("operator_api_key");
    routes!(api;
        Get "/.well-known/owlauth", "discoverControl", None, "200", _ => ServiceDescriptor;
        Get "/v1/system", "getSystem", key, "200", _ => SystemCapabilities;
        Post "/v1/maintenance/drain", "drainMaintenance", key, "200", DrainMaintenance => MaintenanceDrainReport;
        Post "/v1/maintenance/prune", "pruneMaintenance", key, "200", PruneMaintenance => MaintenancePruneReport;
        Get "/v1/projects", "listProjects", key, "200", _ => Projects, &[("cursor", false), ("limit", false), ("belongs_to", false)][..];
        Post "/v1/projects", "createProject", key, "201", CreateProject => Project;
        Get project!(""), "getProject", key, "200", _ => Project;
        Patch project!(""), "updateProject", key, "200", UpdateProject => Project;
        Delete project!(""), "deleteProject", key, "202", RevisionRequest => Project;
        Get project!("/policy"), "getProjectPolicy", key, "200", _ => ProjectPolicy;
        Put project!("/policy"), "updateProjectPolicy", key, "200", ProjectPolicyUpdate => ProjectPolicy;
        Get project!("/presentation"), "getProjectPresentation", key, "200", _ => ProjectPresentation;
        Put project!("/presentation"), "updateProjectPresentation", key, "200", ProjectPresentationUpdate => ProjectPresentation;
        Get project!("/overview"), "getProjectOverview", key, "200", _ => ProjectOverview;
        Post project!("/enable"), "enableProject", key, "200", RevisionRequest => Project;
        Post project!("/disable"), "disableProject", key, "200", RevisionRequest => Project;
        Get project!("/applications"), "listApplications", key, "200", _ => Applications, PAGINATION;
        Post project!("/applications"), "createApplication", key, "201", CreateApplication => Application;
        Get app!(""), "getApplication", key, "200", _ => Application;
        Patch app!(""), "updateApplication", key, "200", UpdateApplication => Application;
        Delete app!(""), "deleteApplication", key, "204", RevisionRequest => _;
        Get app!("/configuration"), "getApplicationConfiguration", key, "200", _ => ApplicationConfiguration;
        Put app!("/configuration"), "updateApplicationConfiguration", key, "200", ApplicationConfigurationUpdate => ApplicationConfiguration;
        Get app!("/session-policy"), "getApplicationSessionPolicy", key, "200", _ => ApplicationSessionPolicy;
        Put app!("/session-policy"), "updateApplicationSessionPolicy", key, "200", ApplicationSessionPolicyUpdate => ApplicationSessionPolicy;
        Post app!("/disable"), "disableApplication", key, "200", RevisionRequest => Application;
        Get project!("/signing-keys"), "listSigningKeys", key, "200", _ => SigningKeys, PAGINATION;
        Post project!("/signing-keys/rotate"), "rotateSigningKey", key, "202", RotateSigningKey => SigningKeyRotation;
        Post project!("/signing-keys/{key_id}/revoke"), "revokeSigningKey", key, "200", _ => SigningKey;
        Get project!("/providers"), "listProviders", key, "200", _ => Providers, PAGINATION;
        Get project!("/providers/{provider_id}/applications"), "listProviderApplications", key, "200", _ => ProviderApplicationAssignments, PAGINATION;
        Post project!("/providers"), "createProvider", key, "201", CreateProvider => Provider;
        Get provider!(""), "getProvider", key, "200", _ => Provider;
        Patch provider!(""), "updateProvider", key, "200", UpdateProvider => Provider;
        Delete provider!(""), "deleteProvider", key, "204", RevisionRequest => _;
        Post project!("/providers/preflight"), "preflightProvider", key, "200", ProviderPreflight => ProviderPreflightResult;
        Get project!("/provider-egress-policy"), "getProviderEgressPolicy", key, "200", _ => ProviderEgressPolicy;
        Put project!("/provider-egress-policy"), "updateProviderEgressPolicy", key, "200", ProviderEgressPolicyUpdate => ProviderEgressPolicy;
        Get app!("/providers"), "listApplicationProviders", key, "200", _ => ProviderAssignments;
        Put app!("/providers/{provider_id}"), "assignProvider", key, "200", _ => ProviderAssignment;
        Delete app!("/providers/{provider_id}"), "unassignProvider", key, "204", _ => _;
        Post provider!("/replace-secret"), "replaceProviderSecret", key, "200", ReplaceProviderSecret => Provider;
        Get project!("/server-keys"), "listServerKeys", key, "200", _ => ServerKeys, PAGINATION;
        Post project!("/server-keys"), "createServerKey", key, "201", CreateServerKey => CreatedServerKey;
        Get project!("/server-keys/{key_id}"), "getServerKey", key, "200", _ => ServerKey;
        Post project!("/server-keys/{key_id}/revoke"), "revokeServerKey", key, "200", _ => ServerKey;
        Get project!("/email-policy"), "getEmailPolicy", key, "200", _ => EmailPolicy;
        Put project!("/email-policy"), "updateEmailPolicy", key, "200", EmailPolicyUpdate => EmailPolicy;
        Get app!("/email-assignment"), "getEmailAssignment", key, "200", _ => EmailAssignment;
        Put app!("/email-assignment"), "updateEmailAssignment", key, "200", EmailAssignmentUpdate => EmailAssignment;
        Get project!("/smtp-configurations"), "listProjectSmtpConfigurations", key, "200", _ => SmtpConfigurations, PAGINATION;
        Post project!("/smtp-configurations"), "createProjectSmtpConfiguration", key, "201", SmtpConfigUpdate => SmtpConfiguration;
        Get project!("/smtp-configurations/{config_id}"), "getProjectSmtpConfiguration", key, "200", _ => SmtpConfiguration;
        Patch project!("/smtp-configurations/{config_id}"), "updateProjectSmtpConfiguration", key, "200", SmtpConfigUpdate => SmtpConfiguration;
        Delete project!("/smtp-configurations/{config_id}"), "deleteProjectSmtpConfiguration", key, "204", RevisionRequest => _;
        Post project!("/smtp-configurations/{config_id}/test"), "testProjectSmtpConfiguration", key, "200", TestSmtpConfiguration => SmtpConfiguration;
        Post project!("/smtp-configurations/{config_id}/activate"), "activateProjectSmtpConfiguration", key, "200", RevisionRequest => SmtpConfiguration;
        Post project!("/smtp-configurations/{config_id}/disable"), "disableProjectSmtpConfiguration", key, "200", RevisionRequest => SmtpConfiguration;
        Get "/v1/smtp-configurations", "listDeploymentSmtpConfigurations", key, "200", _ => SmtpConfigurations, PAGINATION;
        Post "/v1/smtp-configurations", "createDeploymentSmtpConfiguration", key, "201", SmtpConfigUpdate => SmtpConfiguration;
        Get "/v1/smtp-configurations/{config_id}", "getDeploymentSmtpConfiguration", key, "200", _ => SmtpConfiguration;
        Patch "/v1/smtp-configurations/{config_id}", "updateDeploymentSmtpConfiguration", key, "200", SmtpConfigUpdate => SmtpConfiguration;
        Delete "/v1/smtp-configurations/{config_id}", "deleteDeploymentSmtpConfiguration", key, "204", RevisionRequest => _;
        Post "/v1/smtp-configurations/{config_id}/test", "testDeploymentSmtpConfiguration", key, "200", TestSmtpConfiguration => SmtpConfiguration;
        Post "/v1/smtp-configurations/{config_id}/activate", "activateDeploymentSmtpConfiguration", key, "200", RevisionRequest => SmtpConfiguration;
        Post "/v1/smtp-configurations/{config_id}/disable", "disableDeploymentSmtpConfiguration", key, "200", RevisionRequest => SmtpConfiguration;
        Get project!("/users"), "listUsers", key, "200", _ => Users, PAGINATION;
        Post project!("/users/lookup"), "lookupUserByEmail", key, "200", LookupUserByEmail => User;
        Get user!(""), "getUser", key, "200", _ => User;
        Get user!("/identities"), "listUserIdentities", key, "200", _ => UserIdentities, PAGINATION;
        Post user!("/disable"), "disableUser", key, "200", RevisionRequest => User;
        Post user!("/enable"), "enableUser", key, "200", RevisionRequest => User;
        Get user!("/sessions"), "listUserSessions", key, "200", _ => UserSessions, PAGINATION;
        Post user!("/application-sessions/{session_id}/revoke"), "revokeApplicationSession", key, "200", _ => UserSession;
        Post user!("/browser-sessions/{session_id}/revoke"), "revokeBrowserSession", key, "200", _ => UserSession;
        Get project!("/identity-mutation-intents"), "listIdentityMutationIntents", key, "200", _ => IdentityMutationIntents, &[("user_id", false), ("cursor", false), ("limit", false)][..];
        Post project!("/identity-mutation-intents"), "createIdentityMutationIntent", key, "201", CreateIdentityMutationIntent => CreatedIdentityMutationIntent;
        Get project!("/identity-mutation-intents/{intent_id}"), "getIdentityMutationIntent", key, "200", _ => IdentityMutationIntent;
        Post project!("/identity-mutation-intents/{intent_id}/cancel"), "cancelIdentityMutationIntent", key, "200", _ => IdentityMutationIntent;
        Post project!("/identity-mutation-intents/{intent_id}/confirm"), "confirmIdentityMutationIntent", key, "200", _ => IdentityMutationIntent;
        Get app!("/webhook-endpoints"), "listWebhookEndpoints", key, "200", _ => WebhookEndpoints, PAGINATION;
        Post app!("/webhook-endpoints"), "createWebhookEndpoint", key, "201", CreateWebhookEndpoint => WebhookSecret;
        Get webhook!(""), "getWebhookEndpoint", key, "200", _ => WebhookEndpoint;
        Patch webhook!(""), "updateWebhookEndpoint", key, "200", UpdateWebhookEndpoint => WebhookEndpoint;
        Delete webhook!(""), "deleteWebhookEndpoint", key, "204", RevisionRequest => _;
        Post webhook!("/test"), "testWebhookEndpoint", key, "202", RevisionRequest => WebhookDelivery;
        Post webhook!("/activate"), "activateWebhookEndpoint", key, "200", RevisionRequest => WebhookEndpoint;
        Post webhook!("/disable"), "disableWebhookEndpoint", key, "200", RevisionRequest => WebhookEndpoint;
        Post webhook!("/secret-rotations"), "rotateWebhookSecret", key, "201", RotateWebhookSecret => WebhookSecret;
        Get app!("/webhook-events"), "listWebhookEvents", key, "200", _ => WebhookEvents, PAGINATION;
        Get app!("/webhook-events/{event_id}"), "getWebhookEvent", key, "200", _ => WebhookEvent;
        Get webhook!("/deliveries"), "listWebhookDeliveries", key, "200", _ => WebhookDeliveries, PAGINATION;
        Get webhook!("/deliveries/{delivery_id}"), "getWebhookDelivery", key, "200", _ => WebhookDelivery;
        Post webhook!("/deliveries/{delivery_id}/replay"), "replayWebhookDelivery", key, "202", _ => WebhookDelivery;
    );
    api.finish("OwlAuth Control API")
}

//! Operator commands. Each leaf declares its arguments, fixed route and shared DTOs once.
use std::io::{self, Write};

use clap::{Arg, ArgAction, ArgMatches, Command, builder::PossibleValuesParser, value_parser};
use owlauth_types::control;
use reqwest::{Method, blocking::Response};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroize;

use crate::remote::{self, ControlClient, RemoteError};

type Encode = fn(&ArgMatches, &ControlClient) -> Result<Vec<u8>, RemoteError>;
type Print = fn(Response, u16, &mut dyn Write) -> Result<(), RemoteError>;

struct Input {
    arguments: fn(Command) -> Command,
    encode: Encode,
}

struct Operation {
    command: &'static str,
    method: Method,
    path: &'static str,
    status: u16,
    input: Option<Input>,
    print: Print,
    listing: Listing,
    confirm: bool,
}

#[derive(Clone, Copy)]
enum Listing {
    None,
    Page,
    OwnedPage,
    UserPage,
}

macro_rules! input {
    (-) => { None };
    ($dto:ident { $($field:ident : $kind:ident),+ $(,)? }) => {
        Some(Input {
            arguments: |cmd| { $(let cmd = argument(cmd, stringify!($field), Field::$kind);)+ cmd },
            encode: |args, client| {
                // Read secret inputs before constructing the wire DTO; never leave a secret
                // field allocated if another argument fails validation.
                $(prepare_field!($field, $kind, args, client);)+
                #[allow(unused_mut, reason = "secret-bearing DTO fields are wiped after encoding")]
                let mut dto = control::$dto { $($field: read_field!($field, $kind, args)),+ };
                let encoded = serde_json::to_vec(&dto).map_err(|_| RemoteError::InvalidRequest);
                $(wipe_field!(dto, $field, $kind);)+
                encoded
            },
        })
    };
}

macro_rules! prepare_field {
    ($name:ident, Secret, $args:ident, $client:ident) => {
        let $name = secret($args, $client, stringify!($name))?.ok_or(RemoteError::InvalidSecret)?;
    };
    ($name:ident, OptionalSecret, $args:ident, $client:ident) => {
        let $name = secret($args, $client, stringify!($name))?;
    };
    ($name:ident, $kind:ident, $args:ident, $client:ident) => {
        let _ = $client;
    };
}

macro_rules! read_field {
    ($name:ident, Secret, $args:ident) => {
        (*$name).clone()
    };
    ($name:ident, OptionalSecret, $args:ident) => {
        $name.as_ref().map(|value| (**value).clone())
    };
    ($name:ident, Text, $args:ident) => {
        field::<String>($args, stringify!($name)).expect("required flag")
    };
    ($name:ident, OptionalText, $args:ident) => {
        field::<String>($args, stringify!($name))
    };
    ($name:ident, TenantKeyUpdate, $args:ident) => {
        field::<String>($args, stringify!($name)).map(|value| (!value.is_empty()).then_some(value))
    };
    ($name:ident, Strings, $args:ident) => {
        $args
            .get_many::<String>(stringify!($name))
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    };
    ($name:ident, Revision, $args:ident) => {
        field::<i64>($args, stringify!($name)).expect("required revision")
    };
    ($name:ident, SomeRevision, $args:ident) => {
        field::<i64>($args, stringify!($name))
    };
    ($name:ident, NoRevision, $args:ident) => {
        None
    };
    ($name:ident, Seconds, $args:ident) => {
        field::<u32>($args, stringify!($name)).expect("required seconds")
    };
    ($name:ident, OptionalSeconds, $args:ident) => {
        field::<u32>($args, stringify!($name))
    };
    ($name:ident, MaxItems, $args:ident) => {
        field::<u32>($args, stringify!($name))
    };
    ($name:ident, BatchSize, $args:ident) => {
        field::<u32>($args, stringify!($name))
    };
    ($name:ident, Port, $args:ident) => {
        field::<u16>($args, stringify!($name)).expect("required port")
    };
    ($name:ident, Bool, $args:ident) => {
        field::<bool>($args, stringify!($name)).expect("required boolean")
    };
    ($name:ident, OptionalPkceMetadataPolicy, $args:ident) => {
        optional_enum::<control::PkceMetadataPolicy>($args, stringify!($name))
    };
    ($name:ident, OptionalTokenEndpointAuthMethod, $args:ident) => {
        optional_enum::<control::TokenEndpointAuthMethod>($args, stringify!($name))
    };
    ($name:ident, $kind:ident, $args:ident) => {{
        let value = text($args, stringify!($name)).expect("required enum");
        control::$kind::deserialize(
            serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value),
        )
        .expect("CLI enum matches shared Control DTO")
    }};
}

macro_rules! wipe_field {
    ($dto:ident, $name:ident, Secret) => {
        $dto.$name.zeroize();
    };
    ($dto:ident, $name:ident, OptionalSecret) => {
        $dto.$name.zeroize();
    };
    ($dto:ident, $name:ident, $kind:ident) => {};
}

macro_rules! response_output {
    (()) => {
        print_response::<()>
    };
    (WebhookEvent) => {
        print_event
    };
    (WebhookEvents) => {
        print_event_page
    };
    ($dto:ident) => {
        print_response::<control::$dto>
    };
}

macro_rules! operations {
    ($($command:literal $method:ident $path:literal $status:literal $listing:ident $confirm:literal : $body:tt $({ $($fields:tt)* })? => $response:tt;)*) => {
        static OPERATIONS: &[Operation] = &[$(Operation {
            command: $command,
            method: Method::$method,
            path: $path,
            status: $status,
            input: input!($body $({ $($fields)* })?),
            print: response_output!($response),
            listing: Listing::$listing,
            confirm: $confirm,
        }),*];
    };
}

operations! {
    "application assign-provider" PUT "/v1/projects/{project_id}/applications/{application_id}/providers/{provider_id}"
        200 None false: - => ProviderAssignment;
    "application config get" GET "/v1/projects/{project_id}/applications/{application_id}/configuration"
        200 None false: - => ApplicationConfiguration;
    "application config update" PUT "/v1/projects/{project_id}/applications/{application_id}/configuration"
        200 None false: ApplicationConfigurationUpdate {
            allowed_origins: Strings, redirect_uris: Strings, projection_fields: Strings,
            expected_revision: Revision,
        } => ApplicationConfiguration;
    "application session-policy get" GET "/v1/projects/{project_id}/applications/{application_id}/session-policy"
        200 None false: - => ApplicationSessionPolicy;
    "application session-policy update" PUT "/v1/projects/{project_id}/applications/{application_id}/session-policy"
        200 None false: ApplicationSessionPolicyUpdate {
            idle_window_seconds: OptionalSeconds, absolute_lifetime_seconds: OptionalSeconds,
            unbounded: Bool, expected_revision: Revision,
        } => ApplicationSessionPolicy;
    "application create" POST "/v1/projects/{project_id}/applications"
        201 None false: CreateApplication {
            name: Text, allowed_origins: Strings, redirect_uris: Strings,
            projection_fields: Strings,
        } => Application;
    "application delete" DELETE "/v1/projects/{project_id}/applications/{application_id}"
        204 None false: RevisionRequest { expected_revision: Revision } => ();
    "application disable" POST "/v1/projects/{project_id}/applications/{application_id}/disable"
        200 None false: RevisionRequest { expected_revision: Revision } => Application;
    "application email-assignment get" GET "/v1/projects/{project_id}/applications/{application_id}/email-assignment"
        200 None false: - => EmailAssignment;
    "application email-assignment update" PUT "/v1/projects/{project_id}/applications/{application_id}/email-assignment"
        200 None false: EmailAssignmentUpdate { enabled: Bool, expected_revision: Revision } => EmailAssignment;
    "application get" GET "/v1/projects/{project_id}/applications/{application_id}" 200 None false: - => Application;
    "application list" GET "/v1/projects/{project_id}/applications" 200 Page false: - => Applications;
    "application providers" GET "/v1/projects/{project_id}/applications/{application_id}/providers" 200 None false: - => ProviderAssignments;
    "application unassign-provider" DELETE "/v1/projects/{project_id}/applications/{application_id}/providers/{provider_id}" 204 None false: - => ();
    "application update" PATCH "/v1/projects/{project_id}/applications/{application_id}"
        200 None false: UpdateApplication { name: Text, expected_revision: Revision } => Application;

    "email-policy get" GET "/v1/projects/{project_id}/email-policy" 200 None false: - => EmailPolicy;
    "email-policy update" PUT "/v1/projects/{project_id}/email-policy"
        200 None false: EmailPolicyUpdate {
            enabled: Bool, otp_enabled: Bool, magic_link_enabled: Bool,
            expected_revision: Revision,
        } => EmailPolicy;

    "identity-mutation cancel" POST "/v1/projects/{project_id}/identity-mutation-intents/{intent_id}/cancel"
        200 None false: - => IdentityMutationIntent;
    "identity-mutation confirm" POST "/v1/projects/{project_id}/identity-mutation-intents/{intent_id}/confirm"
        200 None false: - => IdentityMutationIntent;
    "identity-mutation create" POST "/v1/projects/{project_id}/identity-mutation-intents"
        201 None false: CreateIdentityMutationIntent {
            kind: MutationKind, user_id: Text, other_user_id: OptionalText,
            identity_id: OptionalText,
        } => CreatedIdentityMutationIntent;
    "identity-mutation get" GET "/v1/projects/{project_id}/identity-mutation-intents/{intent_id}" 200 None false: - => IdentityMutationIntent;
    "identity-mutation list" GET "/v1/projects/{project_id}/identity-mutation-intents" 200 UserPage false: - => IdentityMutationIntents;

    "maintenance drain" POST "/v1/maintenance/drain"
        200 None false: DrainMaintenance { max_items: MaxItems } => MaintenanceDrainReport;
    "maintenance prune" POST "/v1/maintenance/prune"
        200 None false: PruneMaintenance { batch_size: BatchSize } => MaintenancePruneReport;

    "project create" POST "/v1/projects" 201 None false: CreateProject { name: Text, belongs_to: OptionalText } => Project;
    "project delete" DELETE "/v1/projects/{project_id}" 202 None true: RevisionRequest { expected_revision: Revision } => Project;
    "project disable" POST "/v1/projects/{project_id}/disable" 200 None true: RevisionRequest { expected_revision: Revision } => Project;
    "project enable" POST "/v1/projects/{project_id}/enable" 200 None true: RevisionRequest { expected_revision: Revision } => Project;
    "project get" GET "/v1/projects/{project_id}" 200 None false: - => Project;
    "project list" GET "/v1/projects" 200 OwnedPage false: - => Projects;
    "project overview" GET "/v1/projects/{project_id}/overview" 200 None false: - => ProjectOverview;
    "project presentation get" GET "/v1/projects/{project_id}/presentation" 200 None false: - => ProjectPresentation;
    "project presentation set" PUT "/v1/projects/{project_id}/presentation"
        200 None false: ProjectPresentationUpdate { accent_theme: AccentTheme, color_scheme: ColorScheme,
            surface_style: SurfaceStyle, show_powered_by: Bool, default_locale: HostedLocale, expected_revision: Revision
        } => ProjectPresentation;
    "project policy get" GET "/v1/projects/{project_id}/policy" 200 None false: - => ProjectPolicy;
    "project policy update" PUT "/v1/projects/{project_id}/policy"
        200 None false: ProjectPolicyUpdate {
            access_token_ttl_seconds: Seconds, application_session_ttl_seconds: Seconds, browser_session_ttl_seconds: Seconds,
            expected_revision: Revision,
        } => ProjectPolicy;
    "project update" PATCH "/v1/projects/{project_id}"
        200 None false: UpdateProject { name: Text, belongs_to: OptionalText, expected_revision: Revision } => Project;

    "provider applications" GET "/v1/projects/{project_id}/providers/{provider_id}/applications"
        200 Page false: - => ProviderApplicationAssignments;
    "provider create" POST "/v1/projects/{project_id}/providers"
        201 None false: CreateProvider {
            key: Text, kind: ProviderKind, display_name: Text,
            issuer: Text, client_id: Text, scopes: Strings,
            client_secret: Secret, expected_tenant_key: OptionalText, pkce_metadata_policy: OptionalPkceMetadataPolicy,
            token_endpoint_auth_method: OptionalTokenEndpointAuthMethod,
        } => Provider;
    "provider delete" DELETE "/v1/projects/{project_id}/providers/{provider_id}"
        204 None false: RevisionRequest { expected_revision: Revision } => ();
    "provider egress-policy get" GET "/v1/projects/{project_id}/provider-egress-policy" 200 None false: - => ProviderEgressPolicy;
    "provider egress-policy update" PUT "/v1/projects/{project_id}/provider-egress-policy"
        200 None false: ProviderEgressPolicyUpdate {
            mode: EgressMode, allowed_origins: Strings, allowed_cidrs: Strings,
            expected_revision: Revision,
        } => ProviderEgressPolicy;
    "provider get" GET "/v1/projects/{project_id}/providers/{provider_id}" 200 None false: - => Provider;
    "provider list" GET "/v1/projects/{project_id}/providers" 200 Page false: - => Providers;
    "provider preflight" POST "/v1/projects/{project_id}/providers/preflight"
        200 None false: ProviderPreflight { kind: ProviderKind, issuer: Text, expected_tenant_key: OptionalText,
            pkce_metadata_policy: OptionalPkceMetadataPolicy, token_endpoint_auth_method: OptionalTokenEndpointAuthMethod } => ProviderPreflightResult;
    "provider replace-secret" POST "/v1/projects/{project_id}/providers/{provider_id}/replace-secret"
        200 None false: ReplaceProviderSecret { client_id: Text, client_secret: Secret, expected_revision: Revision } => Provider;
    "provider update" PATCH "/v1/projects/{project_id}/providers/{provider_id}"
        200 None false: UpdateProvider { display_name: Text, scopes: Strings, expected_revision: Revision, expected_tenant_key: TenantKeyUpdate,
            pkce_metadata_policy: OptionalPkceMetadataPolicy, token_endpoint_auth_method: OptionalTokenEndpointAuthMethod } => Provider;

    "server-key create" POST "/v1/projects/{project_id}/server-keys" 201 None false: CreateServerKey { name: Text } => CreatedServerKey;
    "server-key get" GET "/v1/projects/{project_id}/server-keys/{key_id}" 200 None false: - => ServerKey;
    "server-key list" GET "/v1/projects/{project_id}/server-keys" 200 Page false: - => ServerKeys;
    "server-key revoke" POST "/v1/projects/{project_id}/server-keys/{key_id}/revoke" 200 None false: - => ServerKey;

    "signing-key list" GET "/v1/projects/{project_id}/signing-keys" 200 Page false: - => SigningKeys;
    "signing-key revoke" POST "/v1/projects/{project_id}/signing-keys/{key_id}/revoke" 200 None false: - => SigningKey;
    "signing-key rotate" POST "/v1/projects/{project_id}/signing-keys/rotate"
        202 None false: RotateSigningKey { activation_delay_seconds: OptionalSeconds } => SigningKeyRotation;

    "smtp deployment activate" POST "/v1/smtp-configurations/{config_id}/activate"
        200 None false: RevisionRequest { expected_revision: Revision } => SmtpConfiguration;
    "smtp deployment create" POST "/v1/smtp-configurations"
        201 None false: SmtpConfigUpdate {
            name: Text, host: Text, port: Port,
            tls_mode: SmtpTlsMode, sender_address: Text, username: OptionalText,
            password: OptionalSecret, expected_revision: NoRevision,
        } => SmtpConfiguration;
    "smtp deployment delete" DELETE "/v1/smtp-configurations/{config_id}" 204 None false: RevisionRequest { expected_revision: Revision } => ();
    "smtp deployment disable" POST "/v1/smtp-configurations/{config_id}/disable"
        200 None false: RevisionRequest { expected_revision: Revision } => SmtpConfiguration;
    "smtp deployment get" GET "/v1/smtp-configurations/{config_id}" 200 None false: - => SmtpConfiguration;
    "smtp deployment list" GET "/v1/smtp-configurations" 200 Page false: - => SmtpConfigurations;
    "smtp deployment test" POST "/v1/smtp-configurations/{config_id}/test"
        200 None false: TestSmtpConfiguration { recipient: Text, expected_revision: Revision } => SmtpConfiguration;
    "smtp deployment update" PATCH "/v1/smtp-configurations/{config_id}"
        200 None false: SmtpConfigUpdate {
            name: Text, host: Text, port: Port,
            tls_mode: SmtpTlsMode, sender_address: Text, username: OptionalText,
            password: OptionalSecret, expected_revision: SomeRevision,
        } => SmtpConfiguration;
    "smtp project activate" POST "/v1/projects/{project_id}/smtp-configurations/{config_id}/activate"
        200 None false: RevisionRequest { expected_revision: Revision } => SmtpConfiguration;
    "smtp project create" POST "/v1/projects/{project_id}/smtp-configurations"
        201 None false: SmtpConfigUpdate {
            name: Text, host: Text, port: Port,
            tls_mode: SmtpTlsMode, sender_address: Text, username: OptionalText,
            password: OptionalSecret, expected_revision: NoRevision,
        } => SmtpConfiguration;
    "smtp project delete" DELETE "/v1/projects/{project_id}/smtp-configurations/{config_id}"
        204 None false: RevisionRequest { expected_revision: Revision } => ();
    "smtp project disable" POST "/v1/projects/{project_id}/smtp-configurations/{config_id}/disable"
        200 None false: RevisionRequest { expected_revision: Revision } => SmtpConfiguration;
    "smtp project get" GET "/v1/projects/{project_id}/smtp-configurations/{config_id}" 200 None false: - => SmtpConfiguration;
    "smtp project list" GET "/v1/projects/{project_id}/smtp-configurations" 200 Page false: - => SmtpConfigurations;
    "smtp project test" POST "/v1/projects/{project_id}/smtp-configurations/{config_id}/test"
        200 None false: TestSmtpConfiguration { recipient: Text, expected_revision: Revision } => SmtpConfiguration;
    "smtp project update" PATCH "/v1/projects/{project_id}/smtp-configurations/{config_id}"
        200 None false: SmtpConfigUpdate {
            name: Text, host: Text, port: Port,
            tls_mode: SmtpTlsMode, sender_address: Text, username: OptionalText,
            password: OptionalSecret, expected_revision: SomeRevision,
        } => SmtpConfiguration;

    "system" GET "/v1/system" 200 None false: - => SystemCapabilities;

    "user disable" POST "/v1/projects/{project_id}/users/{user_id}/disable" 200 None false: RevisionRequest { expected_revision: Revision } => User;
    "user enable" POST "/v1/projects/{project_id}/users/{user_id}/enable" 200 None false: RevisionRequest { expected_revision: Revision } => User;
    "user get" GET "/v1/projects/{project_id}/users/{user_id}" 200 None false: - => User;
    "user identities" GET "/v1/projects/{project_id}/users/{user_id}/identities" 200 Page false: - => UserIdentities;
    "user list" GET "/v1/projects/{project_id}/users" 200 Page false: - => Users;
    "user lookup" POST "/v1/projects/{project_id}/users/lookup" 200 None false: LookupUserByEmail { email: Text } => User;
    "user revoke-app-session" POST "/v1/projects/{project_id}/users/{user_id}/application-sessions/{session_id}/revoke"
        200 None false: - => UserSession;
    "user revoke-browser-session" POST "/v1/projects/{project_id}/users/{user_id}/browser-sessions/{session_id}/revoke"
        200 None false: - => UserSession;
    "user sessions" GET "/v1/projects/{project_id}/users/{user_id}/sessions" 200 Page false: - => UserSessions;

    "webhook activate" POST "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/activate"
        200 None false: RevisionRequest { expected_revision: Revision } => WebhookEndpoint;
    "webhook create" POST "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints"
        201 None false: CreateWebhookEndpoint { url: Text, event_types: Strings } => WebhookSecret;
    "webhook delete" DELETE "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}"
        204 None false: RevisionRequest { expected_revision: Revision } => ();
    "webhook deliveries get" GET "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/deliveries/{delivery_id}"
        200 None false: - => WebhookDelivery;
    "webhook deliveries list" GET "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/deliveries"
        200 Page false: - => WebhookDeliveries;
    "webhook deliveries replay" POST "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/deliveries/{delivery_id}/replay"
        202 None false: - => WebhookDelivery;
    "webhook disable" POST "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/disable"
        200 None false: RevisionRequest { expected_revision: Revision } => WebhookEndpoint;
    "webhook events get" GET "/v1/projects/{project_id}/applications/{application_id}/webhook-events/{event_id}" 200 None false: - => WebhookEvent;
    "webhook events list" GET "/v1/projects/{project_id}/applications/{application_id}/webhook-events" 200 Page false: - => WebhookEvents;
    "webhook get" GET "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}" 200 None false: - => WebhookEndpoint;
    "webhook list" GET "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints" 200 Page false: - => WebhookEndpoints;
    "webhook rotate-secret" POST "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/secret-rotations"
        201 None false: RotateWebhookSecret { expected_revision: Revision, overlap_seconds: Seconds } => WebhookSecret;
    "webhook test" POST "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}/test"
        202 None false: RevisionRequest { expected_revision: Revision } => WebhookDelivery;
    "webhook update" PATCH "/v1/projects/{project_id}/applications/{application_id}/webhook-endpoints/{endpoint_id}"
        200 None false: UpdateWebhookEndpoint { url: Text, event_types: Strings, expected_revision: Revision } => WebhookEndpoint;
}

pub fn augment(mut root: Command) -> Command {
    for op in OPERATIONS {
        let words: Vec<_> = op.command.split(' ').collect();
        root = register(root, &words, op);
    }
    root
}

fn register(root: Command, words: &[&'static str], op: &Operation) -> Command {
    let (name, rest) = words.split_first().expect("CLI command is non-empty");
    if rest.is_empty() {
        return root.subcommand(op.arguments(Command::new(*name)));
    }
    if root.find_subcommand(name).is_some() {
        root.mut_subcommand(*name, |child| register(child, rest, op))
    } else {
        root.subcommand(register(
            Command::new(*name).subcommand_required(true),
            rest,
            op,
        ))
    }
}

pub fn run(matches: &ArgMatches, profile: Option<&str>) -> Result<(), RemoteError> {
    let (op, args) = resolve(matches).expect("registered Control command");
    let client = ControlClient::connect(profile, |name, api_base| {
        if op.confirm {
            eprintln!(
                "owlauth: profile {name}, {} {}, expected revision {}",
                op.method,
                api_base
                    .join(&op.path_for(args).join("/"))
                    .expect("Project UUID route"),
                args.get_one::<i64>("expected_revision")
                    .expect("lifecycle revision")
            );
            if !args.get_flag("yes") {
                return Err(RemoteError::ConfirmationRequired);
            }
        }
        Ok(())
    })?;
    op.run(args, &client, &mut io::stdout().lock())
}

fn resolve(mut matches: &ArgMatches) -> Option<(&'static Operation, &ArgMatches)> {
    let mut command = Vec::new();
    while let Some((name, child)) = matches.subcommand() {
        command.push(name);
        matches = child;
    }
    let command = command.join(" ");
    let operation = OPERATIONS.iter().find(|op| op.command == command)?;
    Some((operation, matches))
}

impl Operation {
    fn arguments(&self, mut cmd: Command) -> Command {
        cmd = cmd.about(format!("{} {}", self.method, self.path));
        for name in self.path_fields() {
            let arg = Arg::new(name)
                .value_name(name.to_ascii_uppercase())
                .required(true);
            cmd = cmd.arg(if name == "key_id" {
                arg.value_parser(parse_key_id)
            } else {
                arg.value_parser(value_parser!(uuid::Uuid))
            });
        }
        match self.listing {
            Listing::None => {}
            Listing::Page | Listing::OwnedPage | Listing::UserPage => {
                cmd = cmd
                    .arg(
                        Arg::new("cursor")
                            .long("cursor")
                            .help("Continue from the previous page's next_cursor"),
                    )
                    .arg(
                        Arg::new("limit")
                            .long("limit")
                            .value_parser(value_parser!(u16).range(1..=100))
                            .help("Maximum results per page (1–100)"),
                    );
                if matches!(self.listing, Listing::OwnedPage) {
                    cmd = cmd.arg(
                        Arg::new("belongs_to")
                            .long("belongs-to")
                            .help("Filter by exact Project belongs_to"),
                    );
                }
                if matches!(self.listing, Listing::UserPage) {
                    cmd = cmd.arg(
                        Arg::new("user_id")
                            .long("user-id")
                            .value_parser(value_parser!(uuid::Uuid))
                            .help("Filter by User UUID"),
                    );
                }
            }
        }
        if self.accepts_idempotency_key() {
            cmd = cmd.arg(
                Arg::new("idempotency-key")
                    .long("idempotency-key")
                    .value_parser(parse_idempotency_key)
                    .help("Deduplicate eligible operations on the server"),
            );
        }
        if self.confirm {
            cmd = cmd.arg(
                Arg::new("yes")
                    .long("yes")
                    .action(ArgAction::SetTrue)
                    .help("Confirm this Project lifecycle change"),
            );
        }
        if let Some(input) = &self.input {
            cmd = (input.arguments)(cmd);
        }
        cmd
    }

    fn path_fields(&self) -> impl Iterator<Item = &'static str> {
        self.path
            .split('/')
            .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}'))
    }

    fn accepts_idempotency_key(&self) -> bool {
        self.method != Method::GET
            && !matches!(
                self.command,
                "provider preflight" | "user lookup" | "maintenance drain" | "maintenance prune"
            )
    }

    fn path_for(&self, args: &ArgMatches) -> Vec<String> {
        self.path
            .strip_prefix("/v1/")
            .expect("v1 route")
            .split('/')
            .map(|part| {
                if let Some(name) = part
                    .strip_prefix('{')
                    .and_then(|part| part.strip_suffix('}'))
                {
                    if name == "key_id" {
                        text(args, name).expect("key ID").to_owned()
                    } else {
                        args.get_one::<uuid::Uuid>(name)
                            .expect("resource UUID")
                            .to_string()
                    }
                } else {
                    part.to_owned()
                }
            })
            .collect()
    }

    fn run(
        &self,
        args: &ArgMatches,
        client: &ControlClient,
        output: &mut dyn Write,
    ) -> Result<(), RemoteError> {
        let path = self.path_for(args);
        let mut query = Vec::new();
        if !matches!(self.listing, Listing::None) {
            if let Some(cursor) = text(args, "cursor") {
                query.push(("cursor", cursor.to_owned()));
            }
            if let Some(limit) = args.get_one::<u16>("limit") {
                query.push(("limit", limit.to_string()));
            }
            if matches!(self.listing, Listing::OwnedPage)
                && let Some(owner) = text(args, "belongs_to")
            {
                query.push(("belongs_to", owner.to_owned()));
            }
            if matches!(self.listing, Listing::UserPage)
                && let Some(user_id) = args.get_one::<uuid::Uuid>("user_id")
            {
                query.push(("user_id", user_id.to_string()));
            }
        }
        let key = if self.accepts_idempotency_key() {
            text(args, "idempotency-key")
        } else {
            None
        };
        let body = self
            .input
            .as_ref()
            .map(|input| (input.encode)(args, client))
            .transpose()?;
        let response = client.request(self.method.clone(), &path, &query, body, key)?;
        (self.print)(response, self.status, output)
    }
}

fn parse_key_id(value: &str) -> Result<String, &'static str> {
    if value.is_empty()
        || matches!(value, "." | "..")
        || value.contains(['/', '\\', '%'])
        || value.chars().any(char::is_control)
    {
        return Err("expected a key identifier");
    }
    Ok(value.to_owned())
}

fn parse_idempotency_key(value: &str) -> Result<String, &'static str> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',')
    {
        return Err("expected 1–128 printable ASCII characters excluding spaces and commas");
    }
    Ok(value.to_owned())
}

#[derive(Clone, Copy)]
enum Field {
    Text,
    OptionalText,
    TenantKeyUpdate,
    Strings,
    Revision,
    SomeRevision,
    NoRevision,
    Seconds,
    OptionalSeconds,
    MaxItems,
    BatchSize,
    Port,
    Bool,
    ProviderKind,
    OptionalPkceMetadataPolicy,
    OptionalTokenEndpointAuthMethod,
    EgressMode,
    AccentTheme,
    ColorScheme,
    SurfaceStyle,
    HostedLocale,
    SmtpTlsMode,
    MutationKind,
    Secret,
    OptionalSecret,
}

fn argument(cmd: Command, name: &'static str, kind: Field) -> Command {
    let flag = name.replace('_', "-");
    let arg = Arg::new(name).long(flag.clone());
    if matches!(kind, Field::Secret | Field::OptionalSecret) {
        let stdin = format!("{name}_stdin");
        let env = format!("{name}_env");
        let mut env_arg = Arg::new(env)
            .long(format!("{flag}-env"))
            .value_name("VARIABLE")
            .conflicts_with(stdin.clone())
            .help("Read the secret from an environment variable");
        if matches!(kind, Field::Secret) {
            env_arg = env_arg.required_unless_present(stdin.clone());
        }
        return cmd.arg(env_arg).arg(
            Arg::new(stdin)
                .long(format!("{flag}-stdin"))
                .action(ArgAction::SetTrue)
                .help("Read the secret from stdin"),
        );
    }
    let arg = match kind {
        Field::Text => arg.required(true),
        Field::OptionalText => arg,
        Field::TenantKeyUpdate => arg.help("Feishu/Lark tenant key; pass an empty value to clear"),
        Field::Strings => arg
            .action(ArgAction::Append)
            .help("Repeat for multiple values; omit for an empty list"),
        Field::Revision | Field::SomeRevision => arg
            .value_parser(value_parser!(i64).range(1..))
            .required(true),
        Field::NoRevision => return cmd,
        Field::Seconds | Field::OptionalSeconds => arg
            .value_parser(value_parser!(u32))
            .required(matches!(kind, Field::Seconds)),
        Field::MaxItems => arg.value_parser(value_parser!(u32).range(1..=1_000)),
        Field::BatchSize => arg.value_parser(value_parser!(u32).range(1..=10_000)),
        Field::Port => arg
            .value_parser(value_parser!(u16).range(1..))
            .required(true),
        Field::Bool => arg.value_parser(value_parser!(bool)).required(true),
        kind @ (Field::AccentTheme
        | Field::ColorScheme
        | Field::SurfaceStyle
        | Field::HostedLocale) => {
            let labels = match kind {
                Field::AccentTheme => control::AccentTheme::LABELS,
                Field::ColorScheme => control::ColorScheme::LABELS,
                Field::SurfaceStyle => control::SurfaceStyle::LABELS,
                Field::HostedLocale => control::HostedLocale::LABELS,
                _ => unreachable!(),
            };
            arg.value_parser(PossibleValuesParser::new(labels.iter().copied()))
                .required(true)
        }
        Field::ProviderKind => arg
            .value_parser(PossibleValuesParser::new(["oidc", "github", "feishu"]))
            .required(true),
        Field::OptionalPkceMetadataPolicy => arg.value_parser(PossibleValuesParser::new([
            "require_s256_metadata",
            "operator_verified_s256",
        ])),
        Field::OptionalTokenEndpointAuthMethod => arg.value_parser(PossibleValuesParser::new([
            "auto",
            "client_secret_basic",
            "client_secret_post",
        ])),
        Field::EgressMode => arg
            .value_parser(PossibleValuesParser::new(["allow_all", "allowlist"]))
            .required(true),
        Field::SmtpTlsMode => arg
            .value_parser(PossibleValuesParser::new(["implicit_tls", "starttls"]))
            .required(true),
        Field::MutationKind => arg
            .value_parser(PossibleValuesParser::new(["link", "unlink", "merge"]))
            .required(true),
        Field::Secret | Field::OptionalSecret => unreachable!(),
    };
    cmd.arg(arg)
}

fn optional_enum<T: DeserializeOwned>(args: &ArgMatches, name: &str) -> Option<T> {
    text(args, name).map(|value| {
        T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(value))
            .expect("CLI enum matches shared Control DTO")
    })
}

fn text<'a>(args: &'a ArgMatches, name: &str) -> Option<&'a str> {
    args.get_one::<String>(name).map(String::as_str)
}

fn field<T: Clone + Send + Sync + 'static>(args: &ArgMatches, name: &str) -> Option<T> {
    args.get_one::<T>(name).cloned()
}

fn secret(
    args: &ArgMatches,
    client: &ControlClient,
    name: &str,
) -> Result<Option<zeroize::Zeroizing<String>>, RemoteError> {
    client.read_secret(
        text(args, &format!("{name}_env")),
        args.get_flag(&format!("{name}_stdin")),
    )
}

fn print_response<T: DeserializeOwned + Serialize>(
    response: Response,
    status: u16,
    output: &mut dyn Write,
) -> Result<(), RemoteError> {
    remote::write_json(output, &remote::decode::<T>(response, status)?)
}

// Event payloads can contain user projections. Operator CLI output is event metadata.
#[derive(Serialize)]
struct EventSummary {
    id: String,
    application_id: String,
    event_type: String,
    created_at: String,
}

impl From<control::WebhookEvent> for EventSummary {
    fn from(event: control::WebhookEvent) -> Self {
        Self {
            id: event.id,
            application_id: event.application_id,
            event_type: event.event_type,
            created_at: event.created_at,
        }
    }
}

fn print_event(response: Response, status: u16, output: &mut dyn Write) -> Result<(), RemoteError> {
    let event = remote::decode::<control::WebhookEvent>(response, status)?;
    remote::write_json(output, &EventSummary::from(event))
}

fn print_event_page(
    response: Response,
    status: u16,
    output: &mut dyn Write,
) -> Result<(), RemoteError> {
    let page = remote::decode::<control::WebhookEvents>(response, status)?;
    let items: Vec<_> = page.items.into_iter().map(EventSummary::from).collect();
    remote::write_json(
        output,
        &serde_json::json!({"items": items, "next_cursor": page.next_cursor}),
    )
}

#[cfg(test)]
mod tests;

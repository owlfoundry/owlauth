-- OwlAuth v1 baseline. Project-owned references carry their owning project ID.
CREATE TABLE projects (
    id uuid PRIMARY KEY,
    public_id text NOT NULL UNIQUE,
    name text NOT NULL,
    belongs_to text,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'deleting')),
    deletion_requested_at timestamptz,
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    access_token_ttl_seconds integer NOT NULL DEFAULT 300 CHECK (access_token_ttl_seconds BETWEEN 60 AND 3600),
    application_session_ttl_seconds integer NOT NULL DEFAULT 2592000 CHECK (application_session_ttl_seconds > 0),
    browser_session_ttl_seconds integer NOT NULL DEFAULT 604800 CHECK (browser_session_ttl_seconds > 0),
    provider_egress_mode text NOT NULL DEFAULT 'allow_all' CHECK (provider_egress_mode IN ('allow_all', 'allowlist')),
    provider_egress_allowed_origins text[] NOT NULL DEFAULT '{}',
    provider_egress_allowlist cidr[] NOT NULL DEFAULT '{}',
    email_enabled boolean NOT NULL DEFAULT false,
    email_otp_enabled boolean NOT NULL DEFAULT true,
    email_magic_link_enabled boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'deleting') = (deletion_requested_at IS NOT NULL))
);
CREATE INDEX projects_owner_idx ON projects (belongs_to, id);
CREATE INDEX projects_deleting_idx ON projects (deletion_requested_at, id) WHERE status = 'deleting';

CREATE TABLE applications (
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    id uuid NOT NULL,
    public_id text NOT NULL,
    name text NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    allowed_origins text[] NOT NULL DEFAULT '{}',
    redirect_uris text[] NOT NULL DEFAULT '{}',
    email_enabled boolean NOT NULL DEFAULT false,
    projection_fields text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, public_id)
);

CREATE TABLE application_publishable_keys (
    project_id uuid NOT NULL,
    application_id uuid NOT NULL,
    public_key text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (project_id, application_id, public_key),
    FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE
);

CREATE TABLE provider_configurations (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    id uuid NOT NULL,
    provider_key text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('oidc', 'github')),
    display_name text NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    scopes text[] NOT NULL DEFAULT '{}',
    secret_envelope bytea,
    secret_provider_id text,
    secret_format_version integer CHECK (secret_format_version BETWEEN 1 AND 65535),
    secret_generation bigint NOT NULL DEFAULT 1 CHECK (secret_generation > 0),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, provider_key),
    CHECK (num_nonnulls(secret_envelope, secret_provider_id, secret_format_version) IN (0, 3))
);

CREATE TABLE application_provider_assignments (
    project_id uuid NOT NULL,
    application_id uuid NOT NULL,
    provider_id uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, application_id, provider_id),
    FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE,
    FOREIGN KEY (project_id, provider_id) REFERENCES provider_configurations ON DELETE CASCADE
);
CREATE INDEX application_provider_assignments_provider_idx ON application_provider_assignments (project_id, provider_id);

CREATE TABLE project_signing_keys (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    id uuid NOT NULL,
    key_id text NOT NULL,
    provider_id text NOT NULL,
    provider_format_version integer NOT NULL CHECK (provider_format_version BETWEEN 1 AND 65535),
    signing_handle bytea,
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    status text NOT NULL CHECK (status IN ('pending', 'active', 'verify_only', 'revoked')),
    created_at timestamptz NOT NULL DEFAULT now(),
    activates_at timestamptz,
    verify_until timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, key_id)
);
CREATE UNIQUE INDEX project_signing_keys_active_idx ON project_signing_keys (project_id) WHERE status = 'active';

-- Only externally provisioned signing keys need a durable operation and lease.
CREATE TABLE signing_key_operations (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    id uuid NOT NULL,
    signing_key_id uuid,
    provider_id text NOT NULL,
    provider_format_version integer NOT NULL CHECK (provider_format_version BETWEEN 1 AND 65535),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    status text NOT NULL CHECK (status IN ('pending', 'complete', 'cleanup_pending', 'cleanup_blocked', 'destroyed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_token uuid,
    lease_until timestamptz,
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, signing_key_id) REFERENCES project_signing_keys ON DELETE SET NULL (signing_key_id)
);
CREATE INDEX signing_key_operations_signing_key_idx ON signing_key_operations (project_id, signing_key_id);
CREATE INDEX signing_key_operations_due_idx ON signing_key_operations (next_attempt_at, id)
    WHERE status IN ('pending', 'cleanup_pending');

CREATE TABLE project_server_keys (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    id uuid NOT NULL,
    key_id text NOT NULL UNIQUE,
    display_prefix text NOT NULL,
    name text NOT NULL,
    digest_version integer NOT NULL CHECK (digest_version > 0),
    credential_digest bytea NOT NULL CHECK (octet_length(credential_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    last_used_at timestamptz,
    PRIMARY KEY (project_id, id)
);

CREATE TABLE project_users (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    id uuid NOT NULL,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    user_revision bigint NOT NULL DEFAULT 1 CHECK (user_revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id)
);
CREATE INDEX project_users_created_idx ON project_users (project_id, created_at, id);

CREATE TABLE user_identities (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    provider_issuer text NOT NULL,
    provider_subject text NOT NULL,
    provider_id uuid,
    kind text NOT NULL CHECK (kind IN ('oidc', 'github', 'email')),
    verified_email_envelope bytea,
    profile jsonb NOT NULL DEFAULT '{}',
    primary_profile boolean NOT NULL DEFAULT false,
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, provider_issuer, provider_subject),
    FOREIGN KEY (project_id, user_id) REFERENCES project_users ON DELETE CASCADE,
    FOREIGN KEY (project_id, provider_id) REFERENCES provider_configurations ON DELETE SET NULL (provider_id)
);
CREATE INDEX user_identities_user_idx ON user_identities (project_id, user_id);
CREATE INDEX user_identities_provider_idx ON user_identities (project_id, provider_id);
CREATE UNIQUE INDEX user_identities_primary_idx ON user_identities (project_id, user_id) WHERE primary_profile;

CREATE TABLE email_identity_aliases (
    project_id uuid NOT NULL,
    identity_id uuid NOT NULL,
    digest_version integer NOT NULL CHECK (digest_version > 0),
    address_digest bytea NOT NULL CHECK (octet_length(address_digest) = 32),
    PRIMARY KEY (project_id, digest_version, address_digest),
    FOREIGN KEY (project_id, identity_id) REFERENCES user_identities ON DELETE CASCADE
);
CREATE INDEX email_identity_aliases_identity_idx ON email_identity_aliases (project_id, identity_id);

CREATE TABLE user_merge_tombstones (
    project_id uuid NOT NULL,
    merged_user_id uuid NOT NULL,
    surviving_user_id uuid NOT NULL,
    merged_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, merged_user_id),
    FOREIGN KEY (project_id, surviving_user_id) REFERENCES project_users ON DELETE CASCADE,
    CHECK (merged_user_id <> surviving_user_id)
);
CREATE INDEX user_merge_tombstones_survivor_idx ON user_merge_tombstones (project_id, surviving_user_id);

CREATE TABLE application_user_bindings (
    project_id uuid NOT NULL,
    application_id uuid NOT NULL,
    user_id uuid NOT NULL,
    projection jsonb NOT NULL DEFAULT '{}',
    projection_revision bigint NOT NULL DEFAULT 1 CHECK (projection_revision > 0),
    verified_email_envelope bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, application_id, user_id),
    FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE,
    FOREIGN KEY (project_id, user_id) REFERENCES project_users ON DELETE CASCADE
);
CREATE INDEX application_user_bindings_user_idx ON application_user_bindings (project_id, user_id);

CREATE TABLE project_browser_sessions (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    cookie_digest bytea NOT NULL CHECK (octet_length(cookie_digest) = 32),
    digest_version integer NOT NULL CHECK (digest_version > 0),
    project_revision bigint NOT NULL CHECK (project_revision > 0),
    user_revision bigint NOT NULL CHECK (user_revision > 0),
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, digest_version, cookie_digest),
    FOREIGN KEY (project_id, user_id) REFERENCES project_users ON DELETE CASCADE
);
CREATE INDEX project_browser_sessions_expiry_idx ON project_browser_sessions (expires_at);
CREATE INDEX project_browser_sessions_user_idx ON project_browser_sessions (project_id, user_id);

CREATE TABLE auth_interactions (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    user_id uuid,
    browser_session_id uuid,
    redirect_uri text NOT NULL,
    client_state text NOT NULL,
    pkce_challenge bytea NOT NULL CHECK (octet_length(pkce_challenge) = 32),
    browser_binding_digest bytea CHECK (octet_length(browser_binding_digest) = 32),
    browser_binding_version integer CHECK (browser_binding_version > 0),
    project_revision bigint NOT NULL CHECK (project_revision > 0),
    application_revision bigint NOT NULL CHECK (application_revision > 0),
    bootstrap_digest bytea NOT NULL CHECK (octet_length(bootstrap_digest) = 32),
    bootstrap_digest_version integer NOT NULL CHECK (bootstrap_digest_version > 0),
    user_revision bigint CHECK (user_revision > 0),
    status text NOT NULL DEFAULT 'started' CHECK (status IN ('started', 'verified', 'consumed', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    handoff_digest bytea CHECK (octet_length(handoff_digest) = 32),
    handoff_digest_version integer CHECK (handoff_digest_version > 0),
    handoff_expires_at timestamptz,
    handoff_consumed_at timestamptz,
    PRIMARY KEY (project_id, id),
    CHECK (num_nonnulls(handoff_digest, handoff_digest_version, handoff_expires_at) IN (0, 3)),
    CHECK ((browser_binding_digest IS NULL) = (browser_binding_version IS NULL)),
    FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE,
    FOREIGN KEY (project_id, user_id) REFERENCES project_users ON DELETE CASCADE,
    FOREIGN KEY (project_id, browser_session_id) REFERENCES project_browser_sessions ON DELETE SET NULL (browser_session_id)
);
CREATE UNIQUE INDEX auth_interactions_handoff_idx ON auth_interactions (project_id, handoff_digest_version, handoff_digest)
    WHERE handoff_digest IS NOT NULL;
CREATE INDEX auth_interactions_application_idx ON auth_interactions (project_id, application_id);
CREATE INDEX auth_interactions_user_idx ON auth_interactions (project_id, user_id);
CREATE INDEX auth_interactions_browser_idx ON auth_interactions (project_id, browser_session_id);
CREATE INDEX auth_interactions_expiry_idx ON auth_interactions (expires_at);

CREATE TABLE identity_mutation_intents (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('link', 'unlink', 'merge')),
    user_id uuid NOT NULL,
    other_user_id uuid,
    identity_id uuid,
    project_revision bigint NOT NULL CHECK (project_revision > 0),
    user_revision bigint NOT NULL CHECK (user_revision > 0),
    other_user_revision bigint CHECK (other_user_revision > 0),
    bootstrap_digest bytea NOT NULL CHECK (octet_length(bootstrap_digest) = 32),
    bootstrap_digest_version integer NOT NULL CHECK (bootstrap_digest_version > 0),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'cancelled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    ready_at timestamptz,
    completed_at timestamptz,
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, user_id) REFERENCES project_users ON DELETE CASCADE,
    FOREIGN KEY (project_id, other_user_id) REFERENCES project_users ON DELETE SET NULL (other_user_id),
    FOREIGN KEY (project_id, identity_id) REFERENCES user_identities ON DELETE SET NULL (identity_id),
    CHECK (other_user_id <> user_id)
);
CREATE INDEX identity_mutation_intents_expiry_idx ON identity_mutation_intents (expires_at);
CREATE INDEX identity_mutation_intents_user_idx ON identity_mutation_intents (project_id, user_id);
CREATE INDEX identity_mutation_intents_other_user_idx ON identity_mutation_intents (project_id, other_user_id);
CREATE INDEX identity_mutation_intents_identity_idx ON identity_mutation_intents (project_id, identity_id);

CREATE TABLE identity_mutation_slots (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    intent_id uuid NOT NULL,
    ordinal smallint NOT NULL CHECK (ordinal BETWEEN 1 AND 2),
    purpose text NOT NULL CHECK (purpose IN ('existing_identity', 'new_identity')),
    expected_user_id uuid,
    expected_identity_id uuid,
    expected_identity_revision bigint CHECK (expected_identity_revision > 0),
    verified_identity_id uuid,
    proof_provider_id uuid,
    proof_provider_revision bigint CHECK (proof_provider_revision > 0),
    proof_issuer text,
    proof_subject text,
    proof_profile jsonb,
    verified_email_envelope bytea,
    verified_at timestamptz,
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, intent_id, ordinal),
    FOREIGN KEY (project_id, intent_id) REFERENCES identity_mutation_intents ON DELETE CASCADE,
    FOREIGN KEY (project_id, expected_user_id) REFERENCES project_users ON DELETE SET NULL (expected_user_id),
    FOREIGN KEY (project_id, expected_identity_id) REFERENCES user_identities ON DELETE SET NULL (expected_identity_id),
    FOREIGN KEY (project_id, verified_identity_id) REFERENCES user_identities ON DELETE SET NULL (verified_identity_id),
    FOREIGN KEY (project_id, proof_provider_id) REFERENCES provider_configurations ON DELETE SET NULL (proof_provider_id)
);
CREATE INDEX identity_mutation_slots_expected_user_idx ON identity_mutation_slots (project_id, expected_user_id);
CREATE INDEX identity_mutation_slots_expected_identity_idx ON identity_mutation_slots (project_id, expected_identity_id);
CREATE INDEX identity_mutation_slots_identity_idx ON identity_mutation_slots (project_id, verified_identity_id);
CREATE INDEX identity_mutation_slots_provider_idx ON identity_mutation_slots (project_id, proof_provider_id);

CREATE TABLE smtp_configurations (
    id uuid PRIMARY KEY,
    project_id uuid REFERENCES projects ON DELETE CASCADE,
    name text NOT NULL,
    host text NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    tls_mode text NOT NULL CHECK (tls_mode IN ('implicit_tls', 'starttls')),
    sender_address text NOT NULL,
    username text,
    secret_envelope bytea,
    secret_provider_id text,
    secret_format_version integer CHECK (secret_format_version BETWEEN 1 AND 65535),
    secret_generation bigint NOT NULL DEFAULT 1 CHECK (secret_generation > 0),
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'disabled', 'compromised')),
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    last_test_status text CHECK (last_test_status IN ('succeeded', 'failed')),
    last_test_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (project_id, name),
    CHECK (num_nonnulls(secret_envelope, secret_provider_id, secret_format_version) IN (0, 3)),
    CHECK ((last_test_status IS NULL) = (last_test_at IS NULL))
);
CREATE UNIQUE INDEX smtp_configurations_active_idx ON smtp_configurations (project_id) NULLS NOT DISTINCT WHERE status = 'active';

-- One bounded magic transfer belongs to the challenge and expires with it.
CREATE TABLE email_challenges (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    interaction_id uuid,
    mutation_slot_id uuid,
    method text NOT NULL CHECK (method IN ('otp', 'magic_link')),
    address_envelope bytea NOT NULL,
    smtp_configuration_id uuid REFERENCES smtp_configurations ON DELETE SET NULL,
    smtp_security_revision bigint CHECK (smtp_security_revision > 0),
    proof_digest bytea NOT NULL CHECK (octet_length(proof_digest) = 32),
    digest_version integer NOT NULL CHECK (digest_version > 0),
    attempts smallint NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    transfer_digest bytea CHECK (octet_length(transfer_digest) = 32),
    transfer_digest_version integer CHECK (transfer_digest_version > 0),
    transfer_expires_at timestamptz,
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, interaction_id) REFERENCES auth_interactions ON DELETE CASCADE,
    FOREIGN KEY (project_id, mutation_slot_id) REFERENCES identity_mutation_slots ON DELETE CASCADE,
    CHECK (num_nonnulls(interaction_id, mutation_slot_id) = 1)
);
CREATE INDEX email_challenges_interaction_idx ON email_challenges (project_id, interaction_id);
CREATE INDEX email_challenges_slot_idx ON email_challenges (project_id, mutation_slot_id);
CREATE INDEX email_challenges_smtp_idx ON email_challenges (smtp_configuration_id);
CREATE INDEX email_challenges_expiry_idx ON email_challenges (expires_at);

CREATE TABLE provider_callback_states (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    provider_id uuid NOT NULL,
    interaction_id uuid,
    mutation_slot_id uuid,
    provider_revision bigint NOT NULL CHECK (provider_revision > 0),
    state_digest bytea NOT NULL CHECK (octet_length(state_digest) = 32),
    digest_version integer NOT NULL CHECK (digest_version > 0),
    pkce_verifier_envelope bytea NOT NULL,
    oidc_nonce_digest bytea CHECK (octet_length(oidc_nonce_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, digest_version, state_digest),
    FOREIGN KEY (project_id, provider_id) REFERENCES provider_configurations ON DELETE CASCADE,
    FOREIGN KEY (project_id, interaction_id) REFERENCES auth_interactions ON DELETE CASCADE,
    FOREIGN KEY (project_id, mutation_slot_id) REFERENCES identity_mutation_slots ON DELETE CASCADE,
    CHECK (num_nonnulls(interaction_id, mutation_slot_id) = 1)
);
CREATE INDEX provider_callback_states_provider_idx ON provider_callback_states (project_id, provider_id);
CREATE INDEX provider_callback_states_interaction_idx ON provider_callback_states (project_id, interaction_id);
CREATE INDEX provider_callback_states_slot_idx ON provider_callback_states (project_id, mutation_slot_id);
CREATE INDEX provider_callback_states_expiry_idx ON provider_callback_states (expires_at);

CREATE TABLE application_sessions (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    user_id uuid NOT NULL,
    browser_session_id uuid,
    project_revision bigint NOT NULL CHECK (project_revision > 0),
    application_revision bigint NOT NULL CHECK (application_revision > 0),
    user_revision bigint NOT NULL CHECK (user_revision > 0),
    browser_revision bigint CHECK (browser_revision > 0),
    refresh_status text NOT NULL DEFAULT 'active' CHECK (refresh_status IN ('active', 'revoked', 'compromised')),
    refresh_generation integer NOT NULL DEFAULT 1 CHECK (refresh_generation > 0),
    refresh_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, application_id, user_id) REFERENCES application_user_bindings ON DELETE CASCADE,
    FOREIGN KEY (project_id, browser_session_id) REFERENCES project_browser_sessions ON DELETE CASCADE
);
CREATE INDEX application_sessions_binding_idx ON application_sessions (project_id, application_id, user_id);
CREATE INDEX application_sessions_user_idx ON application_sessions (project_id, user_id);
CREATE INDEX application_sessions_browser_idx ON application_sessions (project_id, browser_session_id);
CREATE INDEX application_sessions_expiry_idx ON application_sessions (expires_at);

CREATE TABLE browser_logout_preparations (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    application_session_id uuid NOT NULL,
    redirect_uri text NOT NULL,
    challenge_digest bytea NOT NULL CHECK (octet_length(challenge_digest) = 32),
    digest_version integer NOT NULL CHECK (digest_version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, application_session_id) REFERENCES application_sessions ON DELETE CASCADE
);
CREATE INDEX browser_logout_preparations_expiry_idx ON browser_logout_preparations (expires_at);
CREATE INDEX browser_logout_preparations_session_idx ON browser_logout_preparations (project_id, application_session_id);

CREATE TABLE refresh_token_generations (
    project_id uuid NOT NULL,
    session_id uuid NOT NULL,
    generation integer NOT NULL CHECK (generation > 0),
    token_digest bytea NOT NULL CHECK (octet_length(token_digest) = 32),
    digest_version integer NOT NULL CHECK (digest_version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    consumed_at timestamptz,
    retain_until timestamptz NOT NULL,
    PRIMARY KEY (project_id, session_id, generation),
    UNIQUE (project_id, digest_version, token_digest),
    FOREIGN KEY (project_id, session_id) REFERENCES application_sessions ON DELETE CASCADE
);
CREATE INDEX refresh_token_generations_expiry_idx ON refresh_token_generations (retain_until);

CREATE TABLE mail_jobs (
    project_id uuid NOT NULL REFERENCES projects ON DELETE CASCADE,
    id uuid NOT NULL,
    challenge_id uuid,
    smtp_configuration_id uuid NOT NULL REFERENCES smtp_configurations ON DELETE CASCADE,
    smtp_security_revision bigint NOT NULL CHECK (smtp_security_revision > 0),
    payload_envelope bytea,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sending', 'sent', 'failed', 'cancelled')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    lease_token uuid,
    lease_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, challenge_id) REFERENCES email_challenges ON DELETE CASCADE
);
CREATE INDEX mail_jobs_challenge_idx ON mail_jobs (project_id, challenge_id);
CREATE INDEX mail_jobs_smtp_idx ON mail_jobs (smtp_configuration_id);
CREATE INDEX mail_jobs_due_idx ON mail_jobs (next_attempt_at, id) WHERE status IN ('pending', 'sending');

-- The two fixed secret slots enforce the bounded overlap without a generation ledger.
CREATE TABLE webhook_endpoints (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    url text NOT NULL,
    event_types text[] NOT NULL DEFAULT '{}',
    status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'disabled')),
    security_revision bigint NOT NULL DEFAULT 1 CHECK (security_revision > 0),
    secret_generation bigint NOT NULL DEFAULT 1 CHECK (secret_generation > 0),
    secret_envelope bytea,
    secret_provider_id text,
    secret_format_version integer CHECK (secret_format_version BETWEEN 1 AND 65535),
    previous_secret_envelope bytea,
    previous_secret_provider_id text,
    previous_secret_format_version integer CHECK (previous_secret_format_version BETWEEN 1 AND 65535),
    previous_secret_expires_at timestamptz,
    last_test_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, application_id, id),
    FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE,
    CHECK (num_nonnulls(secret_envelope, secret_provider_id, secret_format_version) IN (0, 3)),
    CHECK (num_nonnulls(previous_secret_envelope, previous_secret_provider_id, previous_secret_format_version, previous_secret_expires_at) IN (0, 4))
);

CREATE TABLE webhook_events (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    event_type text NOT NULL,
    payload jsonb NOT NULL,
    verified_email_envelope bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    UNIQUE (project_id, application_id, id),
    FOREIGN KEY (project_id, application_id) REFERENCES applications ON DELETE CASCADE
);

CREATE TABLE webhook_deliveries (
    project_id uuid NOT NULL,
    id uuid NOT NULL,
    application_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    event_id uuid NOT NULL,
    replay_of uuid,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sending', 'delivered', 'failed', 'cancelled')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_token uuid,
    lease_until timestamptz,
    last_http_status smallint CHECK (last_http_status BETWEEN 100 AND 599),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, id),
    FOREIGN KEY (project_id, application_id, endpoint_id) REFERENCES webhook_endpoints (project_id, application_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, application_id, event_id) REFERENCES webhook_events (project_id, application_id, id) ON DELETE CASCADE,
    FOREIGN KEY (project_id, replay_of) REFERENCES webhook_deliveries ON DELETE CASCADE
);
CREATE INDEX webhook_deliveries_endpoint_idx ON webhook_deliveries (project_id, application_id, endpoint_id);
CREATE INDEX webhook_deliveries_event_idx ON webhook_deliveries (project_id, application_id, event_id);
CREATE INDEX webhook_deliveries_replay_idx ON webhook_deliveries (project_id, replay_of);
CREATE UNIQUE INDEX webhook_deliveries_first_idx ON webhook_deliveries (project_id, endpoint_id, event_id) WHERE replay_of IS NULL;
CREATE INDEX webhook_deliveries_due_idx ON webhook_deliveries (next_attempt_at, id) WHERE status IN ('pending', 'sending');

CREATE TABLE control_idempotency_records (
    id uuid PRIMARY KEY,
    project_id uuid REFERENCES projects ON DELETE CASCADE,
    operation text NOT NULL,
    idempotency_key text NOT NULL,
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    fingerprint_version integer NOT NULL CHECK (fingerprint_version > 0),
    response_status smallint NOT NULL CHECK (response_status BETWEEN 200 AND 299),
    response_body jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    UNIQUE NULLS NOT DISTINCT (project_id, operation, idempotency_key)
);
CREATE INDEX control_idempotency_records_expiry_idx ON control_idempotency_records (expires_at);

CREATE TABLE audit_events (
    id uuid PRIMARY KEY,
    project_id uuid REFERENCES projects ON DELETE CASCADE,
    actor text NOT NULL,
    action text NOT NULL,
    resource_id uuid,
    request_id uuid,
    details jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_project_idx ON audit_events (project_id, created_at, id);

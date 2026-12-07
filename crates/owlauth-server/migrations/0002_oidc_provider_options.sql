ALTER TABLE provider_configurations
    ADD COLUMN pkce_metadata_policy text NOT NULL DEFAULT 'require_s256_metadata'
        CHECK (pkce_metadata_policy IN ('require_s256_metadata', 'operator_verified_s256')),
    ADD COLUMN token_endpoint_auth_method text NOT NULL DEFAULT 'auto'
        CHECK (token_endpoint_auth_method IN ('auto', 'client_secret_basic', 'client_secret_post')),
    ADD CONSTRAINT provider_configurations_oidc_options_check
        CHECK (kind = 'oidc' OR (pkce_metadata_policy = 'require_s256_metadata' AND token_endpoint_auth_method = 'auto'));

ALTER TABLE provider_configurations
    DROP CONSTRAINT provider_configurations_kind_check,
    ADD CONSTRAINT provider_configurations_kind_check CHECK (kind IN ('oidc', 'github', 'feishu')),
    ADD COLUMN expected_tenant_key text,
    ADD CONSTRAINT provider_configurations_expected_tenant_key_check
        CHECK (expected_tenant_key IS NULL OR (kind = 'feishu' AND length(expected_tenant_key) BETWEEN 1 AND 128));

ALTER TABLE user_identities
    DROP CONSTRAINT user_identities_kind_check,
    ADD CONSTRAINT user_identities_kind_check CHECK (kind IN ('email', 'oidc', 'github', 'feishu'));

ALTER TABLE projects
    ADD COLUMN accent_theme text NOT NULL DEFAULT 'teal'
        CHECK (accent_theme IN ('teal', 'neutral', 'blue', 'indigo', 'emerald', 'amber', 'rose')),
    ADD COLUMN color_scheme text NOT NULL DEFAULT 'system'
        CHECK (color_scheme IN ('system', 'light', 'dark')),
    ADD COLUMN surface_style text NOT NULL DEFAULT 'grid'
        CHECK (surface_style IN ('grid', 'plain')),
    ADD COLUMN show_powered_by boolean NOT NULL DEFAULT true,
    ADD COLUMN default_locale text NOT NULL DEFAULT 'en'
        CHECK (default_locale IN ('en', 'zh-CN', 'zh-TW', 'ja', 'ko', 'es', 'pt-BR', 'fr', 'de', 'ar')),
    ADD COLUMN presentation_revision bigint NOT NULL DEFAULT 1 CHECK (presentation_revision > 0);

ALTER TABLE browser_logout_preparations ADD COLUMN ui_locale text
    CHECK (ui_locale IN ('en', 'zh-CN', 'zh-TW', 'ja', 'ko', 'es', 'pt-BR', 'fr', 'de', 'ar'));

ALTER TABLE email_challenges ADD COLUMN lang text
    CHECK (lang IN ('en', 'zh-CN', 'zh-TW', 'ja', 'ko', 'es', 'pt-BR', 'fr', 'de', 'ar'));

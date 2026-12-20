-- Null idle policy leaves existing Applications and sessions fixed.
ALTER TABLE applications
    ADD COLUMN session_policy_revision bigint NOT NULL DEFAULT 1 CHECK (session_policy_revision > 0),
    ADD COLUMN session_idle_seconds integer CHECK (session_idle_seconds BETWEEN 60 AND 31536000),
    ADD COLUMN session_max_seconds integer CHECK (session_max_seconds BETWEEN 60 AND 31536000),
    ADD COLUMN session_unbounded boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT applications_session_policy_check CHECK (
        (session_idle_seconds IS NOT NULL OR (session_max_seconds IS NULL AND NOT session_unbounded))
        AND (session_max_seconds IS NULL OR (session_max_seconds >= session_idle_seconds AND NOT session_unbounded))
    );

ALTER TABLE application_sessions
    ADD COLUMN session_policy_revision bigint CHECK (session_policy_revision > 0),
    ADD COLUMN idle_window_seconds integer CHECK (idle_window_seconds BETWEEN 60 AND 31536000),
    ADD COLUMN absolute_expires_at timestamptz,
    ADD CONSTRAINT application_sessions_idle_policy_check CHECK (
        (session_policy_revision IS NULL AND idle_window_seconds IS NULL AND absolute_expires_at IS NULL)
        OR (session_policy_revision IS NOT NULL AND idle_window_seconds IS NOT NULL
            AND browser_session_id IS NOT NULL AND refresh_expires_at = expires_at
            AND (absolute_expires_at IS NULL OR expires_at <= absolute_expires_at))
    );

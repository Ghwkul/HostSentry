-- PatchGuard Wave 1 Enterprise Schema (idempotent)
-- Users, Sessions, SMTP, Alert Rules, Deliveries, Branding CMS, CVE Watchlist, Jobs, Reports

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username      TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL DEFAULT '',
    full_name     TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer'
                  CHECK (role IN ('admin', 'sec_analyst', 'patch_operator', 'patch_approver', 'auditor', 'viewer')),
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'disabled')),
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_role_status ON users (role, status);

CREATE TABLE IF NOT EXISTS user_sessions (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    ip_addr    TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions (expires_at);

CREATE TABLE IF NOT EXISTS smtp_settings (
    id                 TEXT PRIMARY KEY DEFAULT 'default',
    enabled            BOOLEAN NOT NULL DEFAULT FALSE,
    host               TEXT NOT NULL DEFAULT '',
    port               INT NOT NULL DEFAULT 587,
    tls_mode           TEXT NOT NULL DEFAULT 'starttls'
                       CHECK (tls_mode IN ('starttls', 'tls', 'none')),
    username           TEXT NOT NULL DEFAULT '',
    password_enc       TEXT NOT NULL DEFAULT '',
    from_address       TEXT NOT NULL DEFAULT '',
    from_name          TEXT NOT NULL DEFAULT 'PatchGuard Alerts',
    default_recipients TEXT[] NOT NULL DEFAULT '{}',
    cooldown_minutes   INT NOT NULL DEFAULT 30,
    digest_enabled     BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO smtp_settings (id) VALUES ('default') ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS alert_rules (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL,
    channel     TEXT NOT NULL
                CHECK (channel IN ('email', 'slack', 'discord', 'teams', 'mattermost', 'ntfy', 'generic', 'webhook')),
    target      TEXT NOT NULL DEFAULT '',
    events      TEXT[] NOT NULL DEFAULT '{}',
    min_severity TEXT NOT NULL DEFAULT 'high',
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alert_rules_enabled ON alert_rules (enabled);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id     UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
    channel     TEXT NOT NULL,
    target      TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    subject     TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'sent', 'failed')),
    error_msg   TEXT NOT NULL DEFAULT '',
    attempts    INT NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_deliveries_created ON notification_deliveries (created_at DESC);

CREATE TABLE IF NOT EXISTS branding_settings (
    id            TEXT PRIMARY KEY DEFAULT 'default',
    company_name  TEXT NOT NULL DEFAULT 'PatchGuard',
    product_name  TEXT NOT NULL DEFAULT 'PatchGuard Enterprise',
    report_title  TEXT NOT NULL DEFAULT 'Vulnerability Assessment Report',
    report_footer TEXT NOT NULL DEFAULT 'Confidential — Internal Security Use Only',
    logo_data_url TEXT NOT NULL DEFAULT '',
    primary_color TEXT NOT NULL DEFAULT '#38bdf8',
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO branding_settings (id) VALUES ('default') ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS cve_watchlist (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vuln_id    TEXT NOT NULL UNIQUE,
    label      TEXT NOT NULL DEFAULT '',
    notes      TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS job_runs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_name        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'running'
                    CHECK (status IN ('running', 'completed', 'failed')),
    items_processed INT NOT NULL DEFAULT 0,
    error_msg       TEXT NOT NULL DEFAULT '',
    duration_ms     INT NOT NULL DEFAULT 0,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_job_runs_name_started ON job_runs (job_name, started_at DESC);

CREATE TABLE IF NOT EXISTS report_jobs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    requested_by TEXT NOT NULL,
    format       TEXT NOT NULL CHECK (format IN ('csv', 'xlsx')),
    scope        TEXT NOT NULL DEFAULT 'fleet',
    filters      JSONB NOT NULL DEFAULT '{}'::jsonb,
    row_count    INT NOT NULL DEFAULT 0,
    size_bytes   INT NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_report_jobs_created ON report_jobs (created_at DESC);

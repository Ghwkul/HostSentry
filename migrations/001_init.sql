-- PatchGuard MVP Schema (PostgreSQL 16/17)
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token       TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    env         TEXT NOT NULL DEFAULT 'prod',
    expires_at  TIMESTAMPTZ NOT NULL,
    max_uses    INT NOT NULL DEFAULT 100,
    uses_count  INT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS assets (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        TEXT NOT NULL DEFAULT 'default',
    agent_id         TEXT NOT NULL UNIQUE,
    agent_token_hash TEXT NOT NULL UNIQUE,
    hostname         TEXT NOT NULL,
    fqdn             TEXT NOT NULL DEFAULT '',
    os_family        TEXT NOT NULL DEFAULT 'linux',
    distro           TEXT NOT NULL DEFAULT '',
    distro_release   TEXT NOT NULL DEFAULT '',
    os_build_ubr     TEXT NOT NULL DEFAULT '',
    kernel_version   TEXT NOT NULL DEFAULT '',
    arch             TEXT NOT NULL DEFAULT '',
    ip_addrs         TEXT[] NOT NULL DEFAULT '{}',
    env              TEXT NOT NULL DEFAULT 'prod',
    criticality      INT NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
    internet_exposed BOOLEAN NOT NULL DEFAULT FALSE,
    status           TEXT NOT NULL DEFAULT 'active',
    agent_version    TEXT NOT NULL DEFAULT '0.1.0',
    last_seen_at     TIMESTAMPTZ,
    fingerprint      TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_assets_tenant_status ON assets (tenant_id, status, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_assets_distro_release ON assets (distro, distro_release, arch);
CREATE INDEX IF NOT EXISTS idx_assets_fingerprint ON assets (fingerprint);

CREATE TABLE IF NOT EXISTS inventory_snapshots (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    collector_scope TEXT NOT NULL,
    seq             BIGINT NOT NULL DEFAULT 0,
    delta_mode      TEXT NOT NULL DEFAULT 'full',
    base_hash       TEXT NOT NULL DEFAULT '',
    result_hash     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'ok',
    item_count      INT NOT NULL DEFAULT 0,
    captured_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_snapshots_asset_scope ON inventory_snapshots (asset_id, collector_scope, captured_at DESC);

CREATE TABLE IF NOT EXISTS inventory_items_current (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    collector_scope TEXT NOT NULL,
    item_key        TEXT NOT NULL,
    item_type       TEXT NOT NULL,
    ecosystem       TEXT NOT NULL DEFAULT '',
    name            TEXT NOT NULL,
    source_pkg      TEXT NOT NULL DEFAULT '',
    purl_base       TEXT NOT NULL DEFAULT '',
    version         TEXT NOT NULL DEFAULT '',
    evr             TEXT NOT NULL DEFAULT '',
    arch            TEXT NOT NULL DEFAULT '',
    install_path    TEXT NOT NULL DEFAULT '',
    confidence      TEXT NOT NULL DEFAULT 'exact',
    sha256          TEXT NOT NULL DEFAULT '',
    running_stale   BOOLEAN NOT NULL DEFAULT FALSE,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_id, collector_scope, item_key)
);

CREATE INDEX IF NOT EXISTS idx_inv_items_asset_scope ON inventory_items_current (asset_id, collector_scope);
CREATE INDEX IF NOT EXISTS idx_inv_items_purl_base ON inventory_items_current (purl_base);
CREATE INDEX IF NOT EXISTS idx_inv_items_name_source ON inventory_items_current (ecosystem, name, source_pkg);

CREATE TABLE IF NOT EXISTS advisories (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vuln_id        TEXT NOT NULL,
    source         TEXT NOT NULL DEFAULT 'seed',
    ecosystem      TEXT NOT NULL DEFAULT '',
    distro         TEXT NOT NULL DEFAULT '',
    distro_release TEXT NOT NULL DEFAULT '',
    package_name   TEXT NOT NULL,
    source_pkg     TEXT NOT NULL DEFAULT '',
    purl_base      TEXT NOT NULL DEFAULT '',
    version_scheme TEXT NOT NULL DEFAULT 'generic',
    affected_range TEXT NOT NULL DEFAULT '',
    fixed_version  TEXT NOT NULL DEFAULT '',
    cvss_score     DOUBLE PRECISION NOT NULL DEFAULT 0,
    epss_score     DOUBLE PRECISION NOT NULL DEFAULT 0,
    is_kev         BOOLEAN NOT NULL DEFAULT FALSE,
    severity       TEXT NOT NULL DEFAULT 'medium',
    summary        TEXT NOT NULL DEFAULT '',
    published_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    modified_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status         TEXT NOT NULL DEFAULT 'active',
    UNIQUE (vuln_id, source, ecosystem, distro, distro_release, package_name)
);

CREATE INDEX IF NOT EXISTS idx_advisories_vuln ON advisories (vuln_id);
CREATE INDEX IF NOT EXISTS idx_advisories_lookup ON advisories (distro, distro_release, package_name, source_pkg);
CREATE INDEX IF NOT EXISTS idx_advisories_purl ON advisories (purl_base);
CREATE INDEX IF NOT EXISTS idx_advisories_kev ON advisories (is_kev, severity);

CREATE TABLE IF NOT EXISTS findings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id          UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    vuln_id           TEXT NOT NULL,
    advisory_id       UUID REFERENCES advisories(id) ON DELETE SET NULL,
    package_name      TEXT NOT NULL,
    installed_version TEXT NOT NULL DEFAULT '',
    fixed_version     TEXT NOT NULL DEFAULT '',
    match_basis       TEXT NOT NULL DEFAULT '',
    confidence        TEXT NOT NULL DEFAULT 'exact',
    risk_score        INT NOT NULL DEFAULT 0,
    severity          TEXT NOT NULL DEFAULT 'medium',
    is_kev            BOOLEAN NOT NULL DEFAULT FALSE,
    cvss_score        DOUBLE PRECISION NOT NULL DEFAULT 0,
    epss_score        DOUBLE PRECISION NOT NULL DEFAULT 0,
    state             TEXT NOT NULL DEFAULT 'open',
    summary           TEXT NOT NULL DEFAULT '',
    first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_id, vuln_id, package_name)
);

CREATE INDEX IF NOT EXISTS idx_findings_state_risk ON findings (state, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_findings_asset_state ON findings (asset_id, state);
CREATE INDEX IF NOT EXISTS idx_findings_vuln ON findings (vuln_id, state);

CREATE TABLE IF NOT EXISTS notifications (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    type           TEXT NOT NULL DEFAULT 'cve_alert',
    severity       TEXT NOT NULL DEFAULT 'high',
    title          TEXT NOT NULL,
    message        TEXT NOT NULL,
    vuln_id        TEXT NOT NULL DEFAULT '',
    affected_count INT NOT NULL DEFAULT 0,
    acked          BOOLEAN NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_notifications_created ON notifications (acked, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_type    TEXT NOT NULL,
    actor_id      TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL,
    resource_type TEXT NOT NULL DEFAULT '',
    resource_id   TEXT NOT NULL DEFAULT '',
    details       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs (action, created_at DESC);

CREATE TABLE IF NOT EXISTS agent_commands (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id   UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    type       TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    status     TEXT NOT NULL DEFAULT 'pending',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_commands_asset_status ON agent_commands (asset_id, status, created_at ASC);

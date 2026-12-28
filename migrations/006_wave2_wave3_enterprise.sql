-- PatchGuard Wave 2 & Wave 3 Enterprise Schema (idempotent)
-- Agentless Scanner Vault/Targets/Runs, Compliance Exceptions, Dynamic Labels, Patch Campaigns, Token CIDRs

ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS allowed_cidrs TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE assets ADD COLUMN IF NOT EXISTS pending_reboot BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS scan_credentials (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL UNIQUE,
    protocol        TEXT NOT NULL CHECK (protocol IN ('ssh', 'winrm', 'snmpv3')),
    username        TEXT NOT NULL DEFAULT '',
    secret_enc      TEXT NOT NULL DEFAULT '',
    private_key_enc TEXT NOT NULL DEFAULT '',
    passphrase_enc  TEXT NOT NULL DEFAULT '',
    port            INT NOT NULL DEFAULT 22,
    host_key_fp     TEXT NOT NULL DEFAULT '',
    tofu_enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_by      TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_targets (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name          TEXT NOT NULL,
    targets       TEXT[] NOT NULL DEFAULT '{}',
    protocol      TEXT NOT NULL CHECK (protocol IN ('ssh', 'winrm', 'snmpv3')),
    port          INT NOT NULL DEFAULT 22,
    credential_id UUID REFERENCES scan_credentials(id) ON DELETE SET NULL,
    schedule_cron TEXT NOT NULL DEFAULT '',
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at   TIMESTAMPTZ,
    last_status   TEXT NOT NULL DEFAULT 'never',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id        UUID NOT NULL REFERENCES scan_targets(id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'running',
    hosts_scanned    INT NOT NULL DEFAULT 0,
    items_ingested   INT NOT NULL DEFAULT 0,
    findings_matched INT NOT NULL DEFAULT 0,
    error_summary    TEXT NOT NULL DEFAULT '',
    log_lines        JSONB NOT NULL DEFAULT '[]'::jsonb,
    started_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scan_runs_target ON scan_runs (target_id, started_at DESC);

CREATE TABLE IF NOT EXISTS policy_exceptions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id     UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    check_id     TEXT NOT NULL,
    reason       TEXT NOT NULL DEFAULT '',
    requested_by TEXT NOT NULL DEFAULT '',
    approved_by  TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (asset_id, check_id)
);

CREATE TABLE IF NOT EXISTS host_labels (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    color       TEXT NOT NULL DEFAULT '#06b6d4',
    description TEXT NOT NULL DEFAULT '',
    rule_field  TEXT NOT NULL,
    rule_op     TEXT NOT NULL DEFAULT 'eq',
    rule_value  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO host_labels (name, color, description, rule_field, rule_op, rule_value)
VALUES
    ('Linux Fleet', '#38bdf8', 'All Linux servers and workstations', 'os_family', 'eq', 'linux'),
    ('Windows Fleet', '#818cf8', 'All Windows servers and workstations', 'os_family', 'eq', 'windows'),
    ('Internet-Exposed', '#f43f5e', 'Assets flagged as externally reachable', 'internet_exposed', 'eq', 'true'),
    ('Has Critical CVEs', '#ef4444', 'Endpoints with 1+ open critical vulnerabilities', 'critical_findings', 'gt', '0'),
    ('Production', '#10b981', 'Production environment servers', 'env', 'eq', 'prod')
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS patch_campaigns (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name          TEXT NOT NULL,
    mode          TEXT NOT NULL DEFAULT 'dry_run' CHECK (mode IN ('dry_run', 'apply')),
    status        TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'pending_approval', 'approved', 'running', 'completed', 'aborted', 'rolled_back')),
    ring_strategy TEXT NOT NULL DEFAULT 'canary_first',
    only_with_cves BOOLEAN NOT NULL DEFAULT TRUE,
    created_by    TEXT NOT NULL DEFAULT '',
    approved_by   TEXT NOT NULL DEFAULT '',
    approved_at   TIMESTAMPTZ,
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    summary       TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS patch_campaign_tasks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    campaign_id     UUID NOT NULL REFERENCES patch_campaigns(id) ON DELETE CASCADE,
    asset_id        UUID NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    hostname        TEXT NOT NULL DEFAULT '',
    ring            INT NOT NULL DEFAULT 1,
    package_name    TEXT NOT NULL,
    current_version TEXT NOT NULL DEFAULT '',
    target_version  TEXT NOT NULL DEFAULT '',
    vuln_ids        TEXT[] NOT NULL DEFAULT '{}',
    status          TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'dry_run_ok', 'dispatched', 'running', 'patched', 'already_fixed', 'failed', 'skipped', 'rolled_back')),
    output_log      TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_patch_tasks_campaign ON patch_campaign_tasks (campaign_id, ring, status);

# System Design & Specification Document (SSD / SDD) — v2.0

**Product:** HostSentry — Enterprise Continuous CVE Monitoring & Safe Patch Management Platform  
**Document:** `docs/02-SSD.md`  
**Version:** `2.0` (synced with Built MVP Baseline + 4 New User-Requested Modules + `Future_update.txt` Waves 1–3)  
**Date:** 2026-12-22  
**Related Docs:** `docs/01-PRD.md`, `docs/03-Project-Plan.md`, `docs/04-Architecture-Charts.md`, `docs/05-RFC.md`, `Future_update.txt`, `SETUP_AND_COMMANDS.txt`

---

## 1. Purpose, Scope & Architectural Principles

This document defines the technical architecture, implemented MVP baseline, database schema (current `001`–`003` migrations + planned target schemas), API contracts, security controls, and scaling topology for **HostSentry**.

Every section clearly distinguishes:
- **`[BUILT]`** — Implemented and verified in the repository today.
- **`[PLANNED — Wave 1/2/3/4]`** — Specified target architecture for upcoming implementation phases.

### Core Design Principles
1. **Detection & Alerting First (`[BUILT]`) → Governance & Agentless (`Wave 1–2`) → Safe Patching (`Wave 3`):** Deliver continuous ground-truth inventory, CVE correlation, reporting, and alerting before introducing privileged patch execution.
2. **Zero Arbitrary Remote Execution:** Endpoint agents contain **no** shell runner, PowerShell script runner, `eval`, generic `config_key_set`, or repo URL overrides. Phase 3 patching accepts only signed, allowlisted declarative intents (`pkg_upgrade`, `windows_kb_install`, `service_restart`, `reboot_schedule`).
3. **Outbound-Only Endpoint Transport:** Managed endpoints open **zero inbound listening ports** and **never** connect directly to PostgreSQL. All agent traffic terminates at the central gateway over HTTP/HTTPS + WebSocket (`443` or any configurable port).
4. **Unified Data Pipeline for Agent & Agentless Sources:** Both installed agents (`exact`) and the planned Nessus-style credential-based scanner (`agentless_ssh|agentless_winrm|agentless_snmp`) normalize into the **exact same** `inventory_items_current` → `advisories` → `findings` pipeline, with strict source-precedence reconciliation.
5. **PostgreSQL-First Data Plane:** Single ACID datastore (`PostgreSQL 16`) handles inventory, reverse-index correlation, findings state, auth/RBAC, alerts, reports, and audit logs without premature Redis/Kafka/ClickHouse sprawl.
6. **Do-Not-Copy Security Guardrails:** We explicitly **exclude** in-browser root SSH/RDP terminals (`guacd`/`xterm.js`), AI terminal assistants, arbitrary Ansible/script execution engines, broad live SQL execution, default-on phone-home telemetry, and any AGPL-3.0 source code copying (inspiration from PatchMon is strictly conceptual/UX-only).

---

## 2. Technology Stack

| Layer | Current Status | Technology | Rationale |
|---|---|---|---|
| **Backend Server** | `[BUILT]` | **Go 1.23** (`go-chi/chi/v5`, `gorilla/websocket`, `jackc/pgx/v5`, `google/uuid`) | Single static binary, high concurrency for persistent WS agent streams & SSE dashboard push, low memory footprint. |
| **Dual Endpoint Agents** | `[BUILT]` | **Go 1.23** — **Option A (`HostSentry-agent` Lite)** & **Option B (`agent-deep` / Syft)** | Zero-cgo cross-OS builds (`windows`, `linux`, `darwin`, `freebsd`); shared wire & `agent_state.json` schema allowing seamless A ↔ B swap. |
| **Web Dashboard** | `[BUILT]` | **React 19 + TypeScript + Vite + Tailwind CSS v3 + `lucide-react`** | Fast virtualized fleet/CVE tables, zero SSR attack surface behind VPN or air-gapped networks. |
| **Reverse Proxy / Edge** | `[BUILT]` | **Nginx 1.27 Alpine** (`client_max_body_size 50m;`) | SPA hosting, unbuffered SSE (`/api/v1/events`), WS upgrade (`/agent/`), downloadable agent binaries (`/downloads/` with `nosniff` + `attachment`). |
| **Primary Database** | `[BUILT]` | **PostgreSQL 16 Alpine** (migrations `001`–`003`) | Strong ACID guarantees, `JSONB` metadata, GIN/BTREE indexes; target multi-tenant `FORCE RLS` + monthly partitioning in Wave 4. |
| **Report Engine** | `[PLANNED — Wave 1]` | **Go `encoding/csv`** (streaming, formula-escaped) + **`excelize/v2`** (multi-sheet `.xlsx`) | Zero headless-browser overhead; native Nessus-style multi-sheet Excel workbooks & RFC 4180 CSV exports. |
| **Event Bus / HA Queue** | `[PLANNED — Wave 4]` | **NATS JetStream** (in-process Go hub/SSE broker used today) | Single-binary HA streaming, replay, and per-tenant ACLs when scaling past 1K–10K endpoints. |
| **Auth / Crypto** | `[PLANNED — Wave 1]` | **`golang.org/x/crypto/argon2` (`argon2id`)**, HTTP-only cookies / JWT refresh, AES-256-GCM envelope encryption | Self-contained enterprise auth + secret vault without mandatory external IdP for on-prem deploys; OIDC/SAML SSO in Wave 3/4. |

---

## 3. Built MVP Architecture (`[BUILT]` Today)

### 3.1 Runtime Topology (`docker-compose.yml`)
- **`postgres`** (`postgres:16-alpine`): persistent volume, healthcheck.
- **`server`** (`Dockerfile.server`): Go API + WebSocket Hub + SSE Broker + Feed Sync + CVE Matcher; auto-applies `migrations/*.sql` on boot, seeds built-in advisories, supports optional `BOOTSTRAP_ENROLL_TOKEN`.
- **`web`** (`Dockerfile.web`): Nginx 1.27 serving React 19 SPA on `:3000`, `client_max_body_size 50m` (accommodating large deep-scan/SBOM payloads), proxying `/api/*`, `/api/v1/events` (SSE unbuffered), `/agent/*` (WS upgrade), and serving compiled agent binaries from `/downloads/`.
- **`demo-agent`** (optional `--profile demo`, `Dockerfile.agent`): Alpine 3.20 container pre-installed with `openssl`, `curl`, `openssh-client` showcasing live enrollment, real package findings, and `<1s` on-demand `Scan Now`.

### 3.2 Dual Agent Families (`dist/` — 8 Standalone Binaries)
Both variants use identical HTTP/WS endpoints and persist the **same `agent_state.json`** schema (including persisted **`server_url`**, `agent_id`, `asset_id`, `agent_token`, `fingerprint`, `seq_by_scope`, `last_hash_by_scope`) so operators can upgrade Lite ↔ Deep without re-enrolling hosts:

| Target OS / Arch | Option A: Lite Full-Host (`HostSentry-agent`) | Option B: Deep SBOM / Syft (`agent-deep`) |
|---|---|---|
| `windows/amd64` | `HostSentry-agent.exe` (~6.6 MiB) | `HostSentry-agent-deep.exe` (~6.2 MiB) |
| `linux/amd64` | `HostSentry-agent-linux-amd64` (~6.4 MiB) | `HostSentry-agent-deep-linux-amd64` (~6.0 MiB) |
| `freebsd/amd64` | `HostSentry-agent-freebsd-amd64` (~6.3 MiB) | `HostSentry-agent-deep-freebsd-amd64` (~6.0 MiB) |
| `darwin/arm64` | `HostSentry-agent-darwin-arm64` (~6.2 MiB) | `HostSentry-agent-deep-darwin-arm64` (~5.9 MiB) |

- **Boot Auto-Start (`internal/agent/service_install.go`) `[BUILT]`:** Native `--install-service` and `--uninstall-service` commands registering persistent startup across Windows (Scheduled Task / Service), Linux (`systemd`), macOS (`launchd`), and FreeBSD (`rc.d`).
- **3-Mode Outbound Communication `[BUILT]`:**
  1. **Continuous:** Persistent outbound WebSocket `/agent/v1/stream` (auto-reconnect exponential backoff 1s→30s) + periodic HTTP heartbeat fallback (`--heartbeat`, default `60s`).
  2. **Scheduled:** Jittered periodic delta scan (`--interval`, default `5m`) computing canonical SHA-256 snapshot hashes per `collector_scope`; uploads only when changed or on `full` scan.
  3. **On-Demand (`Scan Now`):** Server pushes `{"type":"scan_now"}` directly over the open WS stream (`<1s` online delivery); queues in `agent_commands` when offline and drains on next heartbeat/reconnect.
- **No Port-443 Conflict & No Direct DB Access:** Outbound TCP sockets from ephemeral client ports never conflict with inbound web servers (`nginx`/`IIS`) listening on local `:443`. Agents never possess PostgreSQL credentials.

### 3.3 Built Collector Scopes (`internal/agent/`)
| Scope | Platforms & Sources (`[BUILT]`) |
|---|---|
| `os_pkg` | **Linux:** `dpkg` (`/var/lib/dpkg/status` w/ `Source:` + full EVR), `apk` (`/lib/apk/db/installed`), `rpm -qa`, `snap`, `flatpak`. **Windows:** Registry `Uninstall` (64/32-bit/HKCU) + **Win11 `build >= 22000` ProductName fix**, AppX, Chocolatey (`lib/` `.nuspec`), Scoop (`apps/`), Winget fallback. **macOS:** Homebrew Cellar, `pkgutil`, `/Applications/*.app/Contents/Info.plist` XML parser. **FreeBSD:** `pkg query`. |
| `hotfixes` | **Windows:** `Get-HotFix` KB inventory (`item_type = "kb"`, `ecosystem = "windows_kb"`). Empty on Unix/macOS. |
| `app_deps` / `sbom` | **Option A (`collector_apps.go`, stdlib only, `--deep-scan`, `--max-files 100000`, cap `25000`):** Java `.jar`/`.war`/`.ear` (incl. 1-level nested `WEB-INF/lib/*.jar`), Maven `pom.xml`, Gradle `build.gradle(.kts)`, Node `package-lock.json`/`package.json`/`yarn.lock`/`pnpm-lock.yaml`, Python `requirements.txt`/`*.dist-info/METADATA`/`poetry.lock`, **Go `debug/buildinfo` binaries**, .NET `*.deps.json`, Rust `Cargo.lock`, PHP `composer.lock`, Ruby `Gemfile.lock`. Skips `WinSxS`, `DriverStore`, `$Recycle.Bin`, `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, `docker`, `containerd`, `overlay2`, `.git`. **Option B (`agent-deep`):** Invokes Anchore `syft scan dir:<path> -o json -q` (30+ ecosystems, `sbom` scope) with automatic fallback to built-in Go scanner when `syft` is absent. |
| `services` | **Linux:** `/proc/net/tcp{,6}` listening sockets + PID + deleted-inode **`running_stale`** detection. **Windows:** `sc query`. **macOS:** `launchctl list`. **FreeBSD:** `service -e`. |
| `processes` | **Linux:** `/proc` (`comm`, `exe`, `cmdline`, `running_stale`). **Windows:** `Get-CimInstance Win32_Process`. **macOS:** `ps -eo`. **FreeBSD:** `ps -axo` + `procstat -b -a`. |
| `network` | **`collector_network.go`:** `system_info` (hostname/FQDN/OS/kernel/build/CPUs/agent_version/fingerprint/Go version), `network_interface` (MAC, MTU, flags, IPv4/IPv6 CIDR), `dns` (nameservers, search domains, default gateway), and read-only concurrent **`tls_cert`** discovery (probing `443`/`8443`/`9443`/`4443` + listening service ports, extracting CN, issuer, SANs, `not_before`/`not_after`, `days_remaining`, `expired`, `self_signed`, `key_algo`, TLS version, SHA-256 fingerprint). |

### 3.4 Threat-Intel Pipeline (`internal/cve/` `[BUILT]`)
- `seed.go`: 25 deterministic built-in advisories across Ubuntu/RHEL/Alpine/npm/Windows/macOS (including backport test cases).
- `feeds.go`: Live **CISA KEV** JSON sync + graceful offline fallback.
- `osv_live.go`: Live **OSV.dev** batch query API matching installed packages (`npm`, `PyPI`, `Maven`, `Go`, `NuGet`, `Cargo`, `Debian`, `Ubuntu`, `Alpine`, etc.) + **FIRST EPSS** enrichment.
- `enrich.go`: On-demand **NVD CVE API 2.0** detail enrichment (`description`, `cvss_vector`, `cwe_ids`, `impact`, `recommendation`, `affected_configs`, `references_urls`, `aliases`), cached in PostgreSQL (`002_advisory_details.sql`).
- `comparator.go`: Typed version comparators (`dpkg` EVR w/ epoch & `~`, `rpm` `rpmvercmp`, `semver`, `apk`, `generic`/Windows build+UBR).
- `matcher.go` + `scorer.go`: Reverse-index matching, distro-backport precedence (suppressing naive upstream CPE alerts on EVR-managed packages), explainable 0–100 composite risk score, and blast-radius notification grouping.

### 3.5 Built REST, SSE & Agent APIs (`internal/api/server.go` `[BUILT]`)
- **Public:** `GET /api/v1/health`
- **Dashboard / Admin (`/api/v1/*` — currently optional `ADMIN_TOKEN` guard; replaced by full Auth & RBAC in Wave 1):**
  - `GET /dashboard/summary`, `GET /events` (SSE live stream)
  - `GET /assets`, `GET /assets/{id}`, `DELETE /assets/{id}` (closes WS + cascades DB + audit log + SSE), `POST /assets/{id}/scan`, `GET /assets/{id}/inventory`, `GET /assets/{id}/findings`
  - `GET /inventory/search` (cross-fleet Global Search), `GET /agents/binaries` (serves metadata/SHA-256 for `/downloads/`)
  - `GET /tokens`, `POST /tokens` (defaults to **single-use locked token `max_uses=1`**), `DELETE /tokens/{id}`
  - `GET /advisories`, `GET /advisories/{id}` (triggers lazy NVD enrich), `POST /advisories/sync`, `POST /advisories/simulate`
  - `GET /findings`, `PATCH /findings/{id}`
  - `GET /notifications`, `POST /notifications/{id}/ack`, `GET /audit`
- **Agent Gateway (`/agent/v1/*`):** `POST /enroll`, `POST /heartbeat`, `POST /inventory`, `GET /stream` (WebSocket).

### 3.6 Implemented Dashboard Modules (`web/` `[BUILT]`)
`OverviewView`, `SearchView` (Global Search), `FleetView` (`LIVE`/`OFFLINE`, `Scan Now`, `Delete`), `AssetDrawer` (Findings w/ search, Installed Packages w/ scope tabs + search + path + SHA-256 + stale badge, System & Network + TLS certs), `FindingsView` (`CVEs & Blast Radius` + `Simulate New CVE Drop`), `CveDatabaseView` + `CveDetailDrawer`, `AlertsView`, `EnrollView` (merged **Enroll & Download**: `/downloads/`, SHA-256, 1-line remote fetch, 4-OS × 2-variant Install/Uninstall, token IP mapping & `Actions ▾` dropdown), `AuditView`, and top-bar `Server: LIVE (N ws)` badge.

---

## 4. Implemented PostgreSQL Schema (`[BUILT]` — Migrations `001`–`003`)

| Migration | Tables / Columns | Key Indexes & Notes |
|---|---|---|
| `001_init.sql` | `enrollment_tokens` (`id`, `token`, `label`, `env`, `expires_at`, `max_uses`, `uses_count`, `created_at`) | Unique `token`. Default `max_uses = 1` enforced by API/UI. |
| `001_init.sql` | `assets` (`id`, `tenant_id`, `agent_id`, `agent_token_hash`, `hostname`, `fqdn`, `os_family`, `distro`, `distro_release`, `os_build_ubr`, `kernel_version`, `arch`, `ip_addrs[]`, `env`, `criticality`, `internet_exposed`, `status`, `agent_version`, `last_seen_at`, `fingerprint`, `created_at`) | `agent_token_hash` stores **SHA-256** of agent bearer token. Indexes on `(tenant_id, status, last_seen_at)`, `(distro, distro_release, arch)`, `(fingerprint)`. |
| `001_init.sql` | `inventory_snapshots` (`asset_id`, `collector_scope`, `seq`, `delta_mode`, `base_hash`, `result_hash`, `status`, `item_count`, `captured_at`) | `ON DELETE CASCADE`; per-scope hash/seq history. |
| `001_init.sql` | `inventory_items_current` (`asset_id`, `collector_scope`, `item_key`, `item_type`, `ecosystem`, `name`, `source_pkg`, `purl_base`, `version`, `evr`, `arch`, `install_path`, `confidence`, `sha256`, `running_stale`, `metadata JSONB`, `updated_at`) | `UNIQUE (asset_id, collector_scope, item_key)`; indexes on `purl_base`, `(ecosystem, name, source_pkg)`. Prunes removed rows **only** on `status='ok' AND delta_mode='full'`. |
| `001_init.sql` + `002_advisory_details.sql` | `advisories` (`vuln_id`, `source`, `ecosystem`, `distro`, `distro_release`, `package_name`, `source_pkg`, `purl_base`, `version_scheme`, `affected_range`, `fixed_version`, `cvss_score`, `epss_score`, `is_kev`, `severity`, `summary`, `status`, + `002`: `description`, `cvss_vector`, `cwe_ids[]`, `impact`, `recommendation`, `affected_configs JSONB`, `references_urls[]`, `aliases[]`) | `UNIQUE (vuln_id, source, ecosystem, distro, distro_release, package_name)`; indexes on `vuln_id`, `(distro, distro_release, package_name, source_pkg)`, `purl_base`, `(is_kev, severity)`. |
| `001_init.sql` | `findings` (`asset_id`, `vuln_id`, `advisory_id`, `package_name`, `installed_version`, `fixed_version`, `match_basis`, `confidence`, `risk_score`, `severity`, `is_kev`, `cvss_score`, `epss_score`, `state`, `summary`, `first_seen_at`, `last_seen_at`) | `UNIQUE (asset_id, vuln_id, package_name)`; preserves operator states (`accepted_risk`, `false_positive`, `verified`). |
| `001_init.sql` | `notifications`, `audit_logs`, `agent_commands` | `audit_logs` indexed on `(created_at DESC)` and `(action, created_at DESC)`; `agent_commands` indexed on `(asset_id, status, created_at)`. |
| `003_token_asset_map.sql` | Adds `assets.enrollment_token_id UUID REFERENCES enrollment_tokens(id) ON DELETE SET NULL` | Indexed on `(enrollment_token_id)`. Enables UI mapping of each single-use token directly to its enrolled server hostname & IP. |

---

## 5. System & Database Design — 4 New User-Requested Modules (`[PLANNED]`)

All secrets across these modules use **AES-256-GCM envelope encryption** keyed by a master key supplied via environment/KMS (`HostSentry_VAULT_KEY`, rotated via `key_version`). Secrets are **never** serialized in GET responses, logs, SSE events, or audit payloads.

### 5.1 Credential-Based (Agentless) Scanner — Nessus-Style (`Wave 2`)
Designed for legacy/unsupported OSes (AIX, Solaris, EOL Linux/Windows) and network appliances (F5, FortiGate, Ivanti, ESXi, switches) where agents cannot be installed.

#### Database Schema
```sql
CREATE TABLE scan_credentials (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL CHECK (kind IN ('ssh_key','ssh_password','winrm_ntlm','winrm_kerberos','snmp_v3','snmp_v2c')),
    username        TEXT NOT NULL DEFAULT '',
    port_default    INT NOT NULL DEFAULT 22,
    secret_enc      BYTEA NOT NULL,      -- AES-256-GCM ciphertext (key/password/authPriv blob)
    passphrase_enc  BYTEA,
    nonce           BYTEA NOT NULL,
    key_version     SMALLINT NOT NULL DEFAULT 1,
    fingerprint     TEXT NOT NULL DEFAULT '', -- SSH public key fingerprint (display-safe)
    created_by      UUID,                -- FK -> users(id)
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE scan_targets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name            TEXT NOT NULL,
    targets         TEXT[] NOT NULL,     -- IPs, hostnames, or CIDRs (max /22 per target recommended)
    exclude_targets TEXT[] NOT NULL DEFAULT '{}',
    credential_id   UUID NOT NULL REFERENCES scan_credentials(id),
    protocol        TEXT NOT NULL CHECK (protocol IN ('ssh','winrm','snmp','auto')),
    port            INT,                 -- NULL = credential default
    host_key_mode   TEXT NOT NULL DEFAULT 'tofu_pin' CHECK (host_key_mode IN ('strict','tofu_pin')),
    pinned_host_keys JSONB NOT NULL DEFAULT '{}'::jsonb, -- {"192.0.2.10:22":"SHA256:..."}
    schedule_cron   TEXT,                -- NULL = manual only
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at     TIMESTAMPTZ,
    created_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE scan_jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id       UUID NOT NULL REFERENCES scan_targets(id) ON DELETE CASCADE,
    triggered_by    TEXT NOT NULL,       -- user email or "scheduler"
    status          TEXT NOT NULL CHECK (status IN ('queued','running','completed','partial','failed','cancelled')),
    hosts_total     INT NOT NULL DEFAULT 0,
    hosts_succeeded INT NOT NULL DEFAULT 0,
    hosts_failed    INT NOT NULL DEFAULT 0,
    findings_found  INT NOT NULL DEFAULT 0,
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    error_summary   TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE scan_job_hosts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id          UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    host_addr       TEXT NOT NULL,
    asset_id        UUID REFERENCES assets(id) ON DELETE SET NULL,
    status          TEXT NOT NULL CHECK (status IN ('ok','auth_failed','host_key_mismatch','unreachable','timeout','error')),
    items_collected INT NOT NULL DEFAULT 0,
    duration_ms     INT NOT NULL DEFAULT 0,
    error_detail    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_scan_job_hosts_job ON scan_job_hosts (job_id, status);
```

#### Worker Architecture & Reconciliation
- **Read-Only Collector Worker:** Uses native Go clients (`golang.org/x/crypto/ssh`, WinRM HTTP/HTTPS SOAP client, `gosnmp` — no bundled Ansible/shell wrapper). Executes **strictly hardcoded read-only commands** (e.g., `cat /etc/os-release`, `dpkg-query -W`, `rpm -qa`, `freebsd-version`, `pkg query`, `reg query ... Uninstall`, `Get-HotFix`, SNMP `sysDescr`/`hrSWInstalled`). Zero write/sudo-mutating commands permitted.
- **Host-Key Pinning:** Enforces `tofu_pin` (trust-on-first-use saved to `pinned_host_keys`) or `strict` (must match pre-loaded fingerprint) to block MitM credential theft.
- **Pipeline Normalization:** Emits standard `InventoryReport` objects into the **exact same** `inventory_items_current` → `cve.MatchAssetAgainstAdvisories` → `findings` pipeline with `assets.source_type` / item metadata `source = "agentless_ssh" | "agentless_winrm" | "agentless_snmp"`.
- **Reconciliation Rule:** If an installed agent already reports `confidence = "exact"` for the same host (matched by IP + hostname/FQDN), **`agent` records always supersede `agentless` records** so assets and findings are never double-counted.
- **APIs (RBAC-protected):** `GET/POST/PATCH/DELETE /api/v1/scanner/credentials` (POST/PATCH accept secret; GET returns metadata only), `GET/POST/PATCH/DELETE /api/v1/scanner/targets`, `POST /api/v1/scanner/targets/{id}/run`, `GET /api/v1/scanner/jobs`, `GET /api/v1/scanner/jobs/{id}`.
- **Failure Modes:** Auth failure aborts that host immediately (prevents AD account lockout!), records `auth_failed`, never retries bad passwords in a tight loop; CIDR cap & concurrency pool (default 10 hosts) prevent network storms.

---

### 5.2 User Management, Authentication & RBAC (`Wave 1`)
Replaces the optional single `ADMIN_TOKEN` header with full multi-user authentication protecting all `/api/v1/*` routes (leaving only `/api/v1/health`, `/api/v1/auth/login`, `/api/v1/auth/bootstrap`, and `/agent/v1/*` outside user session middleware).

#### Database Schema
```sql
CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE, -- admin | sec_analyst | patch_operator | patch_approver | auditor | viewer
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT[] NOT NULL,
    is_system   BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE users (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username             TEXT NOT NULL UNIQUE,
    email                TEXT NOT NULL UNIQUE,
    display_name         TEXT NOT NULL DEFAULT '',
    password_hash        TEXT NOT NULL,  -- argon2id encoded string ($argon2id$v=19$...)
    role_id              UUID NOT NULL REFERENCES roles(id),
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','locked')),
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    mfa_secret_enc       BYTEA,          -- Wave 3 TOTP secret (AES-256-GCM)
    mfa_enabled          BOOLEAN NOT NULL DEFAULT FALSE,
    failed_login_count   INT NOT NULL DEFAULT 0,
    locked_until         TIMESTAMPTZ,
    last_login_at        TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE user_sessions (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id            UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token_hash TEXT NOT NULL UNIQUE, -- SHA-256 of opaque session token
    ip_addr            TEXT NOT NULL DEFAULT '',
    user_agent         TEXT NOT NULL DEFAULT '',
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sessions_user_active ON user_sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE user_host_scopes (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('env','label','asset_id')),
    scope_val  TEXT NOT NULL,
    PRIMARY KEY (user_id, scope_type, scope_val)
);
```

#### Role & Permission Matrix
| Role | View Fleet / CVEs / Reports | Manage Findings / Watchlist | Enroll / Delete / Scan Assets | Manage Credentials / Agentless Scans | Patch Campaigns (Phase 3) | Users, RBAC & SMTP Settings | Audit Export |
|---|---|---|---|---|---|---|---|
| `admin` | ✅ | ✅ | ✅ | ✅ | ✅ (cannot self-approve prod) | ✅ | ✅ |
| `sec_analyst` | ✅ | ✅ | Scan Now only | Run only | Draft / Dry-run | ❌ | ✅ |
| `patch_operator` | ✅ | Comment / In-progress | Scan Now only | ❌ | Draft / Dry-run / Launch approved | ❌ | ❌ |
| `patch_approver` | ✅ | Accept risk (non-P0) | ❌ | ❌ | Approve (SoD: `≠ requester`) | ❌ | Read |
| `auditor` | ✅ (Read-only) | ❌ | ❌ | ❌ | Read | ❌ | ✅ |
| `viewer` | ✅ (Scoped) | ❌ | ❌ | ❌ | Read | ❌ | ❌ |

#### Security Controls & APIs
- **Password Hashing:** `argon2id` (`time=3`, `memory=64 MiB`, `threads=2`, 16-byte random salt). Constant-time compare.
- **Session Model:** HTTP-only, `Secure` (when TLS), `SameSite=Lax` cookie carrying short-lived access token (15m) + rotating opaque refresh token (12h idle / 7d max). Logout & user disable immediately revoke all rows in `user_sessions`.
- **First-Run Bootstrap:** When `users` table is empty, `POST /api/v1/auth/bootstrap` (guarded by one-time boot secret or localhost-only wizard check) creates the initial `admin`. Disabled permanently once 1 user exists.
- **Brute-Force Protection:** Per-IP + per-username rate limit; 5 consecutive failures lock account for 15 minutes (`locked_until`).
- **Host Scoping:** Non-admin queries append `user_host_scopes` SQL filters automatically (empty scope = full tenant read for system analyst/auditor roles, or configurable deny-by-default).
- **APIs:** `POST /api/v1/auth/{login,logout,refresh,bootstrap,change-password}`, `GET /api/v1/auth/me`, `GET/POST/PATCH/DELETE /api/v1/users`, `GET/POST/PATCH /api/v1/roles`, `PUT /api/v1/users/{id}/scopes`. Every login, failure, user CRUD, role change, and scope change writes to `audit_logs`.

---

### 5.3 Admin-Privileged Email (SMTP) Alerting (`Wave 1`)
Admin-only SMTP configuration with encrypted credentials, routing rules, cooldown/dedup, daily digests, and delivery audit logs. *(SMTP host/port/TLS/sender/recipient values are TBD from user prior to live enablement.)*

#### Database Schema
```sql
CREATE TABLE smtp_settings (
    id                 SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled            BOOLEAN NOT NULL DEFAULT FALSE,
    host               TEXT NOT NULL DEFAULT '',
    port               INT NOT NULL DEFAULT 587,
    security_mode      TEXT NOT NULL DEFAULT 'starttls' CHECK (security_mode IN ('none','starttls','tls')),
    username           TEXT NOT NULL DEFAULT '',
    password_enc       BYTEA,               -- AES-256-GCM ciphertext (NEVER returned in GET)
    nonce              BYTEA,
    from_address       TEXT NOT NULL DEFAULT '',
    from_name          TEXT NOT NULL DEFAULT 'HostSentry Alerts',
    default_recipients TEXT[] NOT NULL DEFAULT '{}',
    verify_tls         BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by         UUID REFERENCES users(id),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE alert_rules (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name             TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    event_type       TEXT NOT NULL CHECK (event_type IN (
                       'kev_critical','new_cve_blast_radius','host_down',
                       'tls_expiring','compliance_fail','credential_scan_done',
                       'daily_digest','clone_detected')),
    min_severity     TEXT NOT NULL DEFAULT 'high',
    recipients       TEXT[] NOT NULL DEFAULT '{}', -- overrides default_recipients if non-empty
    webhook_url_enc  BYTEA,               -- optional Slack/Teams/Discord/ntfy/Generic webhook
    channel_type     TEXT NOT NULL DEFAULT 'email' CHECK (channel_type IN ('email','webhook','both')),
    cooldown_minutes INT NOT NULL DEFAULT 30,
    digest_cron      TEXT,                -- e.g. "0 8 * * *" for daily digest
    created_by       UUID REFERENCES users(id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE notification_deliveries (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id        UUID REFERENCES alert_rules(id) ON DELETE SET NULL,
    dedup_key      TEXT NOT NULL,
    channel        TEXT NOT NULL,         -- email | slack | teams | discord | ntfy | webhook
    recipient      TEXT NOT NULL,
    subject        TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('queued','sent','retrying','dead_letter','suppressed')),
    attempts       SMALLINT NOT NULL DEFAULT 0,
    next_retry_at  TIMESTAMPTZ,
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    sent_at        TIMESTAMPTZ
);
CREATE INDEX idx_notif_deliv_queue ON notification_deliveries (status, next_retry_at) WHERE status IN ('queued','retrying');
CREATE INDEX idx_notif_deliv_dedup ON notification_deliveries (dedup_key, created_at DESC);
```

#### Security Controls & APIs
- **Admin-Only RBAC Guard:** All `/api/v1/settings/smtp*` and `/api/v1/alert-rules*` routes require `admin` role permission (`smtp.manage`).
- **Header-Injection Defense:** Reject `\r`, `\n`, and control characters in `from_address`, `recipients`, and `subject`; validate addresses with `net/mail.ParseAddress`.
- **Anti-Flood & Reliability:** Cooldown suppression by `dedup_key` (e.g., `new_cve_blast_radius:<vuln_id>`), exponential retry backoff (`1m → 5m → 30m → 2h`, max 5 attempts → `dead_letter`).
- **APIs:** `GET/PUT /api/v1/settings/smtp`, `POST /api/v1/settings/smtp/test` (rate-limited), `GET/POST/PATCH/DELETE /api/v1/alert-rules`, `GET /api/v1/notifications/deliveries`.

---

### 5.4 Nessus-Style Report Generation — Excel (`.xlsx`) & `.csv` (`Wave 1`)
Provides a dedicated **Reports** module plus one-click **Download Report** buttons inside **CVEs & Blast Radius** (`FindingsView`), **Server CVE List** (`AssetDrawer`), and **CVE Database** (`CveDatabaseView`).

#### Database Schema
```sql
CREATE TABLE report_jobs (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL,
    report_type  TEXT NOT NULL CHECK (report_type IN ('findings','asset_findings','cve_database','executive_summary')),
    format       TEXT NOT NULL CHECK (format IN ('xlsx','csv')),
    filters_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       TEXT NOT NULL CHECK (status IN ('queued','running','ready','failed','expired')),
    row_count    INT NOT NULL DEFAULT 0,
    file_path    TEXT NOT NULL DEFAULT '', -- bounded temp/report storage; auto-cleaned after TTL
    sha256       TEXT NOT NULL DEFAULT '',
    requested_by UUID REFERENCES users(id),
    expires_at   TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours'),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);
```

#### Canonical Nessus-Style Column Schema
`Plugin/Vuln ID` | `CVE` | `CVSS` | `EPSS` | `KEV` | `Risk/Severity` | `Host/IP` | `OS/Distro` | `Protocol/Port/Path` | `Package` | `Installed Version` | `Fixed Version` | `Synopsis` | `Description` | `Impact` | `Solution/Recommendation` | `See Also/References` | `CWE` | `First Seen` | `Last Seen` | `State` | `Confidence` | `Source`

#### Workbook & CSV Safety Rules
- **Multi-Sheet Excel (`.xlsx` via `excelize/v2`):**
  1. **Executive Summary:** Report timestamp, filter criteria, feed freshness timestamp, KPI totals (hosts, KEV, Critical/High/Med/Low), OS breakdown, Top 10 riskiest hosts & Top 10 CVEs.
  2. **Host Summary:** One row per server (hostname, IP, OS/build, source, online/stale, Critical/High/Med/Low/KEV counts, pending reboot).
  3. **Detailed Findings:** All 23 canonical Nessus-style columns with frozen header row, auto-filter, conditional severity cell colors, wrapped description/solution text.
- **CSV Export (RFC 4180 Streaming):** Uses Go `encoding/csv` directly to HTTP response writer (UTF-8 BOM optional for Excel compatibility).
- **Formula-Injection Neutralization (Mandatory for BOTH `.csv` and `.xlsx` string cells):** Any cell value whose trimmed start matches `=`, `+`, `-`, `@`, `\t`, or `\r` is prefixed with a single quote (`'`) before escaping so opening an untrusted package name/summary in Excel cannot execute formulas.
- **Sync vs Async Threshold:** Exports `<= 10,000` rows stream synchronously (`GET /api/v1/reports/findings?format=csv|xlsx`, `GET /api/v1/assets/{id}/report?format=csv|xlsx`). Larger exports (`> 10,000` rows) create an async `report_jobs` entry downloaded via `GET /api/v1/reports/jobs/{id}/download`. Every report export writes an `audit_log` entry (`report.exported`) recording actor, format, filters, and row count.

---

## 6. Technical Specs — `Future_update.txt` Waves 1–3 (`[PLANNED]`)

| Capability | Wave | Design & API / Storage Spec |
|---|---|---|
| **3-Level Software Rollup** | Wave 1 | `GET /api/v1/packages` (`name`, `ecosystem`, distinct `version_count`, `host_count`, `vuln_host_count`, `max_severity`), `GET /api/v1/packages/{eco}/{name}` → versions + affected assets. Backed by indexed aggregation on `inventory_items_current` + `findings`. |
| **CVE Watchlist & Waiting States** | Wave 1 | Table `cve_watchlist (id, vuln_id, asset_ids[], mode, notes, created_by)` + computed status per host: `resolved` \| `fix_ready` \| `awaiting_vendor` \| `awaiting_repo` \| `awaiting_advisory`. Drives Fix-Readiness pills & bulk-select guard. |
| **Pending Reboot + `IsSecurityUpdate`** | Wave 1 | Agent checks `/var/run/reboot-required`, Alpine kernel diff, `needs-restarting`, Windows `PendingFileRenameOperations` / CBS / WU keys → `assets.reboot_required`; `apt`/`dnf`/`apk_secdb` tag `is_security_update` in item metadata. |
| **Automation / Jobs Console** | Wave 1 | `GET /api/v1/automation/jobs` exposing feed syncs, scheduled agentless scans, digest crons, `last_run_at`, `next_run_at`, status, and 1-click `POST /api/v1/automation/jobs/{name}/run`. |
| **Feed Freshness & `hosts_count_updated_at`** | Wave 1 | `feed_sync_state` table tracking `last_success_at` & `staleness_sla_min`; UI flips posture badge to `Stale / Unknown` if exceeded. `assets` stale threshold (`>36h` configurable) marks compliance `Unknown`, never green. |
| **Repositories View** | Wave 2 | New agent `collector_scope = "repos"` reading APT sources, DNF `.repo` files, APK `repositories`, Chocolatey/Homebrew sources, Ubuntu ESM status → `GET /api/v1/repositories`. |
| **Dynamic Host Labels (Auto-Groups)** | Wave 2 | Table `labels (id, name, rule_json, color)` evaluating typed predicates (`os_family`, `distro`, `distro_release`, `env`, `internet_exposed`, `has_kev`, `reboot_required`, `policy_failed`) — zero arbitrary SQL. Reused in fleet filters, alerts, RBAC scopes, and Phase 3 rings. |
| **Read-Only Compliance Scorecard** | Wave 2 | Table `policy_checks` + `policy_results` evaluating 6–10 **typed Go read-only predicates** (`sshd PermitRootLogin`, `PasswordAuth`, firewall active, `auditd`, disk encryption, clock sync, TLS `<30d`, auto-updates) + 1–90d expiring exceptions. Zero arbitrary shell/SQL. |
| **JSON False-Positive Rules (`cpe_translations.json`)** | Wave 2 | Versioned JSON rule file (`skip`, `vendor`, `product`, `target_sw` matchers) loaded hot into `internal/cve/matcher.go` to kill persistent CPE mismatches without rebuilding Go binaries. |
| **IP Allow-List on Enrollment Tokens** | Wave 2 | Add `allowed_cidrs TEXT[] NOT NULL DEFAULT '{}'` to `enrollment_tokens`; checked in `POST /agent/v1/enroll` against verified client IP. |
| **Out-of-Band Package History** | Wave 3 | Agent reads `dpkg.log`/`apt/history.log`, `dnf history`, Windows QFE timestamps → `package_history` timeline showing manual SSH/Ansible upgrades alongside portal actions. |
| **TUF-Signed Agent Self-Updates** | Wave 3 | Distinct Ed25519 TUF metadata keys serving `agent_releases` (`canary`/`stable`/`pinned-LTS` channels) with anti-rollback/freeze protection and automatic healthcheck rollback. |
| **Ed25519-Signed Evidence ZIP** | Wave 3 | Exports findings + compliance + audit logs + manifest signed with server Ed25519 key + standalone offline `verify-evidence` CLI script. |
| **Verified DB Backup Status** | Wave 3 | Scheduled encrypted `pg_dump` + automated test-restore verification job surfacing `last_verified_backup_at` in `/api/v1/health` and `OverviewView`. |
| **Phase 3 Safe Patch UX** | Wave 3 | Dry-run default → FIDO2/two-person approval → live WS stdout/stderr stream → abort/circuit breaker → automatic schedule cleanup (cancels queued job if out-of-band fix verified) → 60s dead-man's-switch rollback for network-impacting changes. |

---

## 7. Target Wire Contracts (`protobuf` — Phase 3+ Standardization)

The current JSON REST/WS payloads (`internal/models/models.go`) map cleanly to the following forward-compatible `protobuf` v3 contracts as the platform scales into Phase 3 safe patching:

- **`inventory.v1`:** Separates host-level `AssetContext` (`os_family`, `distro`, `distro_release`, `os_build_ubr`, `applied_livepatch_cves[]`, `esm_subscriptions[]`, `reboot_required`, `boot_id`, `hardware_fingerprint_hash`) from per-item `InventoryItem` (`stable_item_key`, `source_pkg`, `purl_base`, `cpe_23[]`, `evr`, `repo_origin`, `runtime_loaded`, `running_stale`, `sha256`, `confidence`, `source_type`). Deltas carry per-collector-scope `seq`, `base_hash`, `result_hash`, `status (ok|partial|failed)`.
- **`command.v1`:** `scan_now`, `resync`, `pause`, `resume`, `rotate_cert`, `uninstall` (signed uninstall token required).
- **`patch_intent.v1` (Zero Arbitrary Exec):** Allowlisted `PatchActionType` **ONLY** (`pkg_upgrade`, `windows_kb_install`, `service_restart`, `reboot_schedule`). Explicitly **NO** `shell_exec`, **NO** `config_key_set`, **NO** `repo_url`, **NO** raw CLI flags. Carries `dry_run`, `expected_prev_evr`, `snapshot_id`, localhost-only `HealthCheckProbe`, short `expires_at` (1–4h), replay-defeating `nonce`, `revocation_epoch`, and `signatures[]` (isolated HSM Signing Service + FIDO2/WebAuthn co-sign).
- **`patch_result.v1`:** Returns `state` (`dry_run_ok`, `applied`, `pending_restart`, `pending_reboot`, `healthcheck_failed`, `rolled_back`, `failed`, `rejected_policy`), `pre_evr`/`post_evr`, `running_stale`, `reboot_required`, and `verification_delta_seq`. A finding transitions to **`verified`** **only** when a post-patch delta with `seq >= verification_delta_seq`, `running_stale = false`, and `reboot_required = false` clears the advisory match.

---

## 8. Security, Hardening & Compliance Controls

### 8.1 Key Separation & Supply Chain
1. **Four Distinct Key Domains (Offline Root CA):** mTLS Device Identity CA, **TUF Agent Auto-Update Keys**, **PatchIntent Signing Keys** (Phase 3, isolated from `control-api`), and **Offline Feed Bundle / Evidence ZIP Signing Keys**.
2. **Agent Hardening:** Jailed subprocess for Syft (`seccomp`/Landlock/Job Object, read-only FS, no network, no IPC to Patch Executor), local host pause file (`/etc/HostSentry/PAUSE_PATCHING` or `C:\ProgramData\HostSentry\PAUSE_PATCHING`), out-of-band CRL kill switch, reproducible builds targeting **SLSA L3+**.
3. **Secrets & Encryption:** `agent_token_hash` hashed via SHA-256 (`[BUILT]`); user passwords hashed via `argon2id` (`[Wave 1]`); `scan_credentials`, `smtp_settings`, `webhook_url_enc`, and `mfa_secret_enc` encrypted via **AES-256-GCM envelope encryption** (`[Wave 1–2]`). TLS 1.2/1.3 in transit (`https://` / `wss://`).
4. **Input / Export Injection Defenses:**
   - **CSV / Excel:** Formula-injection prefix escaping (`'`).
   - **SMTP:** Strict CRLF header-injection rejection + `net/mail.ParseAddress`.
   - **Scanner:** Strict hardcoded read-only commands; zero user-supplied command strings.
   - **SQL:** Parameterized `pgx` queries throughout; zero string-concatenated SQL.

### 8.2 Compliance Control Mapping
| Framework | Controls | HostSentry Capability |
|---|---|---|
| **SOC 2 (Type II)** | CC6.1, CC6.8, CC7.1, CC7.2, CC8.1 | RBAC + host scopes, `argon2id`, tamper-protected agent, continuous CVE/KEV detection, SoD approvals, immutable audit logs + signed evidence ZIP |
| **ISO/IEC 27001:2022** | A.8.8, A.8.15, A.8.19, A.8.32 | Continuous vulnerability mgmt, Nessus-style audit reports, controlled Phase 3 patching, transaction & out-of-band history |
| **NIST SP 800-53 Rev 5** | RA-5, SI-2, CM-2/3/6, AU-9, AC-5 | Hybrid agent + agentless scanning, typed compliance checks, separation of duties, WORM/Ed25519-anchored audit logs |
| **CIS Controls v8** | 1, 2, 4, 7, 10 | Asset/software/SBOM/TLS inventory, continuous CVE prioritization, safe patching & verification |
| **PCI DSS 4.0** | Req 6.3, 10.2–10.5, 11.3 | KEV/Critical tracking, exportable `.xlsx`/`.csv` evidence reports, audit logging of every export/login/scan |

---

## 9. Deployment & Scaling Topology

| Tier | Fleet Size | Deployment Shape | Notes |
|---|---|---|---|
| **Tier 1: MVP (`[BUILT]`)** | **1 – 1,000** | Single-VM **Docker Compose** (`postgres:16`, `server`, `web`/nginx 50 MB limit, optional `demo-agent`) | 2–8 vCPU, 4–32 GB RAM, NVMe. In-process WS hub & SSE broker. |
| **Tier 2: Mid-Enterprise (`Wave 4`)** | **1,000 – 10,000** | **Kubernetes HA** (2–3 `server`, 2–4 `agent-gateway`, autoscaled `worker`, HA PG primary+replica, 3-node **NATS JetStream**) | PgBouncer pooling, S3/GCS Object Lock (WORM), `FORCE ROW LEVEL SECURITY`, monthly `pg_partman` partitioning. |
| **Tier 3: Large Enterprise / Air-Gap (`Wave 4`)** | **10,000 – 100,000+** | Multi-region `agent-gateway` + **DMZ/Air-Gapped Relays** + offline signed `.tar.zst` feed bundles | **ClickHouse** (historical snapshots/audit analytics) + **OpenSearch** (fleet full-text search) only when latency triggers justify them. |

---

## 10. Operational SLOs

| Metric | Target |
|---|---|
| Agent steady-state overhead | `<1%` CPU avg, `30–60 MB` RSS, `0` inbound ports |
| On-demand `"Scan Now"` push latency (online host) | `p95 < 1s` (`[BUILT]` via WS hub) |
| New CVE drop → blast-radius evaluation (10K hosts) | `p95 < 5s` (indexed PostgreSQL lookup) |
| Report generation (`<= 10,000` rows `.csv` / `.xlsx`) | Synchronous stream `< 5s` (async job beyond 10K rows) |
| Audit log coverage | 100% of logins, user/role CRUD, credential/SMTP edits, scans, finding overrides, and report exports |
| Feed freshness & host staleness honesty | Visible **`Stale / Unknown`** posture if feeds breach SLA or host silent `>36h` |

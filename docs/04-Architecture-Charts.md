# Architecture Charts & Visual Flows (v2.0)

This document provides the visual architecture blueprint for **HostSentry**, our enterprise agent-based and hybrid credential-based continuous CVE monitoring and patch management platform.

**Current Reality (v2.0 Baseline):**
- **Built Today (MVP Core):** Go backend (`chi/v5`, `gorilla/websocket`, `pgx/v5`), PostgreSQL 16 (migrations `001`–`003`), React 19 + TypeScript + Vite dashboard (`50 MB` Nginx upload limit), **Dual Agent Families** (**Option A** `HostSentry-agent` Lite full-host + **Option B** `agent-deep` Syft 30+ ecosystem SBOM) across **8 standalone binaries** (`dist/`) for Windows, Linux, macOS, and FreeBSD.
- **Live Feeds & Enrichment:** Built-in seeds + **CISA KEV** + **OSV.dev live batch** (`osv_live.go`) + **FIRST EPSS** + on-demand **NVD 2.0 detail enrichment** (`enrich.go`) cached in PostgreSQL.
- **Built Security & UX:** Persistent `server_url` in `agent_state.json`, boot auto-start (`--install-service`), single-use **locked** enrollment tokens mapped to server hostname & IP, `/downloads/` binary serving + SHA-256 verification, `Global Search`, `CVE Database` + `CveDetailDrawer`, `AssetDrawer` (Findings, Packages w/ scope tabs & path/SHA-256, System & Network + local TLS cert inspector), `DELETE /api/v1/assets/{id}`, and live SSE blast-radius updates.
- **Planned Next (Waves 1–4):** User Management/Login/RBAC, Admin Email (SMTP) Alerting, Nessus-Style Excel/CSV Reporting, Credential-Based (Agentless) Scanner (SSH/WinRM/SNMP), `Future_update.txt` enhancements, and Phase 3 safe declarative patching.

> All diagrams use strictly supported Mermaid syntax (`flowchart LR/TD`, `sequenceDiagram`, `stateDiagram-v2`, `erDiagram`) with quoted labels where needed and no HTML tags or `gantt` charts.

---

## 1. System Context & Outbound Port-443 Networking

Why there is **no port 443 conflict** on monitored web servers:
- A web application (Nginx, Apache, IIS, Caddy) binds **inbound listening socket** `0.0.0.0:443` to accept requests from end users.
- The HostSentry agent **never opens an inbound listening port**. It initiates an **outbound HTTPS/WebSocket (mTLS target) client connection** using an OS-assigned ephemeral source port (for example `54312`) targeting the Central Server's listening port `443` (or custom port such as `3000` in local Compose / `8443`).
- The agent **never connects directly to PostgreSQL**. All database operations stay strictly inside the Central Server API and workers.

```mermaid
flowchart LR
    subgraph ENDPOINT["Managed Host (Linux / Windows / macOS / FreeBSD)"]
        direction TB
        WEBUSER["External Web Users"]
        WEBAPP["Web App / Nginx / IIS (Inbound Listen TCP 443)"]
        AGENT["Go Agent Option A (Lite) or B (Deep/Syft) - No Inbound Port"]
        WEBUSER -->|"HTTPS Inbound to Port 443"| WEBAPP
    end

    subgraph CP["Central Control Plane (Docker Compose MVP -> K8s HA)"]
        direction TB
        NGINX["Nginx Reverse Proxy (50 MB Limit, /api, /agent WS, /downloads)"]
        API["Go Backend Server (chi/v5 + WS Hub + SSE Broker)"]
        PG[("PostgreSQL 16 (Migrations 001-003 - Internal Only)")]
        UI["React 19 + TS Dashboard"]
        SECOPS["SecOps / IT Admins"]
    end

    subgraph FEEDS["External Threat & Vendor Feeds"]
        FEEDSRC["CISA KEV / OSV.dev Batch / FIRST EPSS / NVD 2.0 On-Demand"]
    end

    AGENT -->|"Outbound WS + HTTPS (Port 443 / Configurable)"| NGINX
    NGINX -->|"Proxy /api, /agent, /downloads"| API
    API --> PG
    FEEDSRC -->|"HTTPS Poll (osv_live + enrich)"| API
    SECOPS -->|"HTTPS + SSE"| UI
    UI -->|"REST / SSE"| NGINX
```

---

## 2. High-Level Control Plane & Data-Flow Architecture (Built + Planned)

Shows the **currently built** Go modular server + dual agents + live feeds alongside **planned** Wave 1–3 modules (RBAC, SMTP/Webhooks, Reports, Agentless Scanner, and Phase 3 Patch Orchestrator).

```mermaid
flowchart LR
    subgraph FLEET["Multi-OS Agent Fleet (8 Binaries in dist/)"]
        OPTA["Option A: HostSentry-agent (Lite Full-Host)"]
        OPTB["Option B: agent-deep (Syft 30+ Ecosystems + Fallback)"]
    end

    subgraph EDGE["Edge & Transport Layer (Built)"]
        NGINX["Nginx Proxy (/api, /agent WS, /downloads, 50 MB Limit)"]
        HUB["WebSocket Command Stream Hub (<1s scan_now / resync)"]
        SSE["Live SSE Broker (alert, finding, asset events)"]
    end

    subgraph CORE["Go Core Services (Built Today)"]
        INVSVC["Inventory Ingest (os_pkg, hotfixes, app_deps/sbom, services, processes, network/TLS)"]
        FEEDSVC["Live Feed Sync (Seeds, CISA KEV, osv_live, FIRST EPSS, NVD 2.0 enrich)"]
        MATCH["CVE Matching Engine (EVR Backports, Risk Score, Blast Radius)"]
        APISVC["REST API (Search, Assets, DELETE, Advisories, Findings, Tokens, Audit)"]
    end

    subgraph PLANNED["Planned Enterprise Modules (Waves 1-3)"]
        RBAC["Auth & RBAC Middleware (argon2id + Host Scopes)"]
        SMTP["Email (SMTP) & Webhook Alert Router"]
        REP["Nessus-Style Report Engine (XLSX + Formula-Safe CSV)"]
        AGLESS["Agentless Scanner (SSH / WinRM / SNMP Vault)"]
        PATCH["Phase 3 Patch Orchestrator (Signed PatchIntent)"]
    end

    PG[("PostgreSQL 16 (System of Record + Cached Enrichments)")]
    DASH["React 19 + TS Dashboard (Overview, Search, Fleet, CVEs, Alerts, Enroll)"]

    OPTA -->|"Outbound WS + HTTPS"| NGINX
    OPTB -->|"Outbound WS + HTTPS"| NGINX
    AGLESS -.->|"Normalized Read-Only Inventory"| INVSVC

    NGINX <-->|"WS Stream"| HUB
    NGINX -->|"REST"| APISVC
    APISVC --> RBAC
    APISVC --> INVSVC
    INVSVC --> PG

    FEEDSVC -->|"Advisories + Cached NVD Details"| PG
    FEEDSVC --> MATCH
    INVSVC --> MATCH
    MATCH --> PG
    MATCH -->|"Blast Radius Event"| SSE
    MATCH -.-> SMTP

    APISVC <--> PG
    APISVC -.-> REP
    APISVC --> SSE
    HUB <-->|"scan_now / resync"| APISVC
    PATCH -.->|"Signed PatchIntent"| HUB
    SSE -->|"Live Updates"| DASH
    DASH <-->|"REST"| NGINX
```

---

## 3. Hybrid Scanning Architecture (Agent-Based + Credential-Based Agentless)

Unifies **4-OS agent-based telemetry** (Option A & Option B) with **Nessus-style credential-based agentless scanning** (Wave 2) for legacy/unsupported servers and network appliances. Both paths write into the **exact same** `inventory_items_current`, `advisories`, and `findings` pipeline, preserving strict source/confidence labeling and reconciling agent `exact` data over agentless snapshots.

```mermaid
flowchart LR
    subgraph AGENTS["Agent-Based Discovery (Built Today)"]
        A1["Option A: Lite Full-Host (Win / Linux / macOS / FreeBSD)"]
        A2["Option B: Deep SBOM / Syft (30+ Ecosystems + Fallback)"]
    end

    subgraph AGENTLESS["Credential-Based Agentless Scanner (Wave 2 Planned)"]
        VAULT[("Encrypted Credential Vault (AES-256-GCM: SSH / WinRM / SNMP)")]
        TARGETS["Target Inventory (IPs, CIDRs, Legacy OS, Appliances)"]
        WORKER["Read-Only Scan Worker (Allowlisted Commands + Host-Key Pinning)"]
        VAULT -->|"Decrypt In-Memory Only"| WORKER
        TARGETS --> WORKER
    end

    subgraph PROTOCOLS["Read-Only Targets"]
        SSH["Linux / Unix / Appliance (SSH)"]
        WINRM["Windows Legacy / Core (WinRM / Kerberos)"]
        SNMP["Switches / Firewalls / Routers (SNMPv3)"]
    end

    NORM["Normalizer & Reconciler (Prefer Agent exact over Agentless)"]
    INV[("inventory_items_current (source_type: agent | agentless_ssh | winrm | snmp)")]
    MATCH["Shared CVE Matcher (EVR + KEV + EPSS + NVD Enrich)"]
    FIND[("findings (Unified Risk Score & Confidence Badge)")]
    UI["Fleet Inventory, Global Search, CVEs & Reports"]

    A1 -->|"confidence: exact"| NORM
    A2 -->|"confidence: exact (sbom)"| NORM
    WORKER -->|"Read-Only"| SSH
    WORKER -->|"Read-Only"| WINRM
    WORKER -->|"Read-Only"| SNMP
    SSH --> NORM
    WINRM --> NORM
    SNMP --> NORM

    NORM --> INV
    INV --> MATCH
    MATCH --> FIND
    FIND --> UI
```

---

## 4. Agent Enrollment & Unique Server Identity Sequence (Built)

Reflects the **currently built** enrollment flow with single-use **locked** tokens (`max_uses=1` default, mapped via `enrollment_token_id` in migration `003_token_asset_map.sql`), persistent `server_url` in `agent_state.json`, and boot auto-start (`--install-service`).

```mermaid
sequenceDiagram
    autonumber
    actor Admin as SecOps Admin
    participant UI as Enroll & Download UI
    participant API as Control Plane API
    participant DB as PostgreSQL 16
    participant Agent as Go Agent (Option A or B)
    participant Host as Host OS

    Admin->>UI: Generate single-use locked token (max_uses=1, env, TTL)
    UI->>API: POST /api/v1/tokens
    API->>DB: Store enrollment token (optional future IP allow-list)
    API-->>UI: Return token + 1-line remote fetch/install commands (/downloads/)

    Admin->>Agent: Download binary + run with --server and --enroll-token
    Agent->>Host: Compute stable fingerprint (hostname + OS + machine-id + MACs)
    Agent->>Agent: Create persistent agent_id (UUID)

    Agent->>API: POST /agent/v1/enroll (token, agent_id, fingerprint, os_info)
    API->>DB: Validate token (unused, not expired) & check clone fingerprint

    alt Valid New Endpoint
        API->>DB: Create asset + link enrollment_token_id (003_token_asset_map.sql)
        API->>DB: Store SHA-256 hashed agent_token + audit log
        API-->>Agent: Return asset_id, agent_id, agent_token
        Agent->>Host: Persist server_url + IDs + token in agent_state.json (0600)
        opt Boot Persistence Enabled
            Agent->>Host: --install-service (systemd / Windows Service / launchd / rc.d)
        end
    else Reused Token or Cloned Fingerprint
        API->>DB: Reject or flag duplicate collision + audit log
        API-->>Agent: 403 Forbidden / Conflict
    end

    Agent->>API: Open persistent outbound WS /agent/v1/stream
    API-->>Agent: Stream active (LIVE ws badge in top header)
```

---

## 5. Authentication, User Management & RBAC Flow (Wave 1 Planned)

Secures all `/api/v1/*` routes with `argon2id` password hashing, HTTP-only session cookies / JWT refresh rotation, role-based permissions (`admin`, `sec_analyst`, `patch_operator`, `patch_approver`, `auditor`, `viewer`), and per-user host-scope filtering.

```mermaid
sequenceDiagram
    autonumber
    actor User as Operator / Admin
    participant UI as React 19 Login & Admin UI
    participant Auth as Auth Middleware
    participant RBAC as RBAC & Host-Scope Guard
    participant API as Protected /api/v1/* Handlers
    participant DB as PostgreSQL 16

    User->>UI: Submit email + password (First-Run Wizard creates initial admin)
    UI->>Auth: POST /api/v1/auth/login
    Auth->>DB: Load user + verify argon2id hash + check status/lockout
    alt Invalid Credentials
        Auth->>DB: Increment failed_attempts + audit log (auth.failed)
        Auth-->>UI: 401 Unauthorized
    else Valid Credentials
        Auth->>DB: Create user_sessions record + audit log (auth.login)
        Auth-->>UI: Set HTTP-only Secure SameSite=Lax cookie (+ CSRF/JWT)
    end

    User->>UI: Trigger action (e.g. SMTP config, Delete Asset, Report Export)
    UI->>Auth: Request /api/v1/... with session cookie
    Auth->>DB: Validate active session & expiration
    Auth->>RBAC: Pass user_id + role + host_scopes
    RBAC->>DB: Verify role permission & target asset/host scope

    alt Authorized (e.g. admin for SMTP/Users)
        RBAC->>API: Forward scoped request
        API->>DB: Execute query/mutation + write audit_logs
        API-->>UI: 200 OK
    else Denied Role or Out-of-Scope Host
        RBAC->>DB: Write audit_logs (auth.forbidden)
        RBAC-->>UI: 403 Forbidden
    end
```

---

## 6. Three-Mode Communication Sequence (Built)

All three communication modes ride over the **single outbound connection** initiated by the agent:
1. **Continuous Mode:** 60-second heartbeat plus persistent WebSocket control stream (`LIVE ws` badge).
2. **Scheduled Mode:** Periodic delta reconciliation scan across all scopes (`os_pkg`, `hotfixes`, `app_deps`/`sbom`, `services`, `processes`, `network`/TLS).
3. **On-Demand Mode:** Admin clicks **Scan Now** in `FleetView` or `AssetDrawer`; command is pushed down the existing WS stream in under 1 second.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as SecOps Admin
    participant UI as React 19 Dashboard
    participant API as Backend API / SSE Broker
    participant HUB as WS Command Hub
    participant Agent as Go Agent (Option A or B)
    participant DB as PostgreSQL 16

    Note over Agent,HUB: Mode 1 - Continuous (60s Heartbeat + WS Keepalive)
    loop Every 60 seconds
        Agent->>HUB: Heartbeat / WS ping (agent_id, asset_id, os_info)
        HUB->>DB: Update last_seen_at & online status
    end

    Note over Agent,HUB: Mode 2 - Scheduled Per-Scope Delta Scan
    Agent->>Agent: Collect os_pkg, hotfixes, app_deps/sbom, services, processes, network/TLS
    Agent->>Agent: Compute canonical SHA-256 hash per collector_scope
    Agent->>API: POST /agent/v1/inventory (changed scopes only)
    API->>DB: Upsert inventory_items_current & inventory_snapshots
    API->>API: Run CVE matcher + update findings + push SSE

    Note over Admin,Agent: Mode 3 - On-Demand "Scan Now" (<1s Live Push)
    Admin->>UI: Click "Scan Now" on host row or AssetDrawer
    UI->>API: POST /api/v1/assets/{id}/scan
    API->>HUB: SendCommand(asset_id, scan_now)
    HUB-->>Agent: Push scan_now down open outbound WS stream (<1s)
    Agent->>Agent: Execute full read-only scan across all scopes
    Agent->>API: POST /agent/v1/inventory
    API->>DB: Persist inventory, re-evaluate CVEs, update findings
    API-->>UI: Live SSE push (asset & finding refresh)
```

---

## 7. "New CVE Drops" Reverse-Index Blast-Radius Flow (Built + Enrichment)

Reflects **built** live feed ingestion (`CISA KEV`, `osv_live.go`, `FIRST EPSS`, cached on-demand `NVD 2.0` enrichment in `enrich.go`) and reverse-index blast-radius alerting.

```mermaid
flowchart TD
    FEEDS["Live Feeds (Built-in Seeds, CISA KEV, OSV.dev Batch, FIRST EPSS)"]
    ENRICH["On-Demand NVD 2.0 Enrichment (enrich.go cached in Postgres 002)"]
    NORM["Normalize Advisory Schema & Aliases (CVE / GHSA / OSV / KB)"]
    ADVDB[("PostgreSQL 16: advisories (description, cwe_ids, cvss_vector, refs)")]
    INVDB[("PostgreSQL 16: inventory_items_current (indexed by ecosystem + name + purl_base)")]
    LOOKUP["Reverse-Index Match (Find Candidate Assets Fast)"]

    EVR["Distro Backport & EVR Comparison (dpkg, rpm, apk, semver, generic/WinUBR)"]
    FP["Planned Wave 2: JSON Suppression Rules (cpe_translations.json)"]
    FILTER{"Affected?"}
    DROP["Discard Non-Affected / Backported Match"]

    SCORE["Composite Risk Score (0-100: CVSS, EPSS, KEV, Criticality, Exposure)"]
    FINDINGS[("PostgreSQL 16: findings (state, confidence, risk_score)")]
    GROUP["Anti-Flood Blast-Radius Grouping (1 Alert per Advisory Drop)"]
    SSE["Live SSE Push -> Overview, CVEs, CVE Detail Drawer & Alerts"]

    FEEDS --> NORM
    NORM --> ENRICH
    ENRICH --> ADVDB
    ADVDB --> LOOKUP
    INVDB --> LOOKUP
    LOOKUP --> EVR
    EVR --> FP
    FP --> FILTER
    FILTER -->|"No (Patched / Backported)"| DROP
    FILTER -->|"Yes"| SCORE
    SCORE --> FINDINGS
    FINDINGS --> GROUP
    GROUP --> SSE
```

---

## 8. Admin Email (SMTP) Alerting & Routing Flow (Wave 1 Planned)

Admin-only SMTP configuration with encrypted credentials, cooldown/dedup, daily digests, multi-channel routing, and persistent delivery logs with retry/DLQ. *(SMTP host/port/auth parameters TBD from user.)*

```mermaid
flowchart LR
    subgraph EVENTS["Security & Operational Events"]
        E1["Critical / CISA KEV Finding"]
        E2["New CVE Blast Radius"]
        E3["Host Down / Stale Agent (>36h)"]
        E4["TLS Certificate Expiring (<30d)"]
        E5["Compliance Policy Fail"]
        E6["Agentless Scan Complete"]
    end

    RULES["Alert Routing Rules (alert_rules table + Severity/Label Filters)"]
    DEDUP["Cooldown, Deduplication & Daily Digest Window"]

    subgraph CHANNELS["Outbound Notification Channels"]
        SMTP["Email via SMTP / STARTTLS (Admin-Only Encrypted Vault)"]
        HOOK["Auto-Detected Webhooks (Slack / Teams / Discord / Mattermost / ntfy)"]
    end

    LOG[("notification_deliveries (Status, Attempt Count, Error Detail)")]
    DLQ["Retry Backoff & Dead-Letter Queue (Admin Replay)"]

    E1 --> RULES
    E2 --> RULES
    E3 --> RULES
    E4 --> RULES
    E5 --> RULES
    E6 --> RULES

    RULES --> DEDUP
    DEDUP --> SMTP
    DEDUP --> HOOK
    SMTP --> LOG
    HOOK --> LOG
    LOG -->|"Transient Failure"| DLQ
    DLQ -->|"Retry"| SMTP
    DLQ -->|"Retry"| HOOK
```

---

## 9. Nessus-Style Report Generation Flow (Wave 1 Planned)

Supports one-click downloads from the dedicated **Reports** tab, **CVEs & Blast Radius** list, **Server CVE list (`AssetDrawer`)**, and **CVE Database**. Enforces **RFC 4180 CSV formula-injection neutralization** (prefixing leading `= + - @ \t \r`) and multi-sheet `.xlsx` exports via `excelize/v2`.

```mermaid
flowchart LR
    subgraph TRIGGERS["Export Entry Points"]
        T1["Dedicated Reports Tab (Scheduled / Ad-Hoc)"]
        T2["CVEs & Blast Radius List (Download Button)"]
        T3["Server CVE List in AssetDrawer (Download Button)"]
        T4["CVE Database (Advisory Export)"]
    end

    SNAP["Apply Active Filters & User Host Scopes (RBAC)"]
    AUDIT[("audit_logs (report.exported + actor + filter hash)")]

    subgraph BUILD["Format Generator"]
        CSV["Streaming CSV Writer (RFC 4180 + Formula-Injection Escaping)"]
        XLSX["Multi-Sheet Excel Writer (excelize/v2)"]
    end

    subgraph SHEETS["Nessus-Style XLSX Sheets"]
        S1["Executive Summary (KPIs, Severity, KEV, Charts)"]
        S2["Host Summary (OS, IP, Risk Counts, TLS Status)"]
        S3["Detailed Findings (CVSS, EPSS, KEV, Pkg, Fix, Synopsis, Impact, Refs)"]
    end

    OUT["Stream File Download (.csv / .xlsx) or Async Job Link"]

    T1 --> SNAP
    T2 --> SNAP
    T3 --> SNAP
    T4 --> SNAP
    SNAP --> AUDIT
    SNAP --> CSV
    SNAP --> XLSX
    XLSX --> S1
    XLSX --> S2
    XLSX --> S3
    CSV --> OUT
    S1 --> OUT
    S2 --> OUT
    S3 --> OUT
```

---

## 10. Findings Lifecycle State Machine

Every vulnerability finding moves through a strict, auditable state machine supporting operational remediation, reboot/restart verification, risk acceptance, false-positive suppression, and upstream advisory retractions.

```mermaid
stateDiagram-v2
    [*] --> open : New CVE match detected

    open --> in_progress : Assigned or patch campaign started
    open --> accepted_risk : Time-bound risk exception approved
    open --> false_positive : Analyst verifies mismatch
    open --> not_applicable : Environment or config not exposed
    open --> advisory_retracted : Upstream feed withdraws advisory

    in_progress --> patched : Patch applied successfully
    in_progress --> pending_reboot : Kernel or OS patch awaits host reboot
    in_progress --> pending_restart : Library patch awaits service restart
    in_progress --> open : Patch failed or rolled back
    in_progress --> accepted_risk : Deferred with approved exception

    pending_reboot --> patched : Host reboot confirmed
    pending_restart --> patched : Service restart confirmed

    patched --> verified : Post-patch delta confirms fixed version
    patched --> reopened : Post-patch delta still shows vulnerable version

    verified --> reopened : Regression or package downgrade detected
    reopened --> in_progress : Remediation restarted
    reopened --> accepted_risk : Exception approved
    reopened --> advisory_retracted : Upstream feed withdraws advisory

    accepted_risk --> open : Exception expired or revoked
    false_positive --> open : New evidence or analyst reopen
    not_applicable --> open : Host config or exposure changed
    in_progress --> advisory_retracted : Upstream feed withdraws advisory

    verified --> [*]
    advisory_retracted --> [*]
```

---

## 11. Phase 3 Safe Patch Rollout & Circuit-Breaker Flow (Wave 3 Planned)

Enforces **zero arbitrary command execution** (no browser root SSH/RDP, no arbitrary scripts/Ansible). Incorporates the `Future_update.txt` UX blueprint: default **Dry-Run** mode, explicit approval (FIDO2 co-sign target), **automatic schedule cleanup** when out-of-band patching already resolved the CVE, live progress streaming, abort, and rollback.

```mermaid
flowchart LR
    CLEAN["Auto Schedule Cleanup (Skip Hosts Already Fixed Out-of-Band)"]
    INTENT["Signed Declarative PatchIntent (Allowlisted Package Actions Only)"]
    DRYRUN["Default Dry-Run Preview & Bulk-Select Guard (Skip Awaiting Vendor Fix)"]
    APPROVE["Explicit Human Approval (Two-Person / FIDO2 Co-Sign)"]
    PRECHECK["Pre-Checks (Disk Space, Health, Maintenance Window, Snapshot)"]

    subgraph RINGS["Progressive Rollout Rings"]
        direction TB
        CANARY["Ring 1: Canary (1-5% Hosts)"]
        PILOT["Ring 2: Pilot (10-15% Hosts)"]
        WAVES["Ring 3: Production Waves (25% / 50% / 100%)"]
    end

    EXEC["Apply Package Update (apt / dnf / apk / winget / brew)"]
    CB{"Circuit Breaker (Fail % > Threshold?)"}
    HALT["Auto-Pause & Alert SecOps (Mid-Flight Abort Supported)"]
    ROLLBACK["Rollback / Restore Snapshot (60s Dead-Man's-Switch for Network)"]
    POSTDELTA["Post-Patch Verification Delta & Reboot/Restart Check"]
    CLOSE["Update Findings: patched -> verified"]

    CLEAN --> INTENT
    INTENT --> DRYRUN
    DRYRUN --> APPROVE
    APPROVE --> PRECHECK
    PRECHECK --> CANARY
    CANARY --> EXEC
    PILOT --> EXEC
    WAVES --> EXEC
    EXEC --> CB
    CB -->|"Tripped"| HALT
    HALT --> ROLLBACK
    ROLLBACK --> POSTDELTA
    CB -->|"Healthy"| POSTDELTA
    POSTDELTA -->|"Pass"| PILOT
    POSTDELTA -->|"Pass"| WAVES
    POSTDELTA -->|"Verified"| CLOSE
```

---

## 12. Core Relational ER Diagram (Built `001`–`003` + Planned v2.0 Tables)

Includes all **currently built** tables (including `002_advisory_details.sql` enrichment columns and `003_token_asset_map.sql` `enrollment_token_id` FK) alongside **planned** Wave 1–3 tables for Auth/RBAC, Agentless Scanning, SMTP Alerting, Reports, CVE Watchlist, Labels, and Compliance Policies.

```mermaid
erDiagram
    enrollment_tokens ||--o{ assets : enrolls
    assets ||--o{ inventory_snapshots : captures
    assets ||--o{ inventory_items_current : reports
    assets ||--o{ findings : has
    assets ||--o{ agent_commands : receives

    advisories ||--o{ findings : triggers
    advisories ||--o{ cve_watchlist : tracks
    findings ||--o{ notifications : alerts

    roles ||--o{ users : assigns
    users ||--o{ user_sessions : authenticates
    users ||--o{ user_host_scopes : restricts
    assets ||--o{ user_host_scopes : scoped_by
    users ||--o{ report_jobs : requests

    scan_credentials ||--o{ scan_targets : authenticates
    scan_targets ||--o{ scan_jobs : schedules
    assets ||--o{ scan_jobs : updates

    alert_rules ||--o{ notification_deliveries : dispatches
    notifications ||--o{ notification_deliveries : logs

    labels ||--o{ assets : groups
    assets ||--o{ policy_checks : evaluates

    enrollment_tokens {
        uuid id PK
        string token
        string label
        string env
        int max_uses
        int uses_count
        timestamptz expires_at
    }

    assets {
        uuid id PK
        uuid enrollment_token_id FK
        uuid agent_id
        string hostname
        string os_family
        string distro
        string distro_release
        string kernel_version
        string arch
        string fingerprint
        string status
        timestamptz last_seen_at
    }

    inventory_snapshots {
        uuid id PK
        uuid asset_id FK
        string collector_scope
        string result_hash
        int item_count
        timestamptz captured_at
    }

    inventory_items_current {
        uuid id PK
        uuid asset_id FK
        string collector_scope
        string item_key
        string item_type
        string ecosystem
        string name
        string purl_base
        string version
        string install_path
        string sha256
        string confidence
    }

    advisories {
        uuid id PK
        string vuln_id
        string source
        string severity
        float cvss_score
        string cvss_vector
        float epss_score
        boolean is_kev
        string description
        string impact
        string recommendation
    }

    findings {
        uuid id PK
        uuid asset_id FK
        uuid advisory_id FK
        string package_name
        string installed_version
        string fixed_version
        string state
        int risk_score
        string confidence
        timestamptz last_seen_at
    }

    notifications {
        uuid id PK
        uuid finding_id FK
        string severity
        string title
        string vuln_id
        int affected_count
        boolean acked
        timestamptz created_at
    }

    agent_commands {
        uuid id PK
        uuid asset_id FK
        string type
        string status
        timestamptz created_at
    }

    users {
        uuid id PK
        uuid role_id FK
        string email
        string password_hash
        string status
        boolean must_change_password
        timestamptz created_at
    }

    roles {
        uuid id PK
        string name
        string permissions_json
    }

    user_sessions {
        uuid id PK
        uuid user_id FK
        string token_hash
        timestamptz expires_at
    }

    user_host_scopes {
        uuid id PK
        uuid user_id FK
        uuid asset_id FK
        string env_scope
    }

    scan_credentials {
        uuid id PK
        string name
        string protocol
        string secret_enc
        timestamptz created_at
    }

    scan_targets {
        uuid id PK
        uuid credential_id FK
        string target_cidr
        string schedule_cron
        boolean enabled
    }

    scan_jobs {
        uuid id PK
        uuid target_id FK
        uuid asset_id FK
        string status
        timestamptz started_at
        timestamptz finished_at
    }

    smtp_settings {
        uuid id PK
        string host
        int port
        boolean use_tls
        string from_addr
        string secret_enc
        timestamptz updated_at
    }

    alert_rules {
        uuid id PK
        string name
        string event_type
        string channel
        int cooldown_seconds
        boolean enabled
    }

    notification_deliveries {
        uuid id PK
        uuid rule_id FK
        uuid notification_id FK
        string status
        int attempt_count
        string error_detail
        timestamptz sent_at
    }

    report_jobs {
        uuid id PK
        uuid user_id FK
        string format
        string scope_type
        string filters_json
        string status
        timestamptz created_at
    }

    cve_watchlist {
        uuid id PK
        uuid advisory_id FK
        string waiting_state
        string policy_mode
        timestamptz created_at
    }

    labels {
        uuid id PK
        string name
        string rule_expr
    }

    policy_checks {
        uuid id PK
        uuid asset_id FK
        string check_key
        string result
        timestamptz checked_at
    }
```

---

## 13. Updated Delivery Roadmap Flow (Built MVP -> Waves 1–4)

```mermaid
flowchart LR
    MVP["Built Today: MVP Core (Dual Agents A/B, 4 OSes, KEV/OSV/EPSS/NVD, Global Search, TLS Inspector, Token IP Lock)"]
    W1["Wave 1: Enterprise Core (User Auth & RBAC, Admin SMTP & Webhooks, Nessus XLSX/CSV Reports, Packages Rollup, Watchlist)"]
    W2["Wave 2: Hybrid & Posture (Agentless SSH/WinRM/SNMP Vault, Compliance Scorecard 36h Rule, Labels, Repos, cpe_rules.json)"]
    W3["Wave 3: Lifecycle & Patching (TUF Agent Self-Updates, Pkg History, Ed25519 Evidence ZIP, Safe Dry-Run/Approve/Rollback)"]
    W4["Wave 4: Enterprise Scale & HA (Kubernetes HA, Air-Gap Relays, Offline Bundles, SSO/SCIM, Read Replicas)"]

    MVP --> W1
    W1 --> W2
    W2 --> W3
    W3 --> W4
```

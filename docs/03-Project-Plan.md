# Project Plan & Delivery Roadmap

**Document ID:** `DOC-03`  
**Version:** `3.0` *(Synced with Built MVP + Wave 1 + Wave 2/3 Enterprise VA & Patch Management)*  
**Status:** **Wave 1, Wave 2 & Wave 3 Core Built** — Ready for **Wave 4** Enterprise Scale  
**Platform:** HostSentry — Enterprise Agent-Based & Hybrid Continuous CVE Monitoring & Patch Management Platform  
**Companion Docs:** [01-PRD.md](01-PRD.md) · [02-SSD.md](02-SSD.md) · [04-Architecture-Charts.md](04-Architecture-Charts.md) · [05-RFC.md](05-RFC.md) · [Future_update.txt](../Future_update.txt) · [SETUP_AND_COMMANDS.txt](../SETUP_AND_COMMANDS.txt)

---

## 1. Executive Summary & Delivery Principles

HostSentry has completed its **MVP Core Baseline (`Agent -> Detection -> Alert`)** and is running live on Docker Compose with PostgreSQL 16, live threat-intel enrichment, a React 19 + TypeScript SOC console, and **two cross-compiled Go agent families (8 standalone binaries across Windows, Linux, macOS, and FreeBSD)**.

Version 2.0 of this Project Plan marks everything already built as **DONE**, folds in the competitive benchmark upgrades captured in [Future_update.txt](../Future_update.txt) (inspired by *PatchMon*, *Fleet*, and *Linux Guardian*), and schedules the **4 new user-requested enterprise modules**:
1. **User Management, Login & RBAC** *(Wave 1)*
2. **Admin-Privileged Email (SMTP) Alerting** *(Wave 1)*
3. **Nessus-Style Report Generation (Excel `.xlsx` & `.csv`)** *(Wave 1)*
4. **Credential-Based (Agentless) Scanner (SSH / WinRM / SNMP)** *(Wave 2)*

### Core Delivery & Security Principles
1. **Read-Only First Before Privileged Patching:** Waves 1–2 harden auth, reporting, alerting, visibility, and *strictly read-only* agentless discovery. Privileged remote patch execution remains gated behind **Wave 3 (Phase 3)** with approver-side signing and external penetration testing.
2. **Zero Arbitrary Remote Execution:** Outbound-only streaming agents (no direct PostgreSQL access, no inbound endpoint ports), no remote shell/script/Ansible runner, no `config_key_set`, and no browser root SSH/RDP terminal.
3. **Strict Do-Not-Copy Guardrails (from `Future_update.txt`):**
   - **No** in-browser root SSH/RDP terminal (`guacd` / `xterm.js`) or AI terminal assistant.
   - **No** arbitrary endpoint script execution, broad Live SQL, or direct user/sudoers mutation.
   - **No** default-on phone-home telemetry (`FLEET_TELEMETRY_ENABLED` pattern).
   - **No AGPL-3.0 code copying** from PatchMon (product/UX inspiration only — clean-room Go/TS implementation).
   - **No premature stack churn** (skip MySQL, Redis, ClickHouse, OpenSearch, and Kafka until Wave 4 scale triggers).
4. **Clear OS Packages vs. App Dependencies Boundary:** OS packages and Windows KBs are candidates for Wave 3 safe declarative patching; app dependencies (`npm`, `.jar`/`.war`/`.ear`, `pip`, Go, `.NET`, Rust, PHP, Ruby) are detected via SBOM and routed to reports/tickets rather than overwritten live on prod hosts.

### Remaining Delivery Summary (Post-MVP Baseline)
| Wave | Focus | Target Duration | Est. Effort (PW) | Primary Release Gate |
|---|---|---:|---:|---|
| **Baseline** | Built MVP (`Agent -> Detection -> Alert`) | **DONE** | **Completed** | Live on Docker Compose (`001`–`003`, 8 binaries in `dist/`) |
| **Wave 1** | Auth/RBAC, Admin SMTP, Nessus Reports, Rollup, Watchlist, Finding Lifecycle (`004`–`005`) | **DONE** | **Completed** | RBAC/SMTP/Reports/Packages/Watchlist/Automation/Lifecycle live |
| **Wave 2** | Agentless Credentialed Scanner, Compliance Scorecard (36h `Unknown`), Labels/Repos, `cpe_translations.json`, CIDR Tokens, Light/Dark UI (`006`) | **DONE** | **Completed** | Vault, Read-only SSH/WinRM/SNMP, Posture, Labels, Repos live |
| **Wave 3** | Declarative Patch Management (`Dry-Run -> Approve -> Canary -> Rollback`), Ed25519 Evidence ZIP, Agent Release Catalog (`006`) | **DONE (Core)** | **Completed** | Zero-arbitrary-exec `patch_packages`, Evidence ZIP, Agent Catalog live |
| **Wave 4** | Enterprise Scale (100K+), Air-Gap Relays, OIDC/SAML/SCIM, Compliance Packs & HA | 9–10 weeks | ~44 PW | Offline signed bundle DR, 100K load test, SOC 2 / ISO / NIST packs |
| **Remaining** | **Wave 4 Enterprise Scale Plan** | **~9–10 weeks** | **~44 PW** | **100K+ HA & Regulatory Packs** |

---

## 2. Built MVP Baseline (`DONE — Verified in Repo`)

| Area | Implemented Capability | Key Files / Artifacts | Status |
|---|---|---|---|
| **Backend & DB** | Go server (`chi/v5`, `gorilla/websocket`, `pgx/v5`), PostgreSQL 16 schema with advisory enrichment & token-to-asset mapping, `50 MB` Nginx upload limit, `DELETE /api/v1/assets/{id}` | `cmd/server/`, `internal/api/`, `internal/store/`, `migrations/001_init.sql`, `002_advisory_details.sql`, `003_token_asset_map.sql`, `web/nginx.conf` | **DONE** |
| **Dual Agent Families (8 Binaries)** | **Option A** (`HostSentry-agent` Lite full-host, ~6.3–6.6 MB) and **Option B** (`HostSentry-agent-deep` Syft 30+ ecosystems + zero-dep fallback, ~5.9–6.2 MB) compiled for **Windows (`amd64`), Linux (`amd64`), macOS (`arm64`), FreeBSD (`amd64`)** | `cmd/agent/`, `internal/agent/`, `agent-deep/`, `dist/` (8 binaries) | **DONE** |
| **Multi-OS Collectors** | `os_pkg` (Linux `dpkg`/`rpm`/`apk`/Snap/Flatpak; Win11 `build>=22000` fix, Registry, AppX, Choco, Scoop, Winget; macOS Homebrew/`.app`/`pkgutil`; FreeBSD `pkg`), `hotfixes` (Windows KBs), `app_deps`/`sbom` (`.jar`/`.war`/`.ear`, Maven, Gradle, npm/yarn/pnpm, Python/Poetry, Go `debug/buildinfo`, .NET `*.deps.json`, Rust `Cargo.lock`, PHP, Ruby), `services`, `processes`, `network` (NICs, DNS, gateway, **local TLS cert inspector**) | `internal/agent/collector*.go`, `agent-deep/syft_runner.go`, `agent-deep/fallback_scanner.go` | **DONE** |
| **Agent Identity & Lifecycle** | Outbound-only WS + HTTP fallback (zero conflict with inbound port 443), persistent `server_url` in `agent_state.json`, boot auto-start (`--install-service` / `--uninstall-service`), single-use **locked** enrollment tokens (`max_uses=1` default) mapped to server hostname & IP, VM clone fingerprint detection, `Actions ▾` dropdown delete | `internal/agent/identity.go`, `service_install.go`, `client.go`, `migrations/003_token_asset_map.sql` | **DONE** |
| **CVE Engine & Live Feeds** | Built-in seed advisories + **CISA KEV** + **OSV.dev live batch** (`osv_live.go`) + **FIRST EPSS** + on-demand **NVD 2.0 detail enrichment** (`enrich.go`) cached in Postgres; typed EVR/SemVer/RPM/APK comparators; distro-backport FP suppression; blast-radius SSE notifications | `internal/cve/{comparator,scorer,seed,feeds,osv_live,enrich,matcher}.go`, unit tests passing | **DONE** |
| **Web Dashboard (`web/`)** | React 19 + TS + Vite + Tailwind SOC UI: `Overview`, `Global Search` (`GET /api/v1/inventory/search`), `Fleet Inventory` (`LIVE`/`OFFLINE`, `Scan Now`, `Delete`), `AssetDrawer` (Findings w/ search, Packages w/ scope tabs/path/SHA-256/`running_stale`, System & Network + TLS certs), `CVEs & Blast Radius`, `CVE Database` + `CveDetailDrawer`, `Alerts`, merged `Enroll & Download` (`/downloads/` + SHA-256 + 1-line fetch + Install/Uninstall + `localhost` warning), `Audit Trail`, `Server: LIVE (N ws)` header badge | `web/src/App.tsx`, `web/src/components/*` (12 views/drawers/modals) | **DONE** |
| **Ops & Docs** | Docker Compose stack (`postgres`, `server`, `web`, optional `demo-agent`), `.env.example`, operator guide | `docker-compose.yml`, `SETUP_AND_COMMANDS.txt`, `README.md`, `docs/01`–`05` | **DONE** |

---

## 3. Monorepo Structure (Current + Planned v2.0 Modules)

```text
patch-platform/
├── cmd/
│   ├── server/                 # [BUILT] Control plane, API, WS hub, feed sync, SSE
│   ├── agent/                  # [BUILT] Option A Lite multi-OS endpoint agent
│   ├── signer/                 # [Wave 3] Isolated PatchIntent signing service (FIDO2/HSM)
│   └── relay/                  # [Wave 4] DMZ / air-gapped store-and-forward relay
├── agent-deep/                 # [BUILT] Option B standalone Syft-powered agent + fallback
├── internal/
│   ├── config/ models/ store/  # [BUILT] Config, shared structs, pgxpool store
│   ├── api/                    # [BUILT] REST handlers, SSE broker, WS AgentHub
│   ├── agent/                  # [BUILT] Collectors, identity, service_install, WS client
│   ├── cve/                    # [BUILT] Comparators, scorer, KEV/OSV/EPSS/NVD enrich, matcher
│   ├── auth/                   # [Wave 1] argon2id, HTTP-only sessions/JWT, RBAC, host scopes
│   ├── mailer/                 # [Wave 1] Admin SMTP client, TLS/STARTTLS, digest, DLQ, webhooks
│   ├── reports/                # [Wave 1] Nessus-style excelize/v2 .xlsx & formula-safe CSV
│   ├── scanner/                # [Wave 2] Credential vault (AES-256-GCM) + SSH/WinRM/SNMP RO
│   ├── posture/                # [Wave 2] Typed read-only compliance checks + 36h staleness
│   ├── labels/                 # [Wave 2] Dynamic host label rule engine
│   ├── updater/                # [Wave 3] TUF-signed agent binary catalog & rollout gate
│   ├── evidence/               # [Wave 3] Ed25519-signed audit evidence ZIP + offline verifier
│   └── patching/               # [Wave 3] Zero-arbitrary-exec campaigns, rings, rollback, CRL
├── migrations/                 # [BUILT] 001–003; [Wave 1–3] 004+ auth/smtp/reports/scanner/patching
├── web/src/components/
│   ├── *.tsx                   # [BUILT] 12 existing views, drawers & modals
│   ├── LoginView.tsx           # [Wave 1] Auth gate + First-Run Admin Setup Wizard
│   ├── UsersView.tsx           # [Wave 1] User CRUD, role assignment, host scopes, MFA toggle
│   ├── SmtpSettingsView.tsx    # [Wave 1] Admin SMTP config, Test Email, alert rules, delivery log
│   ├── ReportsView.tsx         # [Wave 1] Report generator, schedules, download history
│   ├── PackagesView.tsx        # [Wave 1] 3-level rollup (Title -> Versions -> Affected Hosts)
│   ├── AutomationView.tsx      # [Wave 1] Feed sync & scheduled scan console
│   ├── ScannerView.tsx         # [Wave 2] Credential vault, target CIDRs, job runs & diffs
│   ├── PoliciesView.tsx        # [Wave 2] Read-only compliance scorecard (36h staleness)
│   └── RepositoriesView.tsx    # [Wave 2] Enabled repos & ESM entitlement gaps
├── dist/                       # [BUILT] 8 standalone Go agent binaries (Option A & B)
├── deploy/                     # [BUILT] docker-compose; [Wave 4] Helm K8s HA charts
└── docs/                       # [v2.0] 01-PRD, 02-SSD, 03-Project-Plan, 04-Charts, 05-RFC
```

---

## 4. Remaining Delivery Roadmap — 4-Wave WBS

> **Role Legend:** `LEAD` Tech Lead / Architect · `BE` Backend Engineer · `AG` Endpoint Agent Engineer · `SEC` Security / AppSec Engineer · `FE` Frontend Engineer · `QA` QA / Performance Engineer · `SRE` DevOps / Release Engineer.

### Wave 1 — Core Enterprise Additions *(Next Immediate Builds)*
**Goal:** Secure the console with full Login/RBAC, enable Admin-privileged Email (SMTP) & multi-channel alerting, ship Nessus-style Excel/CSV reports across the UI, and land the highest-value `Future_update.txt` visibility wins.

| ID | Deliverable | Key Tasks | Owner | Effort (PW) | Dependencies |
|---|---|---|---|---:|---|
| W1.1 | **User Management, Login & RBAC** | `migrations/004_auth_rbac.sql` (`users`, `roles`, `permissions`, `user_sessions`, `user_host_scopes`). `argon2id` hashing, HTTP-only `Secure` `SameSite=Lax` session cookies + CSRF protection (or short-lived JWT refresh), 6 roles (`admin`, `sec_analyst`, `patch_operator`, `patch_approver`, `auditor`, `viewer`), host/group visibility scoping, first-run admin bootstrap wizard, rate-limiting & lockout, protect **all** `/api/v1/*` routes, audit every login/role/user event. Build `LoginView.tsx` + `UsersView.tsx`. | BE, SEC, FE | 7.5 | Baseline |
| W1.2 | **Admin-Privileged Email (SMTP) & Multi-Channel Alerting** | `smtp_settings` (AES-256-GCM encrypted password, TLS/STARTTLS enforced, admin-only RBAC guard), `alert_rules` (triggers: Critical/KEV, new CVE blast radius, `host_down`, expiring TLS `<30d`, compliance fail, future scan completion), `notification_deliveries` (cooldown, dedup, daily digest, retry + DLQ). Add SMTP header-injection guards + **Test Email** button. Add Slack, Teams, Discord, ntfy & auto-detected generic Webhooks (`WebhookFormatHint`). Build `SmtpSettingsView.tsx` + enhance `AlertsView.tsx`. | BE, SEC, FE | 6.0 | W1.1 |
| W1.3 | **Nessus-Style Report Generation (`.xlsx` & `.csv`)** | Add `excelize/v2` multi-sheet `.xlsx` builder (**Executive Summary**, **Host Summary**, **Detailed Findings**) + streaming RFC 4180 `.csv` writer with **formula-injection escaping** (`= + - @ \t \r` prefixed). Columns: `Plugin/Vuln ID`, `CVE`, `CVSS`, `EPSS`, `KEV`, `Risk/Severity`, `Host/IP`, `OS/Distro`, `Protocol/Port/Path`, `Package`, `Installed Version`, `Fixed Version`, `Synopsis`, `Description`, `Impact`, `Solution/Recommendation`, `See Also/References`, `CWE`, `First Seen`, `Last Seen`, `State`, `Confidence`, `Source`. Endpoints for Findings, Single Asset, and CVE DB + async `report_jobs` option. Build `ReportsView.tsx` + one-click **Download Report** buttons in `FindingsView`, `AssetDrawer`, and `CveDatabaseView`. Audit every export! | BE, FE, QA | 6.5 | W1.1 |
| W1.4 | **3-Level `Packages` Rollup & `CVE Watchlist`** | Add `GET /api/v1/packages` aggregation (`Title -> Versions -> Affected Hosts & CVEs`) + `PackagesView.tsx` (*"Only packages with CVEs"* filter). Add `cve_watchlist` table & status badges (`Awaiting vendor`, `Awaiting repo`, `Awaiting advisory`, `Fix ready`, `Resolved`) inside `CveDetailDrawer.tsx` & `FindingsView.tsx`. | BE, FE | 4.5 | Baseline |
| W1.5 | **`Needs Attention`, Freshness Banner & Fix-Readiness UX** | Add `Needs Attention` strip (stale agents, TLS certs `<30d`, clone alerts, KEV findings), **Feed-Age SLA Banner** + `hosts_count_updated_at` timestamp (flips posture to `Stale/Unknown` when feed ages out), and **Fix-Readiness pills** (`Fix Ready` / `Awaiting Vendor Fix` / `No Fix / EOL`) disabling bulk selection on unfixable rows in `FindingsView` & `AssetDrawer`. | FE, BE | 3.0 | Baseline |
| W1.6 | **Cross-OS `pending_reboot`, `IsSecurityUpdate` & `AutomationView`** | Add OS-native reboot checks (`/var/run/reboot-required`, Alpine kernel diff, Windows `PendingFileRenameOperations` / CBS / WU keys) and `apt`/`dnf` security-origin flags (`IsSecurityUpdate`) in `internal/agent/`, rebuild Option A binaries. Add `AutomationView.tsx` displaying feed syncs, scheduled scans, `last_run`, `next_run`, and 1-click **Run Now**. | AG, BE, FE | 4.5 | Baseline |

**Wave 1 Total:** **~32 PW** (6–7 weeks)

**Wave 1 Exit / Acceptance Criteria:**
- [ ] **Auth & RBAC Suite passes 100%**: Unauthenticated calls to `/api/v1/*` return `401`; `viewer` cannot edit SMTP, users, or tokens (`403`); host-scoped user sees **only** assigned hosts in APIs, search, and reports; passwords verified stored as `argon2id`.
- [ ] **SMTP Alerting verified**: Non-admin receives `403` on `/api/v1/settings/smtp`; secret password is never returned in GET responses; CRLF/header-injection payload rejected; Test Email, Critical/KEV blast-radius digest, and `host_down` alerts deliver cleanly with DLQ retry on simulated SMTP outage.
- [ ] **Reports verified**: `.xlsx` opens cleanly in Excel/LibreOffice with 3 structured sheets and all 23 Nessus-aligned columns; `.csv` neutralizes formula-injection payloads (`=cmd|'/C calc'!A0`); Download buttons work from `Reports`, `CVEs & Blast Radius`, `AssetDrawer`, and `CVE Database`; every export writes an `audit_log`.
- [ ] `PackagesView` pivots `openssl` across multiple hosts/versions; `CVE Watchlist` distinguishes `Fix ready` vs `Awaiting vendor`; Feed-Age banner flips to `Stale/Unknown` when sync is paused.
- [ ] Pending-reboot badge tested accurately on Ubuntu + Windows Server lab VMs.

---

### Wave 2 — Credential-Based (Agentless) Scanner & Security Posture
**Goal:** Extend coverage to legacy/unsupported servers & network appliances where agents cannot run, using a Nessus-style encrypted credentialed scanner feeding the **exact same** CVE pipeline — plus compliance scorecards, dynamic labels, and FP rule tuning.

| ID | Deliverable | Key Tasks | Owner | Effort (PW) | Dependencies |
|---|---|---|---|---:|---|
| W2.1 | **Encrypted Credential Vault (`scan_credentials`)** | AES-256-GCM envelope-encrypted vault (keys via KMS/env master key w/ rotation support) for SSH key/password, WinRM/Kerberos, and SNMPv3 (read-only). Zero plaintext returned by GET APIs; write-only secret updates; strict RBAC (`admin`/`sec_analyst`); full audit logging of CRUD & scan usage. | BE, SEC | 5.0 | W1.1 |
| W2.2 | **Read-Only SSH / WinRM / SNMP Scanner Worker** | Native Go `x/crypto/ssh` + WinRM client + SNMPv3 walker (`internal/scanner/`) enforcing a **hardcoded read-only command allowlist** (NO arbitrary user commands/scripts!). Mandatory **SSH host-key pinning** (TOFU opt-in + mismatch hard-fail), CIDR/target scopes (`scan_targets`), rate limits, timeouts, graceful failure per host (`scan_jobs` / `scan_runs`). | BE, SEC | 9.5 | W2.1 |
| W2.3 | **Unified Pipeline Ingestion & Agent Reconciliation** | Normalize agentless findings into `inventory_items_current` with `source_type=agentless_ssh|agentless_winrm|agentless_snmp` & appropriate `confidence`. Implement deterministic reconciliation: **`agent exact` always supersedes `agentless`/banner** on the same host/IP so duplicate alerts never occur. Build `ScannerView.tsx` (vault, CIDR targets, schedules, live run logs, completion email trigger). | BE, FE | 5.5 | W2.2, W1.2 |
| W2.4 | **Read-Only Compliance Scorecard (`PoliciesView`)** | 6–10 strictly **typed Go read-only posture checks** (NO arbitrary SQL/shell!): Firewall ON, SSH `PermitRootLogin=no`, `PasswordAuthentication=no`, Pending Reboot, Disk Encryption, Auto-Updates, `auditd`, Clock Sync, TLS Cert `>30d`. Enforce **36h staleness → `Unknown`** (never green!) + 1–90d expiring exceptions (`requester ≠ approver`). | BE, AG, FE | 5.5 | W1.1, W1.6 |
| W2.5 | **Dynamic Host Labels, `RepositoriesView` & `cpe_translations.json`** | Auto-membership `labels` (e.g., `Ubuntu 22.04`, `Windows 11`, `Internet-Exposed`, `Has KEV`) reused across filters, alerts, reports, and Wave 3 patch waves. `RepositoriesView.tsx` showing APT/DNF/APK/Chocolatey/Homebrew repos + ESM gaps. Versioned JSON **`cpe_translations.json`** rules (`skip`/`vendor`/`product`) decoupled from Go releases. | BE, AG, FE | 5.5 | W1.4 |
| W2.6 | **Token IP Allow-List, Theme, Setup Wizard & Extra PMs** | Optional CIDR/IP allow-list on enrollment tokens (complementing token-to-IP locking). Per-user Light/Dark theme tokens + customizable reorderable Overview cards. First-Time Setup Wizard (admin + server URL sanity check + first token). Add `pacman` (Arch) & `zypper` XML (openSUSE/SLES) collectors. | AG, FE, BE | 5.0 | W1.1 |

**Wave 2 Total:** **~36 PW** (7–8 weeks)

**Wave 2 Exit / Acceptance Criteria:**
- [ ] **Credential Vault Security Test**: Dump DB & intercept GET responses — zero plaintext SSH keys, passwords, or SNMP secrets exposed; tampered SSH host key aborts connection with alert.
- [ ] **Read-Only Enforcement**: Static & runtime tests prove `internal/scanner` rejects any non-allowlisted command and never mutates target hosts.
- [ ] Agentless SSH/WinRM/SNMP lab scan populates `inventory_items_current`, triggers CVE matching + email completion alert, and **reconciles cleanly** when a real Go agent is subsequently enrolled on the same host (zero duplicate findings).
- [ ] Compliance Scorecard flips stale (>36h) host checks to `Unknown`; `cpe_translations.json` edit suppresses a fixture false positive **without rebuilding Go binaries**.
- [ ] Enrollment token IP allow-list rejects enrollment from an unauthorized IP (`403`).

---

### Wave 3 — Lifecycle, Audit Evidence & Phase 3 Safe Patching
**Goal:** Eliminate manual agent upgrades, deliver auditor-ready tamper-evident evidence, and unlock **enterprise-safe, zero-arbitrary-exec declarative OS patching** with FIDO2 co-signing, canary rings, rollback, and closed-loop verification.

| ID | Deliverable | Key Tasks | Owner | Effort (PW) | Dependencies |
|---|---|---|---|---:|---|
| W3.1 | **TUF-Signed Agent Self-Updates (`AgentUpdatesTab`)** | Adapt Fleet `orbit/pkg/update` blueprint: separate TUF keys (offline root), channels (`canary`/`stable`/`pinned-LTS`), staged rollout from UI, automatic rollback on failed startup healthcheck. Zero manual `.exe`/binary copying to VMs. | AG, SRE, SEC | 6.5 | W1.1 |
| W3.2 | **Out-of-Band History, Ed25519 Evidence ZIP & Verified Backups** | Ingest `dpkg.log`/`history.log`, `dnf history`, and Windows QFE timestamps so manual SSH/Ansible fixes appear on host timelines. One-click **Ed25519-signed Audit Evidence ZIP** + standalone offline Python/Go verifier script. Automated PostgreSQL restore-test check surfacing `last_verified_backup` on `OverviewView` / health API. | AG, BE, SEC | 6.0 | W1.3, W2.4 |
| W3.3 | **Isolated Signer (`cmd/signer`) & Two-Person FIDO2 Approval** | Separate signing service & DB role; `patch_intent.v1` protobuf with **allowlisted actions only** (`pkg_upgrade`, `windows_kb_install`, `service_restart`, `reboot_schedule` — NO shell, NO `config_key_set`, NO repo URLs). Require **2 distinct WebAuthn/FIDO2 approver signatures** for prod/emergency; 1-byte manifest change invalidates approval. | SEC, BE | 7.0 | W1.1 |
| W3.4 | **Zero-Arbitrary-Exec Patch Executor & Rollback** | Minimal privileged helper over authenticated local IPC verifying pinned keys, nonce, 1–4h TTL, tenant match, host-local trusted repos + GPG/RPM/Authenticode signatures. Dry-run (`apt-get -s`, `dnf --assumeno`, WUA), pre-checks, local `prev_evr` backup, VM snapshot gate (`non_reversible: true`), service health probe, `running_stale` check. | AG, SEC | 9.0 | W3.3 |
| W3.5 | **Dry-Run→Approve→Rollback Orchestrator & Auto Cleanup** | Default new policies to **Dry-Run**; explicit approval switches to **Apply**. *\"Only packages with CVEs\"* bulk-select guard skips *Awaiting vendor fix*. Canary/Pilot/Wave rings, live output stream + abort, **Auto Schedule Cleanup** (cancels queued jobs when out-of-band fix verified), **60s dead-man's-switch rollback** (for future network/firewall ops), out-of-band CRL kill switch + local host pause file (`/etc/agent/PAUSE_PATCHING`). Closed-loop `patched -> pending_reboot/restart -> verified`. | BE, FE, AG | 9.5 | W3.2, W3.4 |
| W3.6 | **SLSA L3+, WORM Audit Anchor & External Pentest Gate** | Reproducible builds + self-SBOM attestation; periodic Merkle-root anchor of `audit_logs` to WORM storage (S3 Object Lock / Azure Immutable Blob). **External penetration test** covering agent IPC, signing bypass, credential vault, RBAC, and patcher + remediation buffer. | SRE, SEC, QA | 10.0 | W3.1–W3.5 |

**Wave 3 Total:** **~48 PW** (10 weeks)

**Wave 3 Exit / Acceptance Criteria:**
- [ ] **External Pentest Sign-Off**: Zero Critical/High findings in signing, IPC, agentless vault, RBAC, or patch execution.
- [ ] Forged DB approval cannot mint a valid `PatchIntent`; unknown action/`config_key_set`/`repo_url`/replayed nonce rejected by agent.
- [ ] Deliberately broken canary package triggers **auto-pause circuit breaker** + rollback; Wave 1 untouched; out-of-band manual fix automatically cancels queued job.
- [ ] Kernel patch stays in `pending_reboot` until post-reboot delta arrives, then transitions automatically to `verified`.
- [ ] Signed evidence ZIP validates cleanly offline; `last_verified_backup` reflects an actual automated restore drill.

---

### Wave 4 — Enterprise Scale, Air-Gapped Relays & Compliance Packs
**Goal:** Scale cleanly to **100K+ endpoints**, support disconnected OT/banking enclaves, hybrid K8s/cloud fleets, SSO/SCIM, and full regulatory report packs.

| ID | Deliverable | Key Tasks | Owner | Effort (PW) | Dependencies |
|---|---|---|---|---:|---|
| W4.1 | **DMZ / Air-Gapped Relay & Offline Signed Bundles** | `cmd/relay` store-and-forward proxy (end-to-end mTLS untouched by relay), local signed patch package cache, Cosign/Ed25519 + TUF signed **offline CVE feed bundle** (`.tar.zst`/OCI w/ monotonic sequence anti-rollback) & sneakernet import CLI. | BE, AG, SRE | 8.0 | W3.1, W3.6 |
| W4.2 | **K8s DaemonSet & Optional Embedded Single-Binary UI** | Read-only K8s DaemonSet keying findings to immutable `image_digest` (no pod-churn alerts; never patch live pods). Optional `go:embed` single-binary React UI build profile for zero-nginx deploys. | AG, SRE | 6.5 | Baseline, W1.4 |
| W4.3 | **Enterprise SSO (OIDC/SAML/SCIM), MFA/TOTP & BYOK** | Native MFA/TOTP enforcement + optional Keycloak profile (SAML 2.0, SCIM, AD/LDAP), per-tenant KMS CMK/BYOK keys, GDPR PII retention vs. 1–7y audit retention policies. | BE, SEC | 6.5 | W1.1 |
| W4.4 | **Compliance Packs, GitOps YAML & Bidirectional ITSM** | Pre-mapped report packs for **SOC 2 (CC6–CC8)**, **ISO 27001 (A.8.8/A.8.15/A.8.19)**, **NIST 800-53 (RA-5/SI-2/CM-2,3,6/AU-9)**, **CIS v8 (4/7/10)**, **PCI DSS 4.0 (6.3/11.3)**, and **CERT-In/RBI** (`.xlsx`/`.csv`/PDF). GitOps YAML config (`labels`, `policies`, `alert_rules`, `cpe_translations`). Bidirectional Jira/ServiceNow sync. | BE, FE | 8.5 | W1.3, W2.4 |
| W4.5 | **100K+ HA Architecture, Offload & DR** | Multi-AZ K8s Helm charts (HA PG + PgBouncer + read replica, NATS JetStream Raft + leaf nodes). Triggered offload of historical snapshots/audit analytics to **ClickHouse** and full-text search to **OpenSearch** (+ optional Kafka SIEM firehose). Full DR drill (`RPO <15m`, `RTO <1h`). | SRE, BE, QA | 14.5 | W3.6 |

**Wave 4 Total:** **~44 PW** (9–10 weeks)

**Wave 4 Exit / Acceptance Criteria:**
- [ ] Air-gapped site imports signed bundle with zero internet access, rejects rolled-back sequence numbers, and flips banner to `Stale/Unknown` when aged.
- [ ] **100,000 simulated agents** sustain `<5s` CVE-drop p95, `<1s` API p95, and zero message loss across gateway pod rolling restart.
- [ ] Multi-region DR drill meets `RPO <15m` / `RTO <1h`; compliance packs pass internal auditor review.

---

## 5. Milestone Table & Visual Schedule

| Milestone | Target Week *(Post-MVP)* | Wave | Deliverable Summary | Approver |
|---|---:|---|---|---|
| **M0 — MVP Baseline Live** | **DONE** | Baseline | Go server, PG `001`–`003`, 8 Option A/B binaries, KEV/OSV/EPSS/NVD enrich, 12-view UI | Sponsor ✓ |
| **M1 — Auth/RBAC & SMTP Live** | **DONE** | Wave 1 | `LoginView`, `UsersView`, 6 roles + host scopes, Admin SMTP + webhooks + DLQ | Security + Lead ✓ |
| **M2 — Nessus Reports & W1 UX** | **DONE** | Wave 1 | `.xlsx`/`.csv` Reports + Download buttons, `PackagesView`, Watchlist, Attention, Open/Fixed/Removed Lifecycle | Product + QA ✓ |
| **M3 — Agentless Scanner Ready** | **DONE** | Wave 2 | Encrypted vault + read-only SSH/WinRM/SNMP + reconciliation w/ agent `exact` | Security + Lead ✓ |
| **M4 — Posture, Labels & Repos** | **DONE** | Wave 2 | Compliance Scorecard (36h staleness), Dynamic Labels, Repos, `cpe_translations.json`, CIDR tokens, Light/Dark UI | Product + Sec ✓ |
| **M5 — Evidence ZIP & Agent Catalog** | **DONE** | Wave 3 | Ed25519-signed Audit Evidence ZIP + offline verifier, Agent Binary Release Catalog | SRE + Security ✓ |
| **M6 — Declarative Patch Management** | **DONE (Core)** | Wave 3 | Dry-Run -> Two-Person Approve -> Canary/Ring -> Live Progress -> Abort/Rollback (zero arbitrary shell) | CISO + Lead ✓ |
| **M7 — Air-Gap & Compliance** | Wk 5 | Wave 4 | Offline signed bundles, K8s DaemonSet, SAML/SCIM/MFA, SOC 2/ISO/NIST/PCI packs | Product + Sec |
| **M8 — Enterprise 100K+ GA** | **Wk 10** | **Wave 4** | Multi-AZ K8s HA, ClickHouse/OpenSearch offload, 100K load + DR drill passed | Exec / Sponsor |

```text
Weeks:     DONE  01  04  07  10  13  15  19  22  25  28  30  33  35
Baseline: [====]                                                      (Built MVP)
Wave 1:          [== M1 === M2 ]                                      (RBAC/SMTP/Reports/W1)
Wave 2:                         [==== M3 === M4 ]                     (Agentless/Posture/W2)
Wave 3:                                          [=== M5 ===== M6 ]   (TUF/Evidence/Patching)
Wave 4:                                                            [=== M7 ==== M8*] (Scale/HA)
```

---

## 6. Testing, QA & Security Verification Gates

| Layer | Scope & Tooling | Gate / Frequency | Pass Criteria |
|---|---|---|---|
| **Unit & Property Tests** | Go `testing` + fuzzing: EVR/SemVer/RPM/APK comparators *(already green)*, RBAC matrix, `argon2id`, session/CSRF, CSV formula escaper, SMTP header sanitizer, credential AES-256-GCM round-trip, `cpe_translations.json`. | Every PR (CI) | `≥85%` coverage on `auth/`, `mailer/`, `reports/`, `scanner/`, `cve/`, `patching/`; zero fuzz crashes. |
| **Golden False-Positive Corpus** | Backports (`nginx 1.18.0` Ubuntu), NVD rejected CVEs, `next@15.5.9` burst, `applied_livepatch_cves[]`, ESM-only fixes, `IIS 10.0` unknown build, agentless vs. agent reconciliation cases. | Every PR | **100% pass** — zero FP/FN regressions. |
| **Auth / RBAC Bypass Suite** | Negative API tests across all 6 roles × all endpoints (`401` unauth, `403` wrong role, `403`/`404` out-of-scope host, expired session, CSRF missing, password brute-force lockout). | Wave 1 Gate & every PR | **0** unauthorized reads/writes across every role & scope combination. |
| **CSV & Excel Report Security** | Inject `=cmd\|'/C calc'!A0`, `+1+1`, `-2+3`, `@SUM(1+1)`, `\t=1`, `\r=1` into mock hostnames/summaries; inspect generated `.csv` and `.xlsx` cells in Excel & LibreOffice. | Wave 1 Gate & CI | All formula triggers safely neutralized; `.xlsx` renders all 3 sheets with zero corruption. |
| **SMTP Security & Chaos Tests** | Test `\r\nBcc:` header injection, oversized attachments, STARTTLS downgrade refusal, non-admin `403`, invalid creds/timeout triggering DLQ retry without blocking CVE ingestion. | Wave 1 Gate | Zero header injection; secret never leaked in logs or API; DLQ recovers after outage. |
| **Credential Vault & Read-Only Scanner Lab** | Inspect raw DB rows & GET API payloads; test SSH host-key mismatch rejection; attempt non-allowlisted command injection via target/hostname fields; test SSH/WinRM/SNMPv3 against lab VMs. | **Wave 2 Hard Gate** | Zero plaintext creds; 100% allowlist enforcement; host-key mismatch hard-fails; agent `exact` supersedes agentless. |
| **Multi-OS Agent & Fault Suite** | Ubuntu/RHEL/Alpine/Windows 11 & Server/macOS/FreeBSD lab; outbound 443 alongside inbound HTTPS:443; `pending_reboot`; zip-bomb in jailed SBOM; `partial`/`failed` delta never deletes findings. | Nightly & Wave Gates | Core daemon `≤60 MB` RSS, zero crashes, zero silent inventory loss. |
| **Scale & Load Testing** | Go virtual fleet (`tests/load/`) simulating **1K → 10K → 100K** agents + KEV drop storm + large concurrent `.xlsx` exports + SSE viewers. | Waves 1, 2, 4 Gates | 10K: `<5s` CVE-drop p95, `<1s` API p95; 100K verified in Wave 4. |
| **External Penetration Test** | Independent red-team covering: (a) Vault/RBAC/Reports/Agentless (Wave 2 optional/internal, **mandatory before Wave 3 GA**), (b) Agent IPC, FIDO2 signing bypass, TUF update rollback, repo poisoning. | **Hard Gate before Wave 3 GA** | Zero open Critical/High findings before enabling any production patching. |

---

## 7. Expanded Risk Register & Mitigations

| ID | Risk Description | Likelihood | Impact | Mitigation / Contingency | Owner |
|---|---|---|---|---|---|
| R-01 | **Stolen/leaked SSH, WinRM, or SNMP credentials** in Agentless Scanner vault compromise customer fleet. | Medium | Critical | AES-256-GCM envelope encryption w/ separate master key; write-only APIs; SNMPv3 authPriv only; least-privilege read-only service accounts recommended; full audit log; mandatory vault review in Wave 2 gate. | SEC / BE |
| R-02 | **Agentless scanner accidental mutation or lockout** on fragile legacy appliances/servers. | Medium | High | Hardcoded read-only command allowlist; zero write/config commands; concurrency & rate caps; mandatory SSH host-key pinning; safe dry-connect check before scheduled sweeps. | BE / SEC |
| R-03 | **Weak or bypassed RBAC / broken host-scope isolation** exposes fleet inventory or admin SMTP/users. | Medium | Critical | Default-deny middleware protecting all `/api/v1/*`; explicit host-scope SQL predicates + `FORCE RLS` (multi-tenant); `argon2id` + HTTP-only cookies + CSRF + lockout; automated negative RBAC CI suite. | SEC / BE |
| R-04 | **Compromised SMTP credentials or header injection / alert bombing** leaks creds or abuses mail relay. | Medium | High | Admin-only RBAC guard; encrypted SMTP password never returned in GET; strict RFC 5322 validation rejecting CRLF; TLS/STARTTLS enforced; rate-limits, cooldown, dedup, and daily digest caps. | BE / SEC |
| R-05 | **Malicious Excel/CSV formula injection** via attacker-controlled hostname/package/summary when analysts open exports. | High | High | Escape leading `=`, `+`, `-`, `@`, `\t`, `\r` in CSV & write safe string cell types (`SetCellStr`, never formulas from untrusted input) in `excelize/v2`; CI test fixtures verify both formats. | BE / QA |
| R-06 | **Control-plane compromise → fleet RCE** (SolarWinds/Kaseya class attack via privileged agent in Wave 3). | Low | Critical | Zero arbitrary shell; no `config_key_set`/repo URLs; isolated `cmd/signer` + FIDO2 2-person co-sign; separate TUF keys; out-of-band CRL kill switch + local host pause file; SLSA L3+ reproducible builds. | SEC / LEAD |
| R-07 | **False positives / alert fatigue** (backports, livepatch, container double-count, CPE mismatches). | High | High | Distro EVR precedence (no upstream CPE fallback), `applied_livepatch_cves[]`, overlay exclusions, Remediation Units, `cpe_translations.json` fast overrides, Golden FP Corpus in CI. | BE / SEC |
| R-08 | **Duplicate findings when migrating Agentless → Agent** on the same host. | High | Medium | Deterministic IP/FQDN/serial reconciliation where `agent exact` supersedes `agentless`/banner entries cleanly. | BE |
| R-09 | **AGPL-3.0 licensing contamination** from inspecting PatchMon. | Low | High | Strict clean-room rule: UX/product ideas only; zero code copying; license scan (`go-licenses` / review) in CI. | LEAD / SEC |
| R-10 | **Stale feeds or offline agents showing green compliance** creates false security posture. | Medium | High | Mandatory Feed-Age SLA banner + **36h check staleness → `Unknown`** on Compliance Scorecard + `hosts_count_updated_at` timestamp. | BE / FE |
| R-11 | **VM clone / golden image ID collision** overwrites another host's record. | High | Medium | Already mitigated via single-use locked tokens + duplicate fingerprint alerting; add CIDR allow-list in Wave 2. | AG / BE |
| R-12 | **Malicious archive / Syft zip-bomb** in Option B / deep SBOM worker. | Medium | High | Jailed subprocess (`seccomp`/Job Object, RO mounts, no IPC to Patch Executor, strict archive expansion/RAM/timeout caps). | AG / SEC |
| R-13 | **Windows KB superseding & reboot complexity** causes phantom missing-patch loops. | High | High | MSRC superseding DAG + `os_build_ubr`; `pending_reboot` state separated from `verified`; VM snapshot gate for irreversible CUs. | AG / BE |
| R-14 | **Corporate proxy / port-443 friction** blocks check-ins. | High | Medium | Outbound-only HTTPS/WS (zero conflict w/ inbound web apps on 443), configurable port, proxy support, Wave 4 DMZ relay. | AG / SRE |
| R-15 | **Unbounded report export OOMs `server`** on large fleets. | Medium | Medium | Streaming CSV writer; async `report_jobs` queue + row cap for huge `.xlsx` exports; rate-limit concurrent exports per user. | BE / SRE |
| R-16 | **Scope creep** pulling Wave 3/4 features into Wave 1 delays RBAC/SMTP/Reports. | High | High | Strictly gate each wave on Exit Criteria; no privileged patching code enabled before Wave 3 pentest sign-off. | LEAD / PM |

---

## 8. Team / Roles Matrix (RACI)

*(Target team: 5–6 FTE. `R` = Responsible, `A` = Accountable, `C` = Consulted, `I` = Informed.)*

| Activity / Module | LEAD | BE | AG | FE | SEC | SRE | QA | PM/Sponsor |
|---|---|---|---|---|---|---|---|---|
| Architecture, Contracts & v2.0 RFCs | **A/R** | C | C | I | C | C | I | I |
| User Management, Login, RBAC & Host Scopes (W1) | A | **R** | I | **R** | **C/R** | I | C | I |
| Admin SMTP Alerting & Webhooks (W1) | A | **R** | I | **R** | C | C | C | I |
| Nessus-Style Reports `.xlsx`/`.csv` (W1) | A | **R** | I | **R** | C | I | **C/R** | C |
| `Packages`, Watchlist, Attention & `Automation` (W1) | A | **R** | C | **R** | I | I | C | C |
| Credential Vault & Agentless Scanner (W2) | A | **R** | I | C | **R** | C | C | I |
| Compliance Scorecard, Labels, Repos & FP JSON (W2) | A | **R** | C | **R** | C | I | C | C |
| TUF Agent Updates, Evidence ZIP & Patching (W3) | C | **R** | **R** | C | **A/R** | **R** | C | I |
| Air-Gap Relay, K8s HA, Compliance & DR (W4) | **A** | **R** | C | C | C | **R** | **R** | I |
| External Pentest & Wave Go/No-Go | C | I | I | I | **A/R** | C | C | **A** |

---

## 9. Wave 1 Go-Live Checklist (Before Multi-User Production Use)

- [ ] **No open local demo mode**: `ADMIN_TOKEN` / open unauthenticated access replaced by mandatory Login (`argon2id` + HTTP-only cookies + CSRF); default/bootstrap admin forced to rotate password on first login.
- [ ] **RBAC verified**: All 6 roles & host-scope filters tested end-to-end; non-admin cannot read SMTP settings, audit admin config, or export out-of-scope hosts.
- [ ] **Encryption secrets configured**: Strong `VAULT_MASTER_KEY` (or KMS key) and `POSTGRES_PASSWORD` injected via secret manager / `.env` (never committed); `docker compose` ports for PostgreSQL stay internal-only; TLS 1.3 terminated in front of `web`.
- [ ] **SMTP verified**: TLS/STARTTLS enforced, Test Email received, rate-limit/cooldown/digest tested, DLQ alerting wired.
- [ ] **Reports verified**: `.xlsx` (3 sheets, 23 Nessus columns) and `.csv` tested for formula-injection neutralization across Findings, `AssetDrawer`, and CVE Database; every export logged in `audit_logs`.
- [ ] **Enrollment hygiene**: Default single-use locked tokens (`max_uses=1`) active; `localhost` LAN/public IP warning validated; `dist/` SHA-256 checksums published in `/downloads/`.
- [ ] **Backup & monitoring**: Automated PostgreSQL backups verified via a real restore drill; Prometheus/health checks cover DB, feed age (`Stale/Unknown` banner), WS agent count, and SMTP DLQ depth.
- [ ] **Wave 3 Patching remains disabled**: Zero mutating endpoint execution enabled in Wave 1–2 releases.

---

## 10. Sharpest Open Clarification Questions for User (Before Wave 1 Code)

1. **SMTP Alerting Parameters (TBD):** Which mail provider will HostSentry use (internal Exchange/Postfix relay, Microsoft 365, Google Workspace, Amazon SES, SendGrid), what host/port/TLS mode (`STARTTLS 587` vs `SMTPS 465` vs unauthenticated internal relay), and should daily digests + per-rule recipients be configurable per team/label?
2. **Wave 1 Build Order:** Do you want to ship **all 3 core modules first** (*Auth/RBAC → Admin SMTP → Nessus `.xlsx`/`.csv` Reports*) before `PackagesView` / `CVE Watchlist` / `AutomationView`, or bundle them together?
3. **Auth & Session Policy:** Local username/password (`argon2id`) + RBAC first with optional **MFA/TOTP** in Wave 1 or Wave 4? Any immediate requirement for **SSO (OIDC/SAML/Active Directory)**?
4. **Agentless Credentialed Scanner Scope (Wave 2):** Which non-agentable targets are highest priority (legacy Linux SSH, older Windows WinRM, network switches/firewalls SNMPv3, VMware ESXi, F5/FortiGate), and will customers supply dedicated read-only service accounts + external KMS (e.g., Vault/AWS KMS)?
5. **Report Format & Customization:** Are the 23 Nessus-inspired columns and 3 `.xlsx` sheets (*Executive Summary, Host Summary, Detailed Findings*) the right baseline, and do you also need **scheduled auto-emailed reports** (e.g., weekly Excel to CISOs) in Wave 1?
6. **External Exposure / Multi-Tenant Scope:** Is this deployment **single-organization self-hosted** (with host-group RBAC scopes) or **multi-tenant SaaS / MSSP** requiring hard tenant separation from Wave 1?

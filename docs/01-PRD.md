# Product Requirements Document (PRD)
## HostSentry — Enterprise Continuous CVE Monitoring, Scanning & Patch Management Platform

| Field | Value |
| :--- | :--- |
| **Document ID** | `01-PRD` |
| **Version** | `2.0` |
| **Status** | `MVP Built — v2.0 Roadmap & New Modules Approved for Planning` |
| **Last Updated** | `2026-12-22` |
| **Target Class** | Enterprise Hybrid (Agent + Agentless) Vulnerability & Patch Management (Qualys / Nessus / Fleet-class) |
| **Primary Stack** | Go (`chi/v5`, `gorilla/websocket`, `pgx/v5`) · React 19 + TypeScript + Tailwind · PostgreSQL 16/17 · Docker Compose → Kubernetes HA |
| **Companion Docs** | [02-SSD.md](02-SSD.md) · [03-Project-Plan.md](03-Project-Plan.md) · [04-Architecture-Charts.md](04-Architecture-Charts.md) · [05-RFC.md](05-RFC.md) · [Future_update.txt](../Future_update.txt) · [SETUP_AND_COMMANDS.txt](../SETUP_AND_COMMANDS.txt) |

**Status Legend used throughout this PRD:**
- **`Built`** — Implemented and available in the current repository today.
- **`Wave 1`** — Next immediate build batch (Auth/RBAC, Admin SMTP & Alert Channels, Nessus-Style `.xlsx`/`.csv` Reports, and top UI/UX quick wins).
- **`Wave 2`** — Credential-Based (Agentless) Scanner + Read-Only Compliance Scorecard + Dynamic Labels + Repositories + FP Rules.
- **`Wave 3 / P3`** — Signed Agent Self-Updates, Ed25519 Evidence Exports, Out-of-Band History, and Safe Declarative Patching.
- **`Wave 4 / P4`** — Air-Gapped Relays, Offline Feed Bundles, K8s DaemonSet, HA Multi-Region Scale & Analytics Offload.

---

## 1. Executive Summary & Problem Statement

### 1.1 Executive Summary
**HostSentry** is a general-purpose, enterprise-standard, **hybrid (agent-based + planned credentialed agentless)** continuous CVE monitoring, reporting, and safe patch management platform.

**Where we stand today (v1 MVP — `Built`):**
The core `Agent → Detection → Alert` platform is built and running in Docker Compose with **PostgreSQL 16**, **live OSS/vendor CVE feeds** (`CISA KEV`, `OSV.dev` batch API, `FIRST EPSS`, on-demand `NVD 2.0` enrichment, plus built-in seeds), **two cross-OS Go agent families (8 standalone binaries in `dist/`)** for Windows, Linux, macOS, and FreeBSD, **local TLS certificate inspection**, **single-use IP-locked enrollment tokens**, **global inventory search**, **on-demand `Scan Now` over persistent WebSocket**, and a **real-time SSE React 19 dashboard**.

**What v2.0 adds:**
1. **Accurate built-vs-planned baseline** aligned to the live codebase (`migrations/001`–`003`, dual agents, `osv_live.go`, `enrich.go`, `SETUP_AND_COMMANDS.txt`).
2. **4 new user-requested enterprise modules:**
   - **User Management, Login & RBAC** (`Wave 1`) — `argon2id` auth, HTTP-only session/JWT, 6 roles, host scoping, admin CRUD, first-run setup wizard.
   - **Admin-Privileged Email (SMTP) Alerting** (`Wave 1`) — encrypted admin-only SMTP settings, Test Email, routing rules, dedup/cooldown/digests, delivery log & DLQ *(SMTP server details TBD from user)*.
   - **Nessus-Style Report Generation (`.xlsx` & `.csv`)** (`Wave 1`) — dedicated Reports module + one-click Download Report buttons inside CVEs list, Server CVE drawer, and CVE Database; multi-sheet Excel (`excelize/v2`) & formula-injection-safe RFC 4180 CSV.
   - **Credential-Based (Agentless) Scanner** (`Wave 2`) — Nessus-style read-only SSH/WinRM/SNMP scanner with encrypted credential vault for legacy/unsupported servers & network appliances, feeding the exact same inventory/CVE/findings pipeline.
3. **High-value benchmark upgrades** distilled from [Future_update.txt](../Future_update.txt) (PatchMon, Fleet, Linux Guardian) — strictly excluding unsafe patterns like browser root terminals, arbitrary remote scripts, AGPL code copying, or phone-home telemetry.

### 1.2 Problem Statement
Organizations operating mixed server, workstation, and appliance fleets face six recurring gaps:
1. **Snapshot Blindness:** Weekly/monthly scans miss actively exploited zero-days and CISA KEV drops for days or weeks.
2. **False-Positive Fatigue:** Naive banner scanners ignore distro backports (e.g., `nginx 1.18.0 (Ubuntu)`) or lose visibility behind WAFs and redacted headers.
3. **Unagentable Assets:** Legacy Unix servers, appliances, and restricted hosts cannot run an endpoint agent — teams still need **safe, read-only credentialed discovery** feeding one unified vulnerability register.
4. **App-Dependency vs. OS-Package Confusion:** Modifying embedded app libraries (`npm`, `.jar`, `pip`, `.NET`) in place breaks production; teams need exact visibility and deduplicated tickets separately from OS patching.
5. **Weak Access Control & Auditability:** Shared open dashboards, unauthenticated APIs, ad-hoc spreadsheets, and manual emails fail enterprise SOC 2 / ISO 27001 / PCI DSS reviews.
6. **High-Risk Remote Execution:** Tools with unrestricted remote shells or browser root terminals turn control-plane compromise into instant fleet-wide RCE.

---

## 2. Built Today Baseline (v1.0 Reality Check)

The following capabilities are **already implemented** in the repository:

| Area | Implemented Components / Files | Status |
| :--- | :--- | :---: |
| **Control-Plane Backend** | Go server (`chi/v5`, `gorilla/websocket`, `pgx/v5`), Nginx reverse proxy with **`50 MB` upload limit**, live SSE (`/api/v1/events`), WS command hub (`scan_now`/`resync`), `GET /api/v1/inventory/search`, `DELETE /api/v1/assets/{id}` | **`Built`** |
| **PostgreSQL 16 Schema** | `migrations/001_init.sql` (core tables), `002_advisory_details.sql` (cached CVE details/references), `003_token_asset_map.sql` (token-to-asset lock mapping) | **`Built`** |
| **Dual Agent Families (8 binaries in `dist/`)** | **Option A (`HostSentry-agent`, Lite full-host, ~6.3–6.6 MiB)** & **Option B (`HostSentry-agent-deep`, Syft 30+ ecosystems + fallback, ~5.9–6.2 MiB)** for `windows/amd64`, `linux/amd64`, `darwin/arm64`, `freebsd/amd64` | **`Built`** |
| **Multi-OS Collectors** | `os_pkg` (incl. Win11 `build>=22000` fix, KBs/AppX/Choco/Scoop/Winget, Snap/Flatpak, Homebrew/`.app`/`pkgutil`, FreeBSD `pkg`), `hotfixes`, `app_deps`/`sbom` (`.jar`/`.war`/`.ear`, Maven, Gradle, npm/yarn/pnpm, Python, Go `debug/buildinfo`, .NET, Rust, PHP, Ruby), `services`, `processes`, `network` (NICs/DNS/gateway/**local TLS cert inspector**) | **`Built`** |
| **Identity & Lifecycle** | Persistent `server_url` in `agent_state.json`, boot auto-start (`--install-service`/`--uninstall-service`), single-use **locked** enrollment tokens (`max_uses=1` default) mapped to server hostname & IP, `Actions ▾` dropdown delete | **`Built`** |
| **Threat-Intel Pipeline** | `seed.go` (built-in advisories), `feeds.go` (**CISA KEV** + **FIRST EPSS**), `osv_live.go` (**OSV.dev live batch**), `enrich.go` (on-demand **NVD 2.0 detail enrichment** cached in Postgres), `comparator.go` (dpkg/rpm/apk/semver/generic), `matcher.go`, `scorer.go` | **`Built`** |
| **Web Console (`web/`)** | `OverviewView`, `SearchView` (Global Search), `FleetView` (`LIVE`/`OFFLINE`, `Scan Now`, `Delete`), `AssetDrawer` (Findings w/ search, Packages w/ scope tabs/search/path/SHA256, System & Network + TLS certs), `FindingsView` (CVEs & Blast Radius), `CveDatabaseView` + `CveDetailDrawer`, `AlertsView`, `EnrollView` (merged Enroll & Download w/ `/downloads/`, SHA-256, 1-line remote fetch, Install/Uninstall), `AuditView`, `SimulateCveModal`, `Server: LIVE (N ws)` top badge, [SETUP_AND_COMMANDS.txt](../SETUP_AND_COMMANDS.txt) | **`Built`** |

---

## 3. Product Goals & Explicit Non-Goals (Do-Not-Copy Guardrails)

### 3.1 Product Goals
- **G1 — Unified Hybrid Ground-Truth Visibility:** Cover agent-managed endpoints (4 OS families, Lite + Deep/Syft) **and** unagentable legacy/network assets (planned read-only SSH/WinRM/SNMP scanner) inside one normalized inventory & CVE register.
- **G2 — Sub-Minute "New CVE Drop" Blast-Radius:** Evaluate new/updated CVEs against the full fleet in seconds via reverse-index matching and push live alerts to UI, SMTP, Slack, Teams, and Webhooks.
- **G3 — Low False Positives & Honest Statuses:** Backport-aware EVR matching, livepatch checks, JSON-driven FP suppression rules, `Exact`/`Inferred`/`Unknown` confidence badges, and CVE Watchlist waiting states (`Awaiting vendor`, `Awaiting repo`, `Fix ready`, `Resolved`).
- **G4 — Enterprise Governance & Audit-Ready Reporting:** Role-based access control (`argon2id` login, host scoping, two-person approval for patching), immutable audit logs, Ed25519-signed evidence exports, and Nessus-style multi-sheet Excel (`.xlsx`) & CSV reports.
- **G5 — Safe Zero-Arbitrary-Exec Remediation:** Keep Phases/Waves 1–2 strictly read-only; add approver-signed declarative OS patching (`pkg_upgrade`, `windows_kb_install`, `service_restart`, `reboot_schedule`) only in Wave 3 / Phase 3.

### 3.2 Explicit Non-Goals & Do-Not-Copy Guardrails
From the competitive benchmark review ([Future_update.txt](../Future_update.txt)), HostSentry **explicitly forbids**:
- **No In-Browser Root SSH / RDP Terminal or AI Terminal Assistant** *(skipped from PatchMon `guacd` / Linux Guardian `xterm.js`)* — unacceptable privileged remote-access attack surface.
- **No Arbitrary Remote Script / Ansible Execution Engine on Endpoints** *(skipped from Fleet `Scripts` / Linux Guardian `Ansible`)* — turns central-server compromise into instant fleet-wide root RCE.
- **No Broad Live SQL Query Workbench** *(skipped from Fleet `Live Queries`)* — compliance policies use strictly **typed, read-only Go predicates**, never arbitrary SQL/shell.
- **No Default-On Phone-Home Telemetry** *(skipped from Linux Guardian `FLEET_TELEMETRY_ENABLED`)*.
- **No AGPL-3.0 Code Copying** — PatchMon is used strictly for **product/UX inspiration**, never copied source code.
- **No MySQL / Redis Dependency Sprawl Yet** — stay on lean **Go + PostgreSQL 16/17** (and NATS JetStream only when multi-node HA requires it).
- **No In-Place Overwriting of Prod App Dependencies or Live Containers** — `npm`/`.jar`/`pip`/`.NET`/container findings stay detection + ticket/report workflows.

---

## 4. Plain-English Key Concepts

1. **OS Packages vs. Application Dependencies:** OS packages (`openssl`, `nginx`, kernel, Windows KBs) are safe for declarative Phase 3 agent patching. App dependencies (`@angular/core`, `log4j.jar`, `next`, `requests`) are inventoried via Option B (`agent-deep`/Syft) and reported/ticketed for CI/CD rebuild — never overwritten live on production servers.
2. **Agent-Based vs. Credential-Based (Agentless) Scanning:** Agents run persistently on supported VMs/servers (`Exact` confidence, outbound-only port 443, `<1s` `Scan Now`, no stored SSH passwords). The planned **Credential-Based Scanner** (`Wave 2`) handles legacy Unix, appliances, and hosts where agents cannot be installed using read-only SSH/WinRM/SNMP with encrypted vault credentials. When both exist for the same host, **agent `Exact` data supersedes agentless data**.
3. **Free OSS Threat-Intel Feeds vs. Optional Paid Feeds:** Built-in feeds (`CISA KEV`, `OSV.dev`, `FIRST EPSS`, `NVD 2.0`, plus planned distro OVAL/CSAF/MSRC & `endoflife.date`) run at zero license cost. Paid feeds (VulnDB, Recorded Future, Mandiant) remain optional future adapters.
4. **Outbound-Only Port 443 & Zero Direct DB Access:** Hosted web apps listen *inbound* on `443`; agents connect *outbound* from ephemeral ports to the Central Server's port `443`/custom port. Neither agents nor credentialed targets ever touch PostgreSQL directly.
5. **Three Communication Modes:** Continuous (`60s` heartbeat + live WS stream), Scheduled (per-scope hash/delta), and On-Demand (`Scan Now` pushed in `<1s` or queued offline).

---

## 5. Target Personas & User Stories

| Persona | Primary Goal | Key User Stories |
| :--- | :--- | :--- |
| **Platform Administrator (`admin`)** | Configure auth, users, SMTP alerts, enrollment tokens, credentials, and system health | *As an admin, I want to create users with scoped roles, configure & test encrypted SMTP settings, and restrict enrollment tokens by IP/single-use.* |
| **CISO / Security Leader** | Monitor fleet risk posture, KEV exposure, compliance %, and executive exports | *As a CISO, I want an Overview with Needs Attention alerts, Feed Age, and a 1-click Nessus-style Excel Executive Summary report for leadership.* |
| **SOC / Vulnerability Analyst (`sec_analyst`)** | Triage new CVE drops, watch zero-days, run reports, and manage exceptions | *As an analyst, I want a CVE Watchlist showing `Awaiting vendor` vs `Fix ready`, plus downloadable CSV/XLSX reports directly from the CVEs list or a server drawer.* |
| **Infra / Network Engineer (`patch_operator`)** | Cover legacy/unagentable assets and prepare safe OS patch waves | *As an engineer, I want to run read-only credentialed SSH/WinRM/SNMP scans on switches/legacy servers and later stage dry-run OS patch campaigns.* |
| **Patch Approver (`patch_approver`)** | Enforce two-person approval for production patches & critical exceptions | *As a change manager, I want to review immutable dry-run manifests and approve them knowing requester ≠ approver.* |
| **Compliance Auditor (`auditor`)** | Read-only verification of posture, SLAs, reports, and tamper-evident history | *As an auditor, I want read-only access to scoped hosts, audit logs, compliance scorecards, and Ed25519-signed evidence ZIPs.* |
| **Viewer / App Owner (`viewer`)** | Read-only visibility into assigned hosts, app deps, and exported fix lists | *As a developer, I want scoped read-only access to my team's servers and downloadable CVE spreadsheets to prioritize CI/CD upgrades.* |

---

## 6. Roadmap Scope by Wave / Phase

| Wave / Phase | Theme | Key Capabilities |
| :--- | :--- | :--- |
| **Built (v1 MVP)** | `Agent → Detection → Alert` | Dual agents (Option A Lite & Option B `agent-deep`/Syft, 4 OSes), `osv_live` + `KEV` + `EPSS` + `NVD 2.0` enrichment, TLS cert inspector, Global Search, CVE Database + Detail Drawer, `Enroll & Download` w/ single-use IP-locked tokens, `Scan Now`, `Delete`, SSE alerts, Audit Trail |
| **Wave 1** *(Next)* | Core Enterprise Additions + Quick Wins | **User Management, Login & RBAC** · **Admin-Privileged Email (SMTP) Alerting** + Slack/Teams/Discord/Webhooks · **Nessus-Style `.xlsx`/`.csv` Report Generation** (module + download buttons on CVEs & Server CVE lists) · **Packages 3-Level Rollup** · **CVE Watchlist** waiting states · **Needs Attention + Feed-Age banner** · **Fix-Readiness pills** · **Pending Reboot + `IsSecurityUpdate`** · **Automation/Jobs Console** · `hosts_count_updated_at` |
| **Wave 2** | Agentless Scanning & Posture | **Credential-Based (Agentless) Scanner** (SSH/WinRM/SNMP vault + targets + reconciliation) · **Read-Only Compliance Scorecard** (36h staleness → `Unknown`) · **Dynamic Host Labels** · **Repositories view** · **JSON FP suppression rules (`cpe_translations.json`)** · **IP Allow-List on tokens** · **Light/Dark theme & customizable Overview** · **First-Time Setup Wizard** |
| **Wave 3 / Phase 3** | Lifecycle, Evidence & Safe Patching | **Signed Agent Self-Updates (TUF)** · **Out-of-Band Package History** · **Ed25519 Evidence ZIP Export** · **Verified DB Backup Status** · **Safe Declarative Patching** (Dry-Run → Two-Person Approval → Canary Rings → Auto Schedule Cleanup → Rollback → Closed-Loop Verification → 60s dead-man's-switch concept for network-impacting changes) |
| **Wave 4 / Phase 4** | Enterprise Scale & Air-Gap | DMZ / Air-gapped relays + signed offline feed bundles · K8s DaemonSet (image digests) · ClickHouse/OpenSearch offload · Multi-region HA · Optional SSO (OIDC/SAML/Keycloak) & paid intel adapters |

---

## 7. Functional Requirements

Priorities: **P0** = Mandatory · **P1** = High Value · **P2** = Deferrable.

### 7.1 Enrollment, Identity, Transport & Dual Agents

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-01** | `Built` | P0 | **Single-Use Locked Enrollment Tokens:** Default `max_uses=1`, expiry, bound/mapped to server hostname & IP (`003_token_asset_map.sql`), deletable via `Actions ▾` dropdown. |
| **FR-02** | `Built` | P0 | **Unique Agent Identity & Persistent Server URL:** Local `agent_state.json` persists `agent_id`, `asset_id`, `agent_token` (SHA-256 hashed in DB), and `server_url`. *(mTLS SPIFFE cert upgrade planned for Wave 4/HA.)* |
| **FR-03** | `Built` | P0 | **Clone / Duplicate Fingerprint Detection:** Flags enrollments matching an existing fingerprint with a different `agent_id` and fires a `clone_detected` alert. |
| **FR-04** | `Built` | P0 | **Outbound-Only HTTPS/443 + Service Install:** Zero inbound ports on endpoints; works alongside hosted web apps on 443; `--install-service`/`--uninstall-service` boot auto-start across OSes. |
| **FR-05** | `Built` | P0 | **Dual Agent Families (`dist/`):** Option A Lite (`HostSentry-agent`) & Option B Deep/Syft (`HostSentry-agent-deep`) built for Windows, Linux, macOS, FreeBSD; served via `/downloads/` with SHA-256 checksums. |
| **FR-06** | `Wave 2` | P1 | **Optional IP/CIDR Allow-List on Tokens:** Restrict single-use enrollment tokens to specified CIDR(s) at issuance time (pairs with existing token-to-IP lock). |
| **FR-07** | `Wave 3` | P1 | **TUF-Signed Agent Self-Updates & Rollout Console:** Signed agent version catalog + staged upgrade rollout from UI (eliminates manual binary copying). |

### 7.2 Collectors, Inventory & Communication

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-08** | `Built` | P0 | **Multi-OS Native Package & Hotfix Collectors:** `os_pkg` + `hotfixes` across Windows (Win11 `build>=22000` aware, KBs, AppX, Choco, Scoop, Winget), Linux (`dpkg`/`rpm`/`apk`, Snap/Flatpak), macOS (Homebrew/`.app`/`pkgutil`), FreeBSD `pkg`. |
| **FR-09** | `Built` | P0 | **App Dependencies / SBOM (`app_deps`/`sbom`):** Detects `.jar`/`.war`/`.ear`, Maven, Gradle, npm/yarn/pnpm, Python, Go `debug/buildinfo`, .NET, Rust, PHP, Ruby (50 MB Nginx upload cap). |
| **FR-10** | `Built` | P0 | **Services, Processes & Local TLS Cert Inspector (`network`):** Collects NICs, DNS, gateway, listening services, running processes, and inspects local TLS certificates (CN, SANs, issuer, expiry, self-signed, SHA-256). |
| **FR-11** | `Built` | P0 | **3-Mode Communication & Per-Scope Integrity:** Continuous (`60s` heartbeat + WS), Scheduled delta (`seq`, `base_hash`, `result_hash`, `status`), and On-Demand `Scan Now` (`<1s` push or offline queue); partial/failed scans never delete existing items. |
| **FR-12** | `Wave 1` | P1 | **Cross-OS Pending-Reboot & `IsSecurityUpdate` Tag:** Detect pending reboots (`/var/run/reboot-required`, Alpine kernel diff, Windows CBS/`PendingFileRenameOperations`) and distinguish security vs regular updates. |
| **FR-13** | `Wave 2` | P1 | **Repositories View:** Collect configured `apt`/`dnf`/`apk`/`winget`/`brew` repositories per server to flag missing ESM, dead repos, or risky 3rd-party sources. |
| **FR-14** | `Wave 3` | P1 | **Out-of-Band Package History:** Ingest `dpkg`/`apt`/`dnf`/`rpm` history logs so patches installed manually via SSH/Ansible appear on the server timeline and cancel stale queued jobs. |

### 7.3 Threat-Intel Feeds, CVE Matching & Risk Prioritization

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-15** | `Built` | P0 | **Live Free OSS Feed Pipeline:** Built-in seeds + live **CISA KEV** + **OSV.dev batch** (`osv_live.go`) + **FIRST EPSS** + on-demand **NVD 2.0 detail enrichment** (`enrich.go`) cached in Postgres (`002_advisory_details.sql`). |
| **FR-16** | `Built` | P0 | **Reverse-Index CVE Engine & Typed Comparators:** Fast matching via `comparator.go` (`dpkg`/`rpm`/`apk`/`semver`/`generic`), `matcher.go` (distro backport precedence), `scorer.go` (0–100 risk score). |
| **FR-17** | `Built` | P0 | **Simulate New CVE Drop:** Modal & API (`POST /api/v1/advisories/simulate`) verifying instant blast-radius detection + SSE alert generation across the fleet. |
| **FR-18** | `Wave 1` | P0 | **CVE Watchlist with Honest Waiting States:** Track specific urgent CVEs across selected hosts with badges: `Awaiting vendor`, `Awaiting repo`, `Awaiting advisory`, `Fix ready`, `Resolved`. |
| **FR-19** | `Wave 1` | P1 | **Fix-Readiness Pills & `hosts_count_updated_at`:** Tag findings as `Fix Ready`, `Awaiting Vendor Fix`, or `No Fix / EOL`; display *"Last checked X min ago"* on blast-radius counts; disable bulk-patch selection on unfixable rows. |
| **FR-20** | `Wave 2` | P1 | **JSON-Driven False-Positive Rules (`cpe_translations.json`):** Versioned JSON rule overrides (`skip`, `vendor`, `product`, `target_sw`) eliminating persistent CPE mismatches without rebuilding Go binaries. |
| **FR-21** | `Wave 2` | P1 | **Dynamic Host Labels (Auto-Groups):** Rule-based groups (e.g., `Ubuntu 22.04`, `Windows 11`, `Internet-Exposed`, `Has KEV`) reused across filters, RBAC scopes, alerts, reports, and patch rings. |
| **FR-22** | `Wave 2` | P1 | **Read-Only Host Compliance Scorecard:** 6–10 typed Go posture checks (`Firewall ON?`, `SSH root login disabled?`, `Pending reboot?`, `Disk encryption?`, `Auto-updates?`, `Clock sync?`) with Pass/Fail %, **36h staleness → `Unknown`**, and 1–90d expiring exceptions. |

### 7.4 Dashboard, Search & UX Enhancements

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-23** | `Built` | P0 | **Core Console Views:** `Overview`, `Global Search`, `Fleet Inventory`, `AssetDrawer`, `CVEs & Blast Radius`, `CVE Database` + `CveDetailDrawer`, `Alerts`, `Enroll & Download`, `Audit Trail`, `Server: LIVE (N ws)` top badge. |
| **FR-24** | `Wave 1` | P0 | **3-Level Software Rollup (`Packages` Tab):** Pivot `Package → Versions → Affected Hosts` with *"Only packages with CVEs"* filter (`GET /api/v1/packages`). |
| **FR-25** | `Wave 1` | P1 | **"Needs Attention" Strip + Feed-Age Banner:** On `OverviewView`, surface stale agents, TLS certs expiring `<30d`, clone alerts, KEV findings, and turn posture **`Stale/Unknown`** if feed sync exceeds SLA threshold. |
| **FR-26** | `Wave 1` | P1 | **Automation / Scheduled Jobs Console:** Unified view showing Feed Syncs, Scheduled Scans, Credential Scans, Report Schedules, `last_run`, `next_run`, queue health, and 1-click **Run Now**. |
| **FR-27** | `Wave 2` | P2 | **Light/Dark Theme & Customizable Overview:** Per-user theme toggle + optional reorderable/hideable dashboard cards. |

### 7.5 Safe Declarative Patching (Wave 3 / Phase 3)

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-28** | `Wave 3` | P0 | **Signed Declarative `PatchIntent` (Zero Arbitrary Exec):** Strictly allowlisted actions (`pkg_upgrade`, `windows_kb_install`, `service_restart`, `reboot_schedule`) using host-local trusted repos & signature checks; NO shell, NO `config_key_set`, NO repo URLs. |
| **FR-29** | `Wave 3` | P0 | **Two-Person Approval, Dry-Run & Canary Rings:** Default every policy to **Dry-Run**; require distinct `patch_operator` ≠ `patch_approver` (FIDO2 or isolated signer) to switch to **Apply**; ordered rings + circuit breaker + abort + rollback. |
| **FR-30** | `Wave 3` | P0 | **Auto Schedule Cleanup & Closed-Loop Verification:** Automatically cancel queued jobs if out-of-band updates already fixed & verified the host; move finding `patched → pending_reboot/restart → verified` **only** after post-patch delta confirms fixed EVR/KB and no stale inode. |
| **FR-31** | `Wave 3` | P1 | **Ed25519-Signed Evidence ZIP & Verified DB Backups:** One-click tamper-evident audit/findings/compliance ZIP w/ offline verifier script; dashboard badge showing last **verified** PostgreSQL restore test. |

---

### 7.6 NEW Module 1 — Credential-Based (Agentless) Scanner (Nessus-Style) (`Wave 2`)

For legacy/unsupported servers, isolated hosts, and network appliances where a Go agent cannot be installed.

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-32** | `Wave 2` | P0 | **Encrypted Credential Vault:** Admin creates/updates/deletes named credentials supporting **SSH** (private key or password, optional passphrase/sudo), **WinRM/Kerberos**, and optional **SNMP v3** (read-only community/authPriv). Secrets are AES-256-GCM envelope-encrypted at rest and **never** returned in GET API responses or logs. |
| **FR-33** | `Wave 2` | P0 | **Target Management & Read-Only Discovery:** Define targets by IP, hostname, or CIDR range with protocol, port, linked credential, schedule, and tag/label. Strictly executes an **allowlisted set of read-only commands** (OS release, kernel, `dpkg`/`rpm`/`apk`/`lslpp`/WUA/hotfix list, services, TLS cert) with SSH host-key pinning support. |
| **FR-34** | `Wave 2` | P0 | **Unified Ingestion & Source Reconciliation:** Outputs feed directly into the **exact same** `inventory_items_current`, `advisories`, and `findings` tables with explicit source/confidence badges (`agentless_ssh`, `agentless_winrm`, `agentless_snmp`). If an agent also reports the same host, **agent `Exact` records take precedence** without duplicate assets or duplicate findings. |
| **FR-35** | `Wave 2` | P1 | **On-Demand & Scheduled Scan Runs:** Trigger immediate **Scan Now** or cron schedule per target group; track scan progress, host reachable/auth-failed counts, duration, and errors in `Automation`/Scan History; fire optional email/webhook alert on completion or auth failure. |

---

### 7.7 NEW Module 2 — User Management, Login & RBAC (`Wave 1`)

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-36** | `Wave 1` | P0 | **First-Run Setup Wizard & Login UI:** On fresh install with zero users, guide creation of the first `admin` account, server URL check, and optional first enrollment token. Provide a clean Login screen, Logout, password change, and rate-limited lockout on repeated failures. |
| **FR-37** | `Wave 1` | P0 | **Hardened Local Auth (`argon2id` + Sessions/JWT):** Hash passwords with `argon2id` (never plaintext/SHA); issue HTTP-only `Secure` `SameSite=Lax` session cookies (or short-lived JWT + rotating refresh token). Protect **all** `/api/v1/*` routes (except `/health` and `/auth/login`). |
| **FR-38** | `Wave 1` | P0 | **6-Role RBAC Matrix & Host Scoping:** Enforce server-side authorization for **`admin`**, **`sec_analyst`**, **`patch_operator`**, **`patch_approver`**, **`auditor`**, and **`viewer`**. Optional host/group/label visibility scopes restrict non-admin users to assigned assets only (returning `403`/`404` outside scope). |
| **FR-39** | `Wave 1` | P0 | **Admin User Management Console:** Full CRUD UI for `admin` to invite/create, edit, assign roles & host scopes, force password reset, disable (immediately invalidating sessions), or delete users — with self-lockout protection (cannot remove/disable the last active `admin`). All actions emit `audit_logs`. |
| **FR-40** | `Wave 2` | P1 | **MFA / TOTP & Enterprise SSO Roadmap:** Optional/required TOTP MFA for privileged roles (`admin`, `patch_approver`); Phase 4 OIDC/SAML 2.0 (Keycloak/Entra/Okta). |

**RBAC Permission Summary:**

| Capability | `admin` | `sec_analyst` | `patch_operator` | `patch_approver` | `auditor` | `viewer` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| View scoped Fleet, CVEs, Search, Reports | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Download `.xlsx` / `.csv` Reports | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ *(scoped)* |
| Trigger `Scan Now` / Watchlist / Sync Feeds | ✓ | ✓ | ✓ | — | — | — |
| Manage Exceptions / Finding States | ✓ | ✓ *(request)* | — | ✓ *(approve)* | — | — |
| Manage Enrollment Tokens & Agentless Scans | ✓ | — | ✓ *(run)* | — | — | — |
| Create / Approve Patch Campaigns (P3) | ✓ *(SoD)* | — | ✓ *(create)* | ✓ *(approve)* | — | — |
| User Mgmt, SMTP Config, Credential Vault | ✓ **only** | — | — | — | — | — |
| View Audit Logs & Evidence ZIP | ✓ | Read | — | Read | ✓ | — |

---

### 7.8 NEW Module 3 — Admin-Privileged Email (SMTP) Alerting (`Wave 1`)

*(Note: Production SMTP host, port, TLS mode, sender address, and credentials are **TBD — to be supplied by the user** during build/deployment.)*

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-41** | `Wave 1` | P0 | **Admin-Only SMTP Settings UI:** Accessible **exclusively** to `admin` role (`403` for all others). Configure SMTP host, port (`25`/`465`/`587`), encryption (`STARTTLS` / `SMTPS` / `None`), auth username/password (AES-256-GCM encrypted at rest, masked on read), `From` address/name, default recipient list, and **"Send Test Email"** button showing exact SMTP result/error. |
| **FR-42** | `Wave 1` | P0 | **Alert Routing Rules & Trigger Types:** Configurable rules targeting specific recipients per trigger: **Critical / KEV findings**, **New CVE Blast-Radius drop**, **`host_down` (stale agent)**, **TLS cert expiring `<30d` / expired**, **Compliance check failure** (`Wave 2`), and **Credential scan completed/failed** (`Wave 2`). |
| **FR-43** | `Wave 1` | P0 | **Anti-Flood Cooldown, Dedup & Daily Digest:** Group alerts by `(rule, vuln_id)` or `(rule, host)` with configurable cooldown window (preventing email storms), separate **Immediate** (Critical/KEV/blast radius) from **Daily/Weekly Digest** mode, and neutralize CRLF/SMTP header injection in subject/recipient fields. |
| **FR-44** | `Wave 1` | P1 | **Delivery Log, Retry/DLQ & Multi-Channel Parity:** Store every send attempt (`queued`/`sent`/`failed`/`retrying`, error summary, timestamp) with exponential backoff + admin Retry button. Extend same routing engine to **Slack**, **Microsoft Teams**, **Discord**, **ntfy**, and **auto-detected Webhooks** (per [Future_update.txt](../Future_update.txt)). |

---

### 7.9 NEW Module 4 — Nessus-Style Report Generation (Excel `.xlsx` & `.csv`) (`Wave 1`)

| ID | Status | Prio | Requirement & Acceptance Criteria |
| :--- | :---: | :---: | :--- |
| **FR-45** | `Wave 1` | P0 | **Dedicated Reports Module + Contextual Download Buttons:** Provide a top-level **Reports** tab (filter by severity, KEV, host/label, OS, state, date range; choose `.xlsx` or `.csv`; view export history) **AND** one-click **Download Report** (`Excel .xlsx` / `CSV`) buttons directly inside: (1) **CVEs & Blast Radius** list (`FindingsView`), (2) **Server CVE list** (`AssetDrawer`), and (3) **CVE Database** (`CveDatabaseView`). |
| **FR-46** | `Wave 1` | P0 | **Multi-Sheet Nessus-Style Excel (`.xlsx`):** Generated server-side in Go via **`excelize/v2`** with styled headers, auto-filters, frozen header rows, severity color formatting, and **3 sheets**: (1) **Executive Summary** (scan metadata, totals, severity/KEV/OS breakdown, top affected hosts & packages), (2) **Host Summary** (one row per server w/ OS, IP, source, total/critical/high/medium/low/KEV counts, last seen), and (3) **Detailed Findings** (full column schema below). |
| **FR-47** | `Wave 1` | P0 | **RFC 4180 CSV Export + Formula-Injection Protection:** Streaming UTF-8 CSV writer applying the same canonical column schema; **strictly neutralizes CSV/Excel formula injection** (prefixing values beginning with `=`, `+`, `-`, `@`, `\t`, `\r` safely so untrusted package names/descriptions can never execute formulas in Excel). |
| **FR-48** | `Wave 1` | P1 | **Audit Logging & Large-Export Safety:** Log every generated report (`actor`, `filters`, `format`, `row_count`, `timestamp`) to `audit_logs`; enforce RBAC host-scope filtering so users can only export authorized hosts; support async background generation for very large (`>50K` row) exports. |

**Canonical Nessus-Inspired Report Column Schema (`.xlsx` Sheet 3 & `.csv`):**
`Plugin/Vuln ID` · `CVE` · `CVSS` · `EPSS` · `KEV` · `Risk/Severity` · `Host/IP` · `OS/Distro` · `Protocol/Port/Path` · `Package` · `Installed Version` · `Fixed Version` · `Synopsis` · `Description` · `Impact` · `Solution/Recommendation` · `See Also/References` · `CWE` · `First Seen` · `Last Seen` · `State` · `Confidence` · `Source`

---

## 8. Non-Functional Requirements (NFRs)

| Category | Requirement | Target / Threshold |
| :--- | :--- | :--- |
| **Agent Resource Footprint** | Low overhead on production hosts | Option A Lite `~6.3–6.6 MiB` binary, `<1%` CPU avg, `30–60 MB` RSS; Option B Deep `~5.9–6.2 MiB` binary, jailed/capped SBOM scan |
| **Upload Payload Cap** | Handle deep SBOM inventories cleanly | `50 MB` Nginx & server limit (`Built`) |
| **CVE-Drop & Dispatch Latency** | Fast alerting & live commands | `<2s` matching at 10K hosts · `<5s` at 100K hosts · `<1s` `Scan Now` push to online WS agent |
| **Auth & Password Security** | Enterprise login hardening | `argon2id`, HTTP-only `Secure` `SameSite=Lax` cookies, lockout/rate-limiting, RBAC enforced on every `/api/v1/*` route |
| **Secrets & Credential Vault** | Protect SMTP & SSH/WinRM/SNMP creds | AES-256-GCM envelope encryption at rest; masked/omitted in all GET responses, UI, and logs |
| **Export & Email Hardening** | Prevent injection attacks | RFC 4180 CSV **formula-injection escaping**; SMTP **CRLF/header-injection sanitization** |
| **Agentless Safety** | Read-only enforcement | Strict command allowlist over SSH/WinRM/SNMP; host-key pinning; zero mutation commands in Wave 2 |
| **Scalability Tiers** | Graceful growth | **Small:** 100–1K hosts (1 VM, Docker Compose) · **Mid:** 10K hosts (K8s HA, PG primary+replica) · **Large:** 100K+ (regional relays, ClickHouse/OpenSearch) |
| **Compliance Alignment** | Built-in control mapping | SOC 2 (CC6–CC8), ISO 27001 (A.8.8/A.8.15/A.8.19), NIST 800-53 (RA-5/SI-2/CM-2,3,6/AU-9), CIS v8 (4/7/10), PCI DSS 4.0 (6.3/11.3) |

---

## 9. Multi-OS & Target Support Matrix

| Target Platform | Mechanism | Status |
| :--- | :--- | :---: |
| **Windows (Server 2016–2025, 10/11)** | Option A Lite & Option B Deep/Syft Go Service (`windows/amd64`) | **`Built`** |
| **Linux (Ubuntu, Debian, RHEL/Alma/Rocky/AL2023, Alpine, Snap/Flatpak)** | Option A Lite & Option B Deep/Syft Go daemon (`linux/amd64`; `arm64` buildable) | **`Built`** |
| **macOS (Intel & Apple Silicon)** | Option A Lite & Option B Deep/Syft Go `launchd` (`darwin/arm64`) | **`Built`** |
| **FreeBSD / OpenBSD** | Option A Lite & Option B Deep/Syft Go binary (`freebsd/amd64`) | **`Built`** |
| **Legacy Unix (AIX, Solaris) & Unagentable Servers** | Credential-Based Scanner (`SSH` / `WinRM`, read-only) | **`Wave 2`** |
| **Network Appliances (Switches, Firewalls, LBs)** | Credential-Based Scanner (`SSH` / `SNMP v3` / API, read-only) | **`Wave 2`** |
| **Containers / Kubernetes** | Read-only K8s DaemonSet (image digests; no live container patching) | **`Wave 4`** |

---

## 10. Success Metrics & KPIs

| Metric | Target |
| :--- | :--- |
| **Agent Overhead (p95)** | `<1%` CPU avg, `<60 MB` RSS |
| **CVE-Drop-to-Alert Time** | `<60s` end-to-end (`<2s` match @ 10K hosts) |
| **False-Positive Rate on Patched Distro Packages** | `<1%` (improving to `<0.5%` with `cpe_translations.json` + livepatch) |
| **Unauthorized API Access Rate** | `0` unauthenticated or cross-scope leaks after Wave 1 RBAC lands |
| **Report Export Time** | `<3s` for 5,000 findings (`.xlsx` or `.csv`); zero unescaped formulas in QA suite |
| **Email Alert Reliability** | `≥99%` delivered on valid SMTP with `<1%` duplicate storms (cooldown enforced) |
| **Credential Scanner Safety** | `100%` read-only command allowlist pass in security audit; `0` plaintext creds stored |
| **Phase 3 Patch Verification Accuracy** | `100%` of `verified` findings backed by post-patch inventory delta (`running_stale=false`) |

---

## 11. Clarification Questions for the User (Before Starting Wave 1 Build)

Please confirm these points so we build Wave 1 & Wave 2 cleanly with zero rework:

1. **SMTP Server Details (`Wave 1` — Email Alerting):** Which SMTP provider will you use (e.g., internal Exchange/Postfix relay, Microsoft 365, Google Workspace, Amazon SES, SendGrid), what host/port/TLS mode (`STARTTLS` 587 vs `SMTPS` 465), sender `From` address, and default recipient emails? *(We can build the encrypted Admin UI + Test Email button now and plug in live credentials once provided.)*
2. **Wave 1 Execution Order:** Do you want us to build **all three requested Wave 1 modules first** (**User Management/RBAC** → **Nessus-Style `.xlsx`/`.csv` Reports** → **Admin SMTP Alerts**) before the `Future_update.txt` Wave 1 UI quick wins (`Packages` 3-level rollup, `CVE Watchlist`, `Needs Attention` strip), or mix them together?
3. **Credential-Based (Agentless) Scanner Priority & Protocols (`Wave 2`):** Which target types are highest priority first — **Linux SSH**, **Windows WinRM**, or **Network Appliances (`SNMP v3` / vendor CLI)**? Do you need Kerberos/AD auth for WinRM or NTLM/basic-over-HTTPS first?
4. **Authentication & SSO (`Wave 1`):** Is **local `argon2id` login + 6-role RBAC + host scoping** sufficient for Wave 1 (with TOTP MFA in Wave 2), or do you need **Active Directory/LDAP or OIDC/Entra ID/Okta SSO** immediately?
5. **Report Branding & Scheduling (`Wave 1`):** Should `.xlsx` reports include a custom company logo/title and classification footer (e.g., *Confidential*), and do you want **scheduled emailed reports** (weekly executive `.xlsx`) right in Wave 1 or Wave 2?
6. **Air-Gapped / External Network Constraints:** Will your deployment have internet egress to fetch `OSV.dev` / `CISA KEV` / `EPSS` / `NVD 2.0`, or should **offline signed feed bundles** be pulled forward earlier than Wave 4?
7. **Target Compliance Framework:** Which standard matters most for your exports/audits (**SOC 2**, **ISO 27001**, **PCI DSS 4.0**, **NIST 800-53**, or **CERT-In / RBI**)?

---

## 12. Glossary

| Term | Definition |
| :--- | :--- |
| **Agentless / Credentialed Scan** | Read-only remote inspection of a server or appliance via SSH, WinRM, or SNMP using vaulted credentials — used when an endpoint agent cannot be installed. |
| **`argon2id`** | Industry-standard memory-hard password hashing algorithm resistant to GPU/ASIC brute-force attacks. |
| **Backport** | Vendor/distro security fix applied inside an older package branch (e.g., Ubuntu patching `nginx 1.18.0-6ubuntu14.x` without bumping upstream `1.18.0`). |
| **CSV Formula Injection** | Attack where exported fields starting with `=`, `+`, `-`, `@` execute spreadsheet formulas when opened in Excel — mitigated by escaping prefixes. |
| **CISA KEV / EPSS** | Actively exploited vulnerability catalog (CISA) and 30-day exploitation probability score (FIRST). |
| **EVR** | `Epoch:Version-Release` — full Linux package version required for accurate distro backport checks. |
| **KB / UBR** | Windows Knowledge Base ID and Update Build Revision used to determine Windows patch level. |
| **RBAC / SoD** | Role-Based Access Control and Separation of Duties (e.g., requester ≠ approver for production patches). |
| **SBOM** | Software Bill of Materials listing nested/application dependencies (`npm`, `.jar`, `pip`, Go, `.NET`, etc.). |
| **SMTP / STARTTLS** | Mail submission protocol and TLS upgrade mechanism used for admin-configured outbound email alerts. |
| **TLS Cert Inspector** | Built-in local collector scanning hosted HTTPS listeners to report subject CN, SANs, issuer, TLS version, and days until expiry. |
| **TUF** | The Update Framework — cryptographic signing standard preventing rollback and compromise of agent self-updates. |

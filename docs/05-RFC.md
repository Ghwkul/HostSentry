# Engineering RFC Package (v2.0) — HostSentry Enterprise Continuous CVE Monitoring & Patch Management Platform

| Field | Value |
|---|---|
| **Document ID** | `05-RFC` |
| **Version** | `2.0` (Synced with Built MVP + 4 New Enterprise Modules + `Future_update.txt`) |
| **Status** | RFC-001/002/003/005 **Implemented (MVP)** · RFC-006/007/008/009 **Accepted (Wave 1–2)** · RFC-004 **Accepted (Gated — Phase 3)** |
| **Date** | `2026-12-22` |
| **Platform** | HostSentry — Agent-Based & Hybrid Continuous CVE Monitoring and Safe Patch Management |
| **Related Docs** | [`01-PRD.md`](./01-PRD.md) · [`02-SSD.md`](./02-SSD.md) · [`03-Project-Plan.md`](./03-Project-Plan.md) · [`04-Architecture-Charts.md`](./04-Architecture-Charts.md) · [`Future_update.txt`](../Future_update.txt) · [`SETUP_AND_COMMANDS.txt`](../SETUP_AND_COMMANDS.txt) |

---

## RFC Index

| ID | Title | Status | Target Phase |
|---|---|---|---|
| **RFC-001** | Backend & Dual-Agent Technology Stack (Go + React/TS + PostgreSQL) | **Implemented (MVP)** | Phase 1 (Built) |
| **RFC-002** | Multi-OS Agent Identity, Outbound Transport, Token IP-Lock & 3-Mode Comms | **Implemented (MVP)** | Phase 1 (Built) |
| **RFC-003** | Reverse-Index Continuous CVE Correlation, Live Feeds, Backport Accuracy & Risk Scoring | **Implemented (Core)** / Wave 1–2 Enhancements | Phase 2 (Core Built) |
| **RFC-004** | Zero-Arbitrary-Exec Declarative Patching & Approver-Side Signing | Accepted (Gated) | Wave 3 / Phase 3 |
| **RFC-005** | MVP Infrastructure Pragmatism (PostgreSQL-First Before ClickHouse/OpenSearch/Kafka/Redis) | **Implemented (MVP)** | Phase 1–4 |
| **RFC-006** | Credential-Based (Agentless) Scanning Architecture (Nessus-Style) | Accepted (Planned) | Wave 2 |
| **RFC-007** | Authentication, User Management & Privilege-Based RBAC | Accepted (Planned) | Wave 1 |
| **RFC-008** | Admin-Privileged Email (SMTP) Alerting & Multi-Channel Routing | Accepted (Planned) | Wave 1 |
| **RFC-009** | Nessus-Style Report Generation (Multi-Sheet Excel `.xlsx` & CSV) | Accepted (Planned) | Wave 1 |

---

## Built Today vs. Planned Guardrails (Summary)

### What Is Built & Verified Today (v2.0 Baseline)
- **Control Plane (`cmd/server`, `internal/api`, `internal/store`)**: Go `1.23` (`chi/v5`, `gorilla/websocket`, `pgx/v5`), **PostgreSQL 16** with migrations `001_init.sql`, `002_advisory_details.sql`, and `003_token_asset_map.sql`, `DELETE /api/v1/assets/{id}`, Nginx reverse proxy with `50 MB` upload limit, `/downloads/` binary distribution, and `Server: LIVE (N ws)` top-bar telemetry.
- **Dual Standalone Agent Families (`dist/`, 8 cross-compiled binaries)**:
  - **Option A (`HostSentry-agent` Lite full-host, ~6.3–6.6 MB)**: Windows (`windows/amd64`), Linux (`linux/amd64`), macOS (`darwin/arm64`), FreeBSD (`freebsd/amd64`).
  - **Option B (`HostSentry-agent-deep` / Syft 30+ ecosystems + zero-dep fallback, ~5.9–6.2 MB)**: Standalone Go module (`agent-deep/`) using the **identical `agent_state.json` schema** for zero-re-enroll swapping.
- **Implemented Collectors**: `os_pkg` (incl. Windows 11 `build >= 22000` fix, Chocolatey, Scoop, Winget, AppX, Snap, Flatpak, Homebrew/`.app`/pkgutil, FreeBSD `pkg`), `hotfixes`, `app_deps`/`sbom` (`.jar`/`.war`/`.ear`, Maven, Gradle, npm/yarn/pnpm, Python/Poetry, Go `debug/buildinfo`, .NET `*.deps.json`, Rust `Cargo.lock`, PHP, Ruby), `services`, `processes`, and `network` (NICs, DNS, default gateway, **local TLS certificate inspector**).
- **Identity & Lifecycle**: Persistent `server_url` in `agent_state.json`, OS boot auto-start (`--install-service`/`--uninstall-service`), single-use **locked** enrollment tokens (`max_uses=1` default) mapped to server hostname & IP.
- **Live CVE Pipeline (`internal/cve/`)**: Built-in deterministic seed catalog (`seed.go`) + **CISA KEV** live sync (`feeds.go`) + **OSV.dev live batch** (`osv_live.go`) + **FIRST EPSS** + on-demand **NVD 2.0 detail enrichment** (`enrich.go`) cached in PostgreSQL (`002_advisory_details.sql`), typed `dpkg`/`rpm`/`semver`/`apk`/`generic` comparators (`comparator.go`), distro-backport precedence (`matcher.go`), and explainable risk scoring (`scorer.go`).
- **Web Dashboard (`web/src/components/`)**: `OverviewView`, `SearchView` (`GET /api/v1/inventory/search`), `FleetView` (`LIVE`/`OFFLINE`, `Scan Now`, `Delete`), `AssetDrawer` (Findings w/ search, Packages w/ scope tabs/path/SHA-256, System & Network + TLS certs), `FindingsView` (CVEs & Blast Radius), `CveDatabaseView` + `CveDetailDrawer`, `AlertsView`, `EnrollView` (merged Enroll & Download w/ SHA-256 + 1-line remote fetch + 4-OS Install/Uninstall + `localhost` warning), `AuditView`, and `SimulateCveModal`.

### Architectural Guardrails Adopted from Benchmark (`Future_update.txt`)
| Decision | Source Inspiration | Binding Rule for HostSentry |
|---|---|---|
| **JSON False-Positive Suppression Rules (`cpe_translations.json`)** | `fleetdm/fleet` | Decouple CPE/package override rules (`skip`, `vendor`, `product`, `target_sw`) into versioned JSON rather than hardcoding Go releases. |
| **CVE Watchlist Honest Waiting States** | `linux-central-management` | Track urgent CVEs per host with explicit states: `Awaiting vendor`, `Awaiting repo`, `Awaiting advisory`, `Fix ready`, `Resolved`. |
| **Typed Read-Only Compliance Predicates** | `fleetdm/fleet` + LCM | Implement posture checks as **typed, read-only Go predicates** (36h staleness → `Unknown`, 1–90d expiring exceptions) — **never** arbitrary SQL/shell execution. |
| **TUF-Signed Agent Self-Updates** | `fleetdm/fleet` (`orbit`) + PatchMon | Stage signed agent upgrades via UI (`AgentUpdatesTab` concept) using TUF anti-rollback metadata. |
| **Clean-Room Rule (AGPL-3.0)** | `PatchMon` | `PatchMon` is **AGPL-3.0**: adopt **product/UX concepts only** — zero copy-pasted source code. |
| **Zero Privileged Remote Access / Arbitrary Exec** | PatchMon / Fleet / LCM | **NO** in-browser SSH/RDP/xterm root terminals, **NO** AI terminal assistants, **NO** arbitrary scripts/Ansible mutation, **NO** default-on phone-home telemetry. |

---

## RFC-001: Backend & Dual-Agent Technology Stack (Go + React/TS + PostgreSQL)

| Metadata | Value |
|---|---|
| **Status** | **Implemented (MVP)** — NATS JetStream deferred until scale trigger (see RFC-005) |
| **Date** | `2026-12-22` (Original: `2026-12-20`) |
| **Authors** | Platform Architecture, Endpoint Agent Architecture, CVE Engine Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
HostSentry targets 100 to 100,000+ heterogeneous endpoints across Windows, Linux, macOS, and FreeBSD while offering a self-hosted single-server Docker Compose MVP and future air-gapped deployments. We required:
1. Tiny, dependency-free cross-OS endpoint agents (<1% avg CPU, 30–60 MB RSS) — **two variants**: a Lite zero-external-dep binary (**Option A**) and a Syft-powered 30+ ecosystem deep SBOM binary (**Option B**).
2. A concurrent Go control plane handling WebSocket streams, live SSE fanout, `50 MB` SBOM/inventory uploads, and sub-5-second CVE-drop correlation.
3. A fast data-dense enterprise SPA with zero SSR attack surface.

### Decision
- **Backend & Both Agent Families**: **Go `1.23`** (`chi/v5`, `gorilla/websocket`, `pgx/v5`, `google/uuid`; `excelize/v2` planned in RFC-009).
  - **Option A (`HostSentry-agent`)**: ~6.3–6.6 MB static binaries (`CGO_ENABLED=0 -trimpath -ldflags='-s -w'`) in `dist/`.
  - **Option B (`agent-deep/`)**: Standalone Go module (~5.9–6.2 MB) invoking Anchore **Syft** (`syft scan dir:<path> -o json -q`) with automatic fallback to an embedded read-only multi-ecosystem scanner when `syft` is absent. Kept as a separate Go module because Go prohibits cross-module imports of `internal/`, while maintaining 100% wire & `agent_state.json` compatibility.
- **Web Dashboard**: **React 19 + TypeScript + Vite + Tailwind CSS v3 + `lucide-react`**, served via Nginx (`50 MB` upload cap, SSE unbuffered proxy, `/agent/` WS upgrade, `/downloads/` static binaries).
- **Primary Database**: **PostgreSQL 16** (migrations `001`–`003` implemented; future `004+` for Wave 1–2 modules).
- **Optional Future Python Sidecar**: Permitted strictly as an isolated async helper (e.g., `vunnel` feed collector or future ML scoring) — never on endpoints or in the hot correlation path.

### Alternatives Considered
| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **Go (Chosen)** | Single static cross-OS binary (6–7 MB); native Syft/TUF/OpenVEX/WS ecosystem; zero endpoint runtime; fast concurrent streams; tiny Docker images. | Slightly larger binary than Rust; Go `internal/` rule requires standalone `agent-deep` module. | **Selected & Built**. |
| **Rust** | Lowest RSS (~10–20 MB); zero GC. | Higher integration cost with SBOM/VEX/Windows WUA ecosystems; slower velocity for RBAC/SMTP/reporting. | **Deferred** for ultra-constrained IoT SKUs only. |
| **Python (FastAPI)** | Fast prototyping; native `vunnel`. | Unsuitable for zero-dep multi-OS endpoint agent; GIL/memory overhead for concurrent WS/SSE streams; duplicates EVR/crypto code. | **Rejected** for core (optional isolated helper only). |
| **Java (Spring Boot)** | Mature enterprise libs. | 150–400+ MB JVM RSS violates endpoint caps; heavy container footprint for self-hosted MVP. | **Rejected**. |
| **MySQL 8 / Redis (Fleet / PatchMon)** | Proven at scale in benchmark repos. | Extra operational dependencies; weaker RLS/JSONB ergonomics vs PostgreSQL 16. | **Rejected** — keep PostgreSQL 16. |

### Consequences & Trade-offs
- **Positive**: All 8 agent binaries built cleanly (`dist/`), single-language control plane + CVE engine, trivial `docker compose up --build` deployment, zero SSR surface.
- **Negative**: Maintaining `agent-deep/` wire structs separately requires contract tests so Option A/B never drift. Untrusted archive parsing (`.jar`/`.war`/`.ear`) stays bounded in size/depth and isolated in Option B via the `syft` subprocess.

### Security Impact
- Static Go binaries shrink runtime CVE surface and align with future reproducible builds + SLSA L3 + TUF signing.
- React SPA eliminates server-side rendering deserialization/SSRF classes at the console edge.

### Rollback / Exit Strategy
- All agent↔server and UI↔server boundaries use documented JSON/REST/WebSocket contracts, allowing any subsystem (e.g., report worker or feed collector) to be extracted or replaced independently.

### Open Questions
1. Should we optionally embed `web/dist` into `HostSentry-server` via Go `embed` for zero-Nginx single-binary deployments (inspired by PatchMon), while keeping Nginx for larger setups?

---

## RFC-002: Multi-OS Agent Identity, Outbound Transport, Token IP-Lock & 3-Mode Comms

| Metadata | Value |
|---|---|
| **Status** | **Implemented (MVP Core)** · mTLS SPIFFE certs + TUF self-update + CIDR allow-list planned (Wave 2–3) |
| **Date** | `2026-12-22` (Original: `2026-12-20`) |
| **Authors** | Endpoint Agent Architecture, Platform Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
Servers live behind NATs, corporate proxies, and strict inbound firewalls, and production hosts commonly run Nginx/IIS/Apache listening inbound on **TCP 443**. Agents must never expose inbound ports or connect directly to PostgreSQL, and enrollment tokens must not become an accidental mass-registration vector.

### Decision
1. **One Agent per Server/VM Across 4 OS Families** (implemented): Linux (`dpkg`/`apk`/`rpm`/Snap/Flatpak), Windows (Server/10/11 w/ `build >= 22000` fix, Registry, KBs, Choco/Scoop/Winget/AppX), macOS (Homebrew, `.app`, `pkgutil`), FreeBSD (`pkg`).
2. **Enrollment & Single-Use IP/Host-Locked Tokens** (implemented in `003_token_asset_map.sql`):
   - Tokens default to **single-use (`max_uses = 1`)** and record the mapped server **hostname & IP** so operators immediately see which host consumed each token and can manage/delete via the UI `Actions ▾` dropdown.
   - **Planned (Wave 2)**: Optional **IP/CIDR allow-list** on enrollment tokens (from `Future_update.txt` / PatchMon) and upgrade from hashed bearer tokens to **SPIFFE SAN mTLS client certificates** with TPM/CNG-backed keys and auto-rotation.
3. **Persistent State & Boot Auto-Start** (implemented): `agent_state.json` persists `agent_id`, `asset_id`, `agent_token`, **`server_url`**, and per-scope `seq_by_scope` / `last_hash_by_scope`. Agents support `--install-service` / `--uninstall-service` (`service_install.go`) for boot auto-start across platforms.
4. **Outbound-Only Port 443 — Zero Conflict with Web Apps & Zero Direct DB Access** (implemented):
   - The agent opens an **outbound client connection** from an ephemeral local port (e.g., `54321`) to the Central Server's port 443/custom port. TCP distinguishes connections by the full 4-tuple `(src_ip, src_port, dst_ip, dst_port)`, so inbound web apps on `local_ip:443` never conflict.
   - All agent traffic terminates at the Go server (`/agent/v1/*`); agents **never** connect directly to PostgreSQL TCP `5432`.
5. **Three-Mode Communication** (implemented):
   - **Continuous**: Persistent WebSocket `/agent/v1/stream` for real-time `LIVE` presence + 60s HTTP heartbeat fallback (`/agent/v1/heartbeat`).
   - **Scheduled**: Independent per-scope (`os_pkg`, `hotfixes`, `app_deps`/`sbom`, `services`, `processes`, `network`) canonical SHA-256 delta uploads.
   - **On-Demand**: `Scan Now` pushes `AgentCommand{Type: "scan_now"}` down the open WebSocket stream in `<1s` (queued in DB if offline).

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Outbound WS/HTTPS + HTTP heartbeat fallback (Chosen)** | NAT/firewall friendly; zero inbound ports; `<1s` `scan_now`; survives proxy hiccups. | Stateful WS connection tracking in server (`hub.go`). | **Selected & Built**. |
| **Direct Agent → PostgreSQL** | One fewer hop in toy demos. | Catastrophic blast radius: leaks DB creds, bypasses validation/RBAC/audit, exposes port `5432`. | **Strictly Rejected**. |
| **Inbound Agent Listener** | Easy server-initiated push. | Fails behind NAT/firewalls; adds inbound attack surface on every host. | **Rejected**. |
| **Agentless-Only** | Zero endpoint binary. | Needs stored privileged creds, lacks real-time `<1s` presence; covered strictly as a **complementary fallback** in **RFC-006**. | **Hybridized (RFC-006)**. |

### Consequences & Trade-offs
- **Positive**: Seamless coexistence with production HTTPS servers, single-use locked tokens with IP mapping, boot persistence, clean Option A ↔ Option B swap via `agent_state.json`.
- **Negative**: Current MVP uses SHA-256-hashed bearer tokens over HTTP/HTTPS; upgrading to full mTLS client certificates (Wave 2/3) and TUF-signed self-updates (Wave 3) is required before high-assurance production scale.

### Security Impact
- Single-use token locking + fingerprint clone detection curb rogue-agent enrollment.
- Per-scope `status: ok|partial|failed` prevents transient scan errors from falsely pruning valid inventory items.

### Rollback / Exit Strategy
- Transport payloads are versioned JSON over standard HTTP/WS; adding mTLS enforcement or gRPC HTTP/2 runs behind the same `/agent/v1/*` contract with staged rollout flags.

### Open Questions
1. Should Wave 2 enforce mTLS optionally per enrollment policy (so existing lab HTTP agents keep working) or globally for all production deployments?

---

## RFC-003: Reverse-Index Continuous CVE Correlation, Live Feeds, Backport Accuracy & Risk Scoring

| Metadata | Value |
|---|---|
| **Status** | **Implemented (Core)** · `cpe_translations.json` & `CVE Watchlist` planned (Wave 1–2) |
| **Date** | `2026-12-22` (Original: `2026-12-20`) |
| **Authors** | CVE Engine Architecture |
| **Reviewers** | Enterprise Security Architecture, Platform Architecture |

### Context
Real-world inventories expose classic scanner failure modes: distro backports (`nginx 1.18.0 (Ubuntu)`), redacted/unknown banners, multi-advisory bursts (`next@15.5.9`, `node-forge`), GHSA/CVE aliasing, slow 24-hour rescans, and noisy NVD `Rejected`/`Disputed` entries.

### Decision
1. **Free OSS Multi-Feed Pipeline (Built in `internal/cve/`)**:
   - **`seed.go`**: Deterministic-UUID built-in catalog across Ubuntu, RHEL/Alma/Rocky, Alpine, npm, Windows Server/IIS, macOS, and upstream NVD test entries for offline/air-gapped readiness.
   - **`feeds.go`**: Live **CISA KEV** JSON sync with graceful offline fallback.
   - **`osv_live.go`** *(Implemented)*: Live **OSV.dev** batch queries matching actual discovered packages across managed hosts.
   - **`enrich.go`** *(Implemented)*: On-demand **NVD API 2.0** detail enrichment (descriptions, CVSS, CWE, references) cached in PostgreSQL (`002_advisory_details.sql`) + **FIRST EPSS** scoring.
   - **Planned (Wave 2+)**: Add `vunnel` / Ubuntu USN / Debian DSA / RHEL CSAF / MSRC KB superseding DAG / `endoflife.date` + signed offline mirror bundles with a **Feed Freshness SLA banner** (`Stale/Unknown` never green).
2. **Reverse-Index Sub-5s Matching & Typed Comparators (Built in `comparator.go`, `matcher.go`)**:
   - Keys: `distro:<id>:<release>:<pkg>`, `pkg:<eco>:<name>`, `purl:<purl_base>` (preserving scoped npm `@angular/core`), and `name:<pkg>`.
   - Typed comparators for **`dpkg`** (epoch, `~`, debian rev), **`rpm`** (`rpmvercmp` w/ `~` & `^`), **`semver`** (OR ranges, prerelease), **`apk`** (trailing letter, suffix, `-rN`), and **`generic`** (Windows `build.UBR`).
   - Strict **distro-backport precedence**: disables naive upstream NVD fallback when distro + EVR are present; tracks `confidence` (`exact` / `inferred` / `unknown`).
3. **Explainable 0–100 Composite Risk Score (`scorer.go`)**: CVSS (`0–30`) + CISA KEV/EPSS (`0–30`) + asset criticality/env/exposure (`0–30`) + KEV floor + confidence caps (`inferred <= 69`, `unknown <= 29`), plus anti-flood **blast-radius notification grouping** (`BuildBlastRadiusNotification`).
4. **Wave 1–2 Accuracy Upgrades (`Future_update.txt`)**:
   - **JSON False-Positive Suppression Rules (`cpe_translations.json` pattern — *Fleet*)**: Versioned JSON override rules (`match` → `skip` / `vendor` / `product` / `target_sw`) hot-reloaded without rebuilding Go binaries.
   - **CVE Watchlist Honest Waiting States (*Linux Guardian*)**: Pin urgent CVEs across target hosts showing `Awaiting vendor` / `Awaiting repo` / `Awaiting advisory` / `Fix ready` / `Resolved`.
   - **Cross-OS `pending_reboot` + `IsSecurityUpdate` flags (*PatchMon*)** and **36h staleness → `Unknown`**.
   - **3-Level Software Rollup (`Package → Versions → Affected Hosts`)** via `GET /api/v1/packages` + **Repositories & ESM view**.

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Custom Go reverse index + live OSV/KEV/NVD + `cpe_translations.json` (Chosen)** | Sub-5s CVE-drop fanout; distro backport accuracy; full DB state machine; offline-capable seeds. | Requires maintaining comparator corpus & feed adapters. | **Selected & Core Built**. |
| **Grype / Trivy CLI per host** | Minimal custom comparator code. | Scan-centric (poor fleet blast-radius fanout); weak Windows KB/livepatch & SLA state machine. | **Rejected** as core DB. |
| **Paid Feeds Only (VulnDB / Mandiant)** | Earlier pre-CVE intel. | Licensing lock-in blocks free self-hosted MVP. | **Deferred** as optional plug-in. |

### Consequences & Trade-offs
- **Positive**: High accuracy on backported packages, fast live CVE-drop simulation and real OSV/KEV detection, transparent risk breakdown, zero paid feed lock-in.
- **Negative**: Live NVD 2.0 enrichment is rate-limited without an optional NVD API key (mitigated by DB caching in `002_advisory_details.sql`).

### Security Impact
- Confidence caps prevent `inferred`/`unknown` items (including future agentless banner hits — see RFC-006) from paging P0/P1.
- Stale-feed banners prevent false-green compliance dashboards.

### Rollback / Exit Strategy
- Advisory records preserve `source` and timestamps; JSON suppression rules are versioned in Git and revertible in seconds without restarting or recompiling the agent.

### Open Questions
1. Should the user supply a free **NVD API key** in `.env` to raise rate limits during large fleet enrichments?
2. Should `cpe_translations.json` rules be editable in the Admin UI (audited) or Git-only?

---

## RFC-004: Zero-Arbitrary-Exec Declarative Patching & Approver-Side Signing (Phase 3)

| Metadata | Value |
|---|---|
| **Status** | Accepted (Gated behind Wave 3 / Phase 3 Security Review & Pentest) |
| **Date** | `2026-12-22` (Original: `2026-12-20`) |
| **Authors** | Endpoint Agent Architecture, Platform Architecture, Enterprise Security Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
A root/`SYSTEM` patching agent carries SolarWinds/Kaseya-class blast radius. HostSentry **explicitly prohibits** turning the control plane into a remote shell, interactive terminal, or arbitrary script runner.

### Decision
1. **Allowlisted Declarative `PatchIntent` Only**: Strictly `pkg_upgrade` (exact target EVR, host-local trusted repos, mandatory GPG/RPM/Authenticode check), `windows_kb_install` (WUA COM), `service_restart`, and `reboot_schedule`. **Banned**: arbitrary shell, `config_key_set`, caller-supplied repo URLs, **in-browser SSH/RDP/xterm terminals**, **AI terminal assistants**, and **Ansible/script mutation engines**.
2. **Dual Control & Approver-Side Signing**: `control-api` alone cannot sign prod patch intents. Require `requester ≠ approver` (2-person for emergency prod) with **hardware-backed FIDO2/WebAuthn signatures** or an **isolated HSM Signing Service**, offline Root CA, and separate TUF keys for binaries, patch intents, and feed bundles.
3. **Safe Rollout UX (`Future_update.txt` Blueprint)**:
   - **Dry-Run default** (`PatchWizard` → explicit approval to switch to Apply).
   - **"Only packages with CVEs" bulk-select guard**: greys out/skips `Awaiting vendor fix` rows.
   - **Automatic Schedule Cleanup**: cancels queued patch jobs if out-of-band package history (`dpkg`/`dnf`/QFE) + fresh scan already verified the fix.
   - **Canary → Pilot → Waves**, automatic circuit breaker, VM/cloud snapshot gate for `non_reversible` patches, **out-of-band CRL kill switch**, host-local `/etc/agent/PAUSE_PATCHING`, **60s dead-man's-switch rollback** (if network/firewall settings are ever touched later), and closed-loop post-patch delta verification (`patched` → `pending_reboot`/`pending_restart` → `verified`).
4. **Tamper-Evident Audit**: Wave 3 ships **Ed25519-signed Evidence ZIP + offline verifier** before/alongside WORM Merkle-root anchoring.

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Declarative signed `PatchIntent` + FIDO2/isolated signer (Chosen)** | Neutralizes remote-shell fleet RCE; auditor-friendly. | Higher Phase 3 engineering & key-ceremony cost. | **Selected**. |
| **Control-plane signing key + DB flag** | Easier to build. | Compromised server = instant fleet RCE. | **Rejected** for prod. |
| **Browser SSH/RDP (`guacd`/`xterm.js`) or Ansible scripts** | Flexible ad-hoc ops. | Massive privileged remote-access attack surface. | **Strictly Rejected**. |

### Consequences & Trade-offs
- **Positive**: Highest-in-class security posture while adopting best-in-class Dry-Run→Approve→Verify UX from PatchMon and Linux Guardian (clean-room, zero AGPL code copied).
- **Negative**: Cannot run arbitrary one-off sysadmin commands through HostSentry (by design).

### Security Impact
- Hard Phase 3 gate: independent pentest verifying signature enforcement, CRL kill switch, RBAC SoD, and subprocess isolation prior to production rollout.

### Rollback / Exit Strategy
- Patch Executor remains compiled off / disabled by default in read-only deployments; instant campaign freeze via circuit breaker, CRL, or host-local pause file.

### Open Questions
1. FIDO2/WebAuthn direct approver co-signatures vs isolated KMS/HSM Signing Service first for Phase 3?
2. Priority hypervisor/cloud snapshot integration (AWS EBS, Azure Disk, VMware vSphere, or LVM/ZFS)?

---

## RFC-005: MVP Infrastructure Pragmatism (PostgreSQL-First Before ClickHouse/OpenSearch/Kafka/Redis)

| Metadata | Value |
|---|---|
| **Status** | **Implemented (MVP)** — Re-evaluate triggers only at Wave 4 / 10K–50K+ scale |
| **Date** | `2026-12-22` (Original: `2026-12-20`) |
| **Authors** | Platform Architecture, CVE Engine Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
Benchmark tools split across MySQL+Redis (`Fleet`), PostgreSQL+Redis (`PatchMon`), and PostgreSQL (`Linux Guardian`). Introducing ClickHouse, OpenSearch, Redis, or Kafka before hitting real bottlenecks multiplies ops cost, breaks simple Docker Compose deployments, and complicates air-gapped packaging.

### Decision
Run Phases 1–3 on **Go control plane + PostgreSQL 16 + React 19 SPA** (`docker-compose.yml`), keeping **zero Redis/MySQL/Kafka/ClickHouse/OpenSearch dependencies** until measurable thresholds trigger extraction:

| Deferred Component | Explicit Trigger Threshold |
|---|---|
| **NATS JetStream** | Multi-node HA worker decoupling, durable fanout, or `>5K` concurrent agent streams. |
| **ClickHouse** | `inventory_item_history` / `audit_logs` queries `p95 > 2s` OR `>500M–1B` rows / `>50K` hosts. |
| **OpenSearch** | `GET /api/v1/inventory/search` (`pg_trgm`/GIN) exceeds `p95 > 1.5s` at `>25K–50K` hosts. |
| **Redis / Roaring Bitmap** | Single CVE-drop fanout exceeds `>5s p95` on indexed PostgreSQL (`>50K–100K` hosts). |
| **Kafka / Redpanda** | Sustained ingestion `>25K–50K msg/sec` or enterprise SIEM Kafka mandate. |

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Go + PostgreSQL 16 only (Chosen)** | Instant `docker compose up --build`; single backup/restore boundary (w/ verified restore status); handles 100 → 10K+ hosts cleanly. | Must enforce index hygiene & partitioning as history grows. | **Selected & Built**. |
| **Add Redis/Asynq or MySQL now** | Familiar queue/cache pattern. | Extra stateful service with zero MVP gain; weaker PostgreSQL RLS parity. | **Rejected** for Waves 1–3. |
| **Full Polyglot Stack Day 1** | Ready for 100K+ on paper. | 32–64 GB RAM floor, brittle air-gap deploys, 2–3× slower delivery. | **Rejected**. |

### Consequences & Trade-offs
- **Positive**: Leanest operational footprint, fastest Wave 1–2 delivery (RBAC, SMTP, Reports, Agentless Scanner all fit cleanly inside PostgreSQL 16).
- **Negative**: Asynchronous report generation and agentless scan queues use PostgreSQL-backed job tables (`FOR UPDATE SKIP LOCKED`) until NATS/Redis triggers fire.

### Security Impact
- Fewer stateful components minimize patch surface, secret sprawl, and cross-service TLS mistakes.

### Rollback / Exit Strategy
- Repository and worker interfaces keep the queue/store swappable behind `internal/store` without touching agents or frontend contracts.

### Open Questions
1. At what pilot fleet size should NATS JetStream be enabled by default in Helm/HA deployments (suggested: `5,000` endpoints)?

---

## RFC-006: Credential-Based (Agentless) Scanning Architecture (Nessus-Style)

| Metadata | Value |
|---|---|
| **Status** | Accepted (Planned — **Wave 2**) |
| **Date** | `2026-12-22` |
| **Authors** | Platform Architecture, Endpoint Agent Architecture, CVE Engine Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
Not every enterprise asset can run a Go endpoint agent: legacy Unix (AIX/Solaris), end-of-life OSes, restricted DMZ hosts, firewalls/load-balancers (F5, FortiGate, Palo Alto), switches, or hypervisors (ESXi). Customers want a **Nessus-style credentialed scanner** that targets IPs/CIDRs using stored credentials while reusing HostSentry's existing CVE correlation, Blast-Radius, and Reporting pipelines — without creating a privileged RCE vault.

### Decision
Build a **strictly read-only, native Go Agentless Scanner Worker** inside the control plane (or deployable as an isolated DMZ collector relay later):
1. **Encrypted Credential Vault (`scan_credentials`)**:
   - Store **SSH private keys/passwords**, **WinRM/Kerberos creds**, and optional **SNMPv3** creds encrypted via **AES-256-GCM envelope encryption** (master KEK from env/KMS — never hardcoded, never committed).
   - **Write-only API discipline**: `GET /api/v1/scanner/credentials` returns metadata only (`id`, `name`, `type`, `username`, `fingerprint`, `created_at`) — secrets are **never** returned, logged, or included in exports.
2. **Targets & Scheduling (`scan_targets`, `scan_jobs`, `scan_runs`)**:
   - Accept IPs, hostnames, and bounded CIDRs with explicit concurrency caps, timeouts, and on-demand or cron schedules.
   - **SSH host-key pinning** (TOFU with alert on key change) to prevent MITM credential theft during scans.
3. **Strictly Read-Only Command Allowlist**:
   - **Linux/Unix (SSH via `golang.org/x/crypto/ssh`)**: Fixed read-only commands only (`cat /etc/os-release`, `uname -r`, `dpkg-query` / `rpm -qa` / `apk info` / `freebsd-version`, `pkg query`, `ss -lntp`, optional read-only lockfile lookup).
   - **Windows (WinRM over HTTPS/5986)**: Fixed read-only CIM/registry queries (`ProductName`/`CurrentBuild`/`UBR`, `Uninstall` keys, `Get-HotFix`).
   - **Network Appliances (SNMPv3 / vendor banner)**: OS/firmware version string extraction (`sysDescr` / OID allowlist).
   - **Zero arbitrary user-supplied commands** in scan profiles.
4. **Unified Pipeline & Reconciliation**:
   - Output normalizes directly into `inventory_items_current` and `findings` with `source_type = agentless_ssh | agentless_winrm | agentless_snmp` and explicit confidence (`exact` for authenticated package DB reads, `inferred`/`unknown` for SNMP/banners).
   - **Precedence Rule**: If an asset also has an active **HostSentry Agent** reporting `exact` inventory, **agent records supersede agentless records** to avoid duplicate findings.

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Native Go SSH/WinRM/SNMP worker + Encrypted Vault (Chosen)** | Zero Python/Ansible runtime bloat; strict Go command allowlist; native normalization into existing `internal/cve` pipeline; low memory. | Must implement/maintain WinRM/Kerberos client carefully (start w/ NTLM/HTTPS or Basic-over-TLS + Kerberos roadmap) and appliance parsers. | **Selected**. |
| **Bundled Ansible Runner** | Large ecosystem of network/OS modules. | Heavy Python runtime, arbitrary playbook execution expands RCE blast radius, hard to audit/sandbox command allowlist. | **Rejected**. |
| **External Nessus / OpenVAS Import Only** | Offloads scan engine maintenance. | Extra commercial licensing (Nessus) or heavy GVM deployment (OpenVAS); breaks integrated single-platform scan UX. | **Optional future importer** — not primary engine. |

### Consequences & Trade-offs
- **Positive**: Covers unsupported legacy hosts & appliances immediately inside one dashboard, one CVE engine, and one Excel/CSV report.
- **Negative**: Storing credentials creates a high-value target requiring strong KEK protection, RBAC restriction (`admin`/`sec_analyst` only), dedicated least-privilege read-only scan accounts on targets, and mandatory pentesting before production rollout.

### Security Impact
- **Vault Compromise Risk**: Mitigated by AES-256-GCM envelope encryption, KMS integration path, never-return-secret APIs, zero secret logging, and recommending **least-privilege read-only accounts** (never Domain Admin / root when non-root reads suffice).
- **MITM Risk**: SSH host-key pinning & WinRM TLS verification (opt-in lab override clearly flagged).
- **SSRF / Internal Port-Scan Abuse**: Restrict target CIDRs to admin-configured allowlists and require RBAC privilege to trigger scans.

### Rollback / Exit Strategy
- Agentless scanner runs as a modular worker writing `source_type=agentless_*` rows; disabling or removing it leaves all agent-based monitoring completely untouched, and orphaned agentless assets can be filtered or deleted cleanly.

### Open Questions
1. Which network appliance vendors (e.g., Cisco, Fortinet, Palo Alto, F5, VMware ESXi) are highest priority for Wave 2 SNMP/version fingerprints?
2. Should WinRM scans support **Kerberos** in Wave 2 initial release, or start with NTLM/HTTPS?
3. Will customers deploy a dedicated **internal DMZ scanner relay** for segmented VLANs, or run directly from the central server initially?

---

## RFC-007: Authentication, User Management & Privilege-Based RBAC

| Metadata | Value |
|---|---|
| **Status** | Accepted (Planned — **Wave 1**) |
| **Date** | `2026-12-22` |
| **Authors** | Platform Architecture, Enterprise Security Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
Currently, HostSentry MVP relies on an optional `ADMIN_TOKEN` env var without multi-user login, roles, or per-host visibility scoping. Before exposing HostSentry to SOC analysts, operators, approvers, auditors, and SMTP/credential-vault secrets, **every `/api/v1/*` route must require authenticated, role-authorized access** with full audit attribution (`actor_id` = real user, not anonymous).

### Decision
1. **Password Hashing & Session Architecture**:
   - Store local credentials with **`argon2id`** (memory-hard, per-user random salt, OWASP-recommended parameters).
   - Issue opaque cryptographically random server-side sessions stored in `user_sessions` (SHA-256 hashed in DB for instant revocation) delivered via **`HttpOnly; Secure; SameSite=Lax` cookies** (CSRF token protection for state-changing routes) — or short-lived signed JWT + rotating refresh token for API clients.
   - **Rate limiting & account lockout** on `/api/v1/auth/login` + forced password change (`must_change_password`) on admin-created/reset accounts.
2. **First-Run Admin Bootstrap Wizard** *(inspired by PatchMon `FirstTimeWizard`)*:
   - When `users` table is empty on fresh install, display a guided setup flow creating the initial `admin` account (plus Server URL / `localhost` warning and first enrollment token). Zero hardcoded default passwords (`admin/admin` strictly forbidden!).
3. **6-Role Privilege-Based RBAC Matrix + Host/Group Scoping (`user_host_scopes`)**:

| Role | View Fleet / CVEs / Reports | Export Reports | Trigger Scans / Edit Findings | Manage Watchlist / Exceptions | Approve Patching (Phase 3) | Manage Users / Roles / SMTP / Vault | View Audit Logs |
|---|---|---|---|---|---|---|---|
| **`admin`** | All | ✅ | ✅ | ✅ | ✅ (SoD still enforced) | ✅ | ✅ |
| **`sec_analyst`** | Scoped | ✅ | ✅ | Request / Triage | ❌ | ❌ (read vault meta only if granted) | Read |
| **`patch_operator`** | Scoped | ✅ | Trigger `scan_now` / queue dry-run | Request | ❌ | ❌ | ❌ |
| **`patch_approver`** | Scoped | ✅ | Read | Approve exceptions | ✅ (`requester ≠ approver`) | ❌ | Read |
| **`auditor`** | All (Read-only) | ✅ | ❌ | ❌ | ❌ | ❌ | ✅ |
| **`viewer`** | Scoped (Read-only) | Optional | ❌ | ❌ | ❌ | ❌ | ❌ |

4. **Admin UI & Audit**: Full CRUD UI to create, edit, disable, reset password, delete users, assign roles & host scopes. **Every** login, failed login, logout, user/role change, and privilege-denied event writes to `audit_logs`.
5. **MFA / TOTP & SSO Roadmap**: Add schema columns (`mfa_secret_enc`, `mfa_enabled`) in Wave 1; ship **TOTP MFA** + optional **OIDC/SAML SSO** (with group→role mapping) in Wave 2–3.

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Built-in `argon2id` + PG `user_sessions` + 6-role RBAC (Chosen)** | Zero external container dependency; instant Docker Compose UX; instant session revocation; clean upgrade path to OIDC/TOTP. | We own password reset, lockout, CSRF, and cookie hardening. | **Selected** for Wave 1. |
| **Keycloak-first SSO** | Full SAML/OIDC/LDAP/MFA out of the box. | Heavy JVM container (~512 MB–1 GB RAM), complex bootstrap for self-hosted MVP/small orgs. | **Optional Wave 3+ IdP integration**. |
| **Static Shared `ADMIN_TOKEN` (Current MVP)** | Zero UI code. | No attribution, no least privilege, no revocation per user, fails SOC 2/ISO 27001. | **Replaced** by RFC-007. |
| **Stateless JWT Only (No DB Session Table)** | No DB lookup per request. | Cannot instantly revoke compromised or disabled user sessions. | **Rejected** — PG session lookup takes `<1 ms`. |

### Consequences & Trade-offs
- **Positive**: Closes the biggest enterprise readiness gap; enables Separation of Duties (`requester ≠ approver`), scoped visibility, and admin-only protection for SMTP (RFC-008) and Credential Vault (RFC-006).
- **Negative**: Existing unauthenticated API scripts/healthchecks need scoping (`GET /api/v1/health` remains public minimal status only; all other `/api/v1/*` routes enforced; `/agent/v1/*` continues using agent bearer/mTLS tokens).

### Security Impact
- Must verify zero IDOR / horizontal privilege escalation (host-scoped users cannot read or export out-of-scope assets via `GET /api/v1/assets/{id}/report` or `Global Search`).
- Prevent last-admin lockout (cannot delete/demote the sole active `admin`).
- **Secure cookie** flag configurable (`COOKIE_SECURE=false` *only* for explicit HTTP localhost lab mode, default `true` behind HTTPS).

### Rollback / Exit Strategy
- Feature-flagged rollout during migration via a one-time CLI/env recovery command (`HostSentry-server reset-admin`) for locked-out operators.

### Open Questions
1. Do you need **TOTP MFA** mandatory for `admin` accounts right in Wave 1, or is Wave 2 acceptable?
2. Should `viewer` role be permitted to download CSV/Excel reports, or restrict exports to `sec_analyst`/`auditor`/`admin`?
3. Will AD/LDAP or OIDC SSO (Entra ID / Okta / Google Workspace) be needed immediately after Wave 1?

---

## RFC-008: Admin-Privileged Email (SMTP) Alerting & Multi-Channel Routing

| Metadata | Value |
|---|---|
| **Status** | Accepted (Planned — **Wave 1**; SMTP server parameters TBD from user) |
| **Date** | `2026-12-22` |
| **Authors** | Platform Architecture, CVE Engine Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
Currently, HostSentry displays alerts live in the dashboard (`AlertsView` + SSE) but cannot notify security teams proactively when a CISA KEV drops, a server goes offline, a TLS certificate nears expiry (`<30d`), or an agentless scan completes. Enterprises expect **admin-only SMTP configuration** with encrypted credentials, safe TLS defaults, test-send verification, anti-flood controls, and audit visibility into deliveries — extending cleanly to Slack, Teams, Discord, ntfy, and generic webhooks (`Future_update.txt`).

### Decision
1. **Admin-Only Configuration (`smtp_settings`, `alert_rules`)**:
   - Strictly restricted to **`admin` role** (RFC-007) — non-admins receive `403`.
   - Configurable fields: `host`, `port` (`587` STARTTLS / `465` implicit TLS / explicit relay override), `tls_mode`, `username`, `password_enc` (**AES-256-GCM envelope-encrypted**, never returned in GET APIs), `from_address`, `from_name`, default `recipients[]`, `enabled`.
   - Includes a **"Send Test Email"** button returning exact diagnostic status without exposing stored passwords.
2. **Routing Rules & Event Triggers**:
   - Supported triggers: `critical_or_kev_finding`, `new_cve_blast_radius`, `host_down`, `tls_expiring_30d`, `compliance_failure`, `credential_scan_completed`, `agent_update_available`.
   - Per-rule recipients, severity threshold, cooldown window (e.g., 15m/1h/6h), and **immediate vs. daily digest** mode so a 35-CVE burst on `next@15.5.9` sends **1 grouped summary email**, never 35 emails.
3. **Delivery Reliability (`notification_deliveries`)**:
   - Persist every queued send in PostgreSQL; background worker claims via `FOR UPDATE SKIP LOCKED`, enforces **exponential backoff retries (e.g., 3–5 attempts)**, transitions permanent failures to `dlq`/`failed` with error summary, and exposes delivery history in Admin UI.
4. **Multi-Channel Extension (`Future_update.txt`)**:
   - Design a clean `Notifier` interface so **Slack, Microsoft Teams, Discord, ntfy, and HMAC-signed generic Webhooks** (with auto-detected URL format hint) plug directly into the same `alert_rules` + `notification_deliveries` queue.

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Direct SMTP (`net/smtp` + TLS) + PG Retry Queue (Chosen)** | Works everywhere (O365, Google Workspace, internal Exchange/Postfix, air-gapped relays); zero SaaS lock-in; reuses PG. | Needs strict header-injection sanitization & retry hygiene. | **Selected**. |
| **Vendor API Only (SendGrid / AWS SES)** | Easy bounce tracking. | Fails on-prem / air-gapped / corporate relay environments. | **Rejected** as sole path (optional adapter later). |
| **Slack / Webhook Only** | Fast developer setup. | Many enterprise SOCs & compliance mandates still require email audit trails & distribution lists. | **Complement** (add alongside SMTP). |

### Consequences & Trade-offs
- **Positive**: Actionable push alerts reach teams 24×7 without flooding inboxes; zero secrets leaked in GET responses; full delivery audit log.
- **Negative**: Requires SMTP relay credentials/parameters from the user before live sending can be verified (mailpit/mailhog can verify locally in dev Compose).

### Security Impact
- **SMTP Header Injection**: Strictly reject/strip `\r`, `\n`, and null bytes in `Subject`, `From`, `To`, `Reply-To`, and MIME headers; validate addresses via `net/mail.ParseAddress`.
- **Credential Theft**: Encrypt SMTP password at rest (AES-256-GCM); audit every config change (`smtp.updated`, `smtp.test_sent`).
- **SSRF / Internal Relay Abuse**: Admin-only config + log all host/port edits.
- **HTML Injection**: Escape all dynamic fields (`hostname`, `package_name`, `summary`) in HTML email templates via Go `html/template` (never `fmt.Sprintf`).

### Rollback / Exit Strategy
- Toggle `smtp_settings.enabled = false` to pause all outbound emails instantly without losing in-app alerts or delivery history.

### Open Questions
1. What **SMTP provider, host, port, TLS mode, auth method, sender address, and recipient lists** should be pre-documented once ready?
2. Should email bodies include direct deep-links to `AssetDrawer` / `CveDetailDrawer` (requires configuring canonical `PUBLIC_BASE_URL`)?

---

## RFC-009: Nessus-Style Report Generation (Multi-Sheet Excel `.xlsx` & CSV)

| Metadata | Value |
|---|---|
| **Status** | Accepted (Planned — **Wave 1**) |
| **Date** | `2026-12-22` |
| **Authors** | Platform Architecture, CVE Engine Architecture |
| **Reviewers** | Enterprise Security Architecture |

### Context
Security teams, management, and auditors routinely need offline **Nessus-style vulnerability reports** to share, import into remediation spreadsheets, or attach to audit tickets. Users need both a dedicated **Reports** module and **one-click Download buttons** directly inside: (1) **CVEs & Blast Radius** (`FindingsView`), (2) **a Server's CVE list** (`AssetDrawer`), and (3) **CVE Database** (`CveDatabaseView`).

### Decision
1. **Formats & Libraries**:
   - **Multi-sheet Excel (`.xlsx`)** via pure-Go **`github.com/xuri/excelize/v2`** (zero CGo, zero headless browser, tiny footprint).
   - **Streaming RFC 4180 CSV (`.csv`)** via Go stdlib `encoding/csv`.
2. **Canonical Nessus-Inspired Sheet & Column Schema**:
   - **`.xlsx` Workbook (3 sheets)**:
     1. **`Executive Summary`**: Generation metadata (timestamp, generated by, active filters, feed freshness!), KPI totals, severity breakdown, KEV count, top affected hosts, top vulnerable packages.
     2. **`Host Summary`**: One row per asset (`Hostname`, `IP`, `OS/Distro`, `Criticality`, `Internet Exposed`, `Critical/High/Medium/Low/KEV counts`, `Agent vs Agentless`, `Last Seen`).
     3. **`Detailed Findings`**: Full Nessus-style flat table (exact columns reused for `.csv`!).
   - **Canonical Finding Columns (23 fields)**:
     `Plugin/Vuln ID`, `CVE`, `CVSS`, `EPSS`, `KEV`, `Risk/Severity`, `Host/IP`, `OS/Distro`, `Protocol/Port/Path`, `Package`, `Installed Version`, `Fixed Version`, `Synopsis`, `Description`, `Impact`, `Solution/Recommendation`, `See Also/References`, `CWE`, `First Seen`, `Last Seen`, `State`, `Confidence`, `Source`.
3. **CSV & Excel Formula-Injection Neutralization (Mandatory)**:
   - Any cell whose trimmed/raw string begins with **`=`, `+`, `-`, `@`, `\t`, or `\r`** (e.g., crafted hostname/package description/advisory text) is neutralized by prefixing a single quote **`'`** before writing to CSV (and written strictly as string type, never formula, in `excelize`).
4. **Endpoints & Sync vs. Async Execution**:
   - `GET /api/v1/reports/findings?format=xlsx|csv&...` (respects active `FindingsView` filters + RBAC host scopes).
   - `GET /api/v1/assets/{id}/report?format=xlsx|csv` (1-click per-server report from `AssetDrawer`).
   - `GET /api/v1/reports/cve-database?format=xlsx|csv` (export catalog slice).
   - **Sync streaming** for `<= 25,000` rows; **async `report_jobs` queue** (stored temporarily on object disk/MinIO with expiring download token + cleanup TTL) for larger exports so HTTP timeouts never drop big enterprise reports.
   - **Every export records an `audit_logs` entry** (`report.exported` with actor, format, filters, row count).

### Alternatives Considered
| Approach | Pros | Cons | Verdict |
|---|---|---|---|
| **Go `excelize/v2` + streaming `encoding/csv` (Chosen)** | Pure Go (no CGo/Chromium); fast streaming; authentic multi-sheet Nessus-style Excel + universal CSV; formula-safe. | No pixel-perfect PDF layout directly (PDF can be added later if requested). | **Selected** for Wave 1. |
| **Headless Browser (Playwright / wkhtmltopdf) HTML→PDF** | Pretty visual PDFs. | Adds 300–500+ MB image bloat, high RAM, SSRF attack surface, unusable for pivot tables / Excel filtering. | **Rejected**. |
| **CSV Only** | Simplest code. | Lacks Executive Summary & Host Summary sheets, severity color formatting, frozen headers, and auto-filters expected by management. | **Supplemented** by `.xlsx`. |
| **External BI Tool (Grafana / PowerBI)** | Flexible dashboards. | Forces customers to deploy & wire extra tools for a single button click. | **Rejected** as primary export. |

### Consequences & Trade-offs
- **Positive**: Analysts get immediate Nessus-familiar spreadsheets with zero extra containers; formula-injection safe; fully RBAC-scoped and audited.
- **Negative**: Adds `github.com/xuri/excelize/v2` to `go.mod` (~tiny pure-Go dependency); async temp files require scheduled TTL cleanup (e.g., 24h).

### Security Impact
- **Formula Injection Defense**: Mandatory escaping on CSV and string-typing on `.xlsx` (tested via automated unit tests in Wave 1!).
- **Data Exfiltration / Scope Leak**: Reports enforce **identical RBAC host-scope filters** as the API and write an immutable audit entry capturing *who exported what and how many rows*.
- **No Sensitive Secrets**: Never include tokens, password hashes, SMTP secrets, or credential-vault values in any report.
- **Header Safety**: Sanitize `Content-Disposition` filename to prevent HTTP response splitting.

### Rollback / Exit Strategy
- Reporting is purely read-only against PostgreSQL views/queries; disabling or updating a sheet layout has zero effect on agents, ingestion, or CVE correlation.

### Open Questions
1. Should **PDF executive summary** reports (e.g., lightweight pure-Go PDF via `gofpdf`/`maroto`) be scheduled for Wave 2–3 alongside `.xlsx`/`.csv`, or are `.xlsx`/`.csv` sufficient?
2. Should scheduled recurring reports (e.g., *"Weekly Monday 08:00 Executive `.xlsx` via SMTP"*) land immediately after RFC-008 + RFC-009 in Wave 1, or in Wave 2?
3. What retention TTL should apply to stored async report files (e.g., 24h vs 7d)?

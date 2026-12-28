# HostSentry — On-Premises CVE Monitoring & Patch Management Platform

**HostSentry** is a self-hosted, enterprise-grade continuous vulnerability assessment (VA), compliance posture, and declarative patch management platform supporting **both agent-based and agentless scanning** across Linux, Windows, macOS, and FreeBSD environments.

It correlates endpoint software inventories against live threat-intelligence feeds (**CISA KEV**, **OSV.dev**, **FIRST EPSS**, and **NVD 2.0**), tracks **Open / Fixed / Removed** finding lifecycles automatically, exports **Nessus-style `.xlsx`/`.csv` reports** and **Ed25519-signed Audit Evidence ZIPs**, and orchestrates safe **Dry-Run → Approve → Canary Ring** patch campaigns.

---

## Screenshots & Console Showcase

### 1. Executive Security Posture Overview
Real-time SOC posture dashboard powered by Server-Sent Events (SSE), highlighting **Total Servers**, **Live Online Agents**, **Active CISA KEV Exploits**, **Needs Attention** alerts (stale hosts & critical KEVs), **OS Distribution**, and **Blast-Radius Alerts** when a new CVE impacts multiple hosts simultaneously.

![HostSentry Executive Security Posture Overview](docs/images/01-overview-posture.png)

### 2. Multi-OS Fleet Inventory & Finding Lifecycle Tracking
Unified endpoint table across Linux, Windows, and Alpine containers showing live WebSocket connectivity (`LIVE` / `OFFLINE`), kernel/OS build details, IP addresses, and automatic **Open / Fixed / Removed** CVE counters with 1-click **Scan Now** and host deletion.

![HostSentry Fleet Inventory](docs/images/02-fleet-inventory.png)

### 3. Endpoint Asset Drawer & Remediation Verification
Drill down into any server to inspect **Findings (`All | Open | Fixed | Removed`)**, full **Installed Packages** (OS packages, Windows KBs, app dependencies with SHA-256 & path), and **System & Network** telemetry (NICs, DNS, local TLS certificates), or export single-host **`.xlsx` / `.csv`** reports.

![HostSentry Endpoint Findings and Lifecycle](docs/images/03-asset-findings-lifecycle.jpg)

### 4. Multi-OS Agent Enrollment & Binary Distribution
Generate single-use, optionally **CIDR/IP-restricted** enrollment tokens and copy ready-to-run 1-line install/uninstall commands for **Linux, Windows (PowerShell), macOS, and FreeBSD** across both **Option A (Lite Full-Host)** and **Option B (Deep SBOM / Syft)** agent binaries with SHA-256 verification.

![HostSentry Enroll and Download Endpoint Agents](docs/images/04-enroll-download-agents.png)

---

## Agent Mode vs. Agentless Mode

| Capability | Agent-Based Mode (`cmd/agent` & `agent-deep`) | Agentless Mode (`internal/scanner`) |
|---|---|---|
| **Target Systems** | Windows, Linux, macOS, FreeBSD servers & workstations | Legacy/unsupported Linux (`ssh`), Windows (`winrm`), network appliances (`snmpv3`) |
| **Connectivity** | Outbound-only WebSocket (`/agent/v1/stream`) + HTTPS (`443` / `3000`); zero inbound ports | Control plane connects outbound to target (`22` SSH, `5986` WinRM, `161` SNMPv3) |
| **Inventory Depth** | OS packages, Windows KBs/Registry/AppX, 30+ app ecosystems (Syft + built-in fallback), services, processes, NICs, DNS, local TLS certs | Read-only allowlisted discovery (`dpkg-query`, `rpm -qa`, `apk info -v`, `/etc/os-release`, `uname`, `/var/run/reboot-required`) |
| **Security Model** | Single-use CIDR-locked enrollment tokens (`pg_enr_*`), bearer agent token (`pg_agt_*`), zero arbitrary shell | AES-256-GCM encrypted credential vault, hardcoded read-only command allowlist, SSH TOFU/pinned host keys |
| **Precedence** | **Authoritative** — exact agent telemetry supersedes agentless entries on the same host/IP | Automatically defers to an active Go agent if both exist for the same host |
| **Patch Execution** | Supports declarative `patch_packages` upgrades (`apt-get`, `dnf`, `apk`, `winget`, `brew`) | Read-only discovery only |

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Targets["Managed Infrastructure"]
        A["Agent Mode<br/>(patchguard-agent / agent-deep)"]
        B["Agentless Mode<br/>(SSH / WinRM / SNMPv3)"]
    end

    subgraph ControlPlane["HostSentry Control Plane (Go + PostgreSQL 16)"]
        GW["Agent Gateway<br/>WS /agent/v1/stream & REST"]
        SC["Read-Only Scanner<br/>AES-256-GCM Vault + Allowlist"]
        CVE["CVE Correlation Engine<br/>CISA KEV · OSV.dev · EPSS · NVD 2.0<br/>+ cpe_translations.json"]
        DB[("PostgreSQL 16<br/>Assets · Inventory · Findings<br/>Open/Fixed/Removed Lifecycle")]
        PATCH["Patch & Posture Engine<br/>Dry-Run -> Approve -> Canary"]
    end

    subgraph Outputs["Outputs & SOC Console"]
        UI["React 19 + TypeScript UI<br/>(Light/Dark, SSE Live)"]
        RPT["Nessus-Style .xlsx / .csv<br/>& Ed25519 Evidence ZIP"]
        ALT["SMTP / Slack / Teams / Webhook Alerts"]
    end

    A -->|"Outbound WS / HTTPS"| GW
    B <-->|"Read-Only Allowlisted Probe"| SC
    GW --> DB
    SC --> DB
    DB <--> CVE
    CVE --> PATCH
    DB --> UI
    DB --> RPT
    CVE --> ALT
```

---

## Prerequisites

- **[Git](https://git-scm.com/)**
- **[Docker Desktop](https://www.docker.com/products/docker-desktop/)** (Windows / macOS) or **Docker Engine + Docker Compose v2** (Linux)

> Go 1.23+ and Node.js 22+ are **not** required on your host machine unless you are building binaries outside Docker.

---

## Installation & Quick Start

### 1. Clone the Repository
```bash
git clone <YOUR_GITHUB_REPO_URL>
cd hostsentry
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env`:

```bash
# Linux / macOS
cp .env.example .env
```
```powershell
# Windows (PowerShell)
Copy-Item .env.example .env
```

Edit `.env` with your own values before starting:

| Variable | Description | Default / Example |
|---|---|---|
| `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | PostgreSQL database credentials | `patchguard` (change password for production) |
| `WEB_PORT` | Host port for the Web UI and reverse proxy | `3000` |
| `APP_SECRET_KEY` | 32-byte hex key (`openssl rand -hex 32`) for AES-256-GCM vault & SMTP encryption | *Required for credential vault* |
| `BOOTSTRAP_ADMIN_USER` / `BOOTSTRAP_ADMIN_PASSWORD` | Initial admin account created on first boot | Set strong credentials |
| `BOOTSTRAP_ADMIN_EMAIL` | Initial admin email address | `admin@hostsentry.local` |
| `BOOTSTRAP_ENROLL_TOKEN` | Bootstrap enrollment token (used by optional `demo-agent`) | `change-me-enroll-token` |
| `NVD_API_KEY` | Optional free NVD 2.0 API key for 10x faster CVE detail lookups | *(empty)* |
| `FEED_SYNC_INTERVAL` | Periodic threat-intel sync cadence | `6h` |
| `AUTH_DISABLED` | Bypass RBAC login for local open testing only (`false` in production) | `false` |

### 3. Build & Start the Platform
```bash
docker compose up -d --build
```

*(Optional)* Include the built-in Alpine demo agent:
```bash
docker compose --profile demo up -d --build
```

Open **http://localhost:3000** in your browser.

---

## CLI Usage Examples

### Mode 1: Agent-Based Scanning (`cmd/agent`)
Download the compiled binary for your OS from `http://<SERVER_IP>:3000/downloads/` (or build from `./cmd/agent` / `./agent-deep`), then enroll and run:

**Linux (`patchguard-agent-linux-amd64`):**
```bash
chmod +x ./patchguard-agent-linux-amd64
sudo ./patchguard-agent-linux-amd64 \
  --server "http://192.0.2.10:3000" \
  --enroll-token "<YOUR_ENROLL_TOKEN>" \
  --interval 5m \
  --install-service
```

**Windows PowerShell (Run as Administrator):**
```powershell
.\patchguard-agent.exe `
  --server "http://192.0.2.10:3000" `
  --enroll-token "<YOUR_ENROLL_TOKEN>" `
  --interval 5m `
  --install-service
```

**One-shot scan & custom app directories:**
```bash
./patchguard-agent-linux-amd64 --server "http://192.0.2.10:3000" --enroll-token "<TOKEN>" --scan-paths "/opt/app,/srv/api" --once
```

**Key Agent CLI Flags:**
`--server`, `--enroll-token`, `--interval` (default `5m`), `--heartbeat` (default `60s`), `--scan-paths`, `--deep-scan` (default `true`), `--max-files` (default `100000`), `--once`, `--insecure`, `--install-service`, `--uninstall-service`, `--version`.

### Mode 2: Agentless Scanning (Read-Only SSH / WinRM / SNMPv3)
Use **Discovery & Ops → Agentless Scanner** in the UI, or call the REST API:

```bash
# 1. Store an encrypted read-only SSH credential (AES-256-GCM at rest)
curl -X POST http://192.0.2.10:3000/api/v1/scanner/credentials \
  -H "Content-Type: application/json" \
  -d '{"name":"lab-ssh-ro","protocol":"ssh","username":"scanner-ro","secret":"<SSH_PASSWORD>","tofu_enabled":true}'

# 2. Create a target scope using RFC 5737 lab/documentation IPs
curl -X POST http://192.0.2.10:3000/api/v1/scanner/targets \
  -H "Content-Type: application/json" \
  -d '{"name":"dmz-linux","targets":["192.0.2.10","198.51.100.20"],"protocol":"ssh","port":22,"credential_id":"<CREDENTIAL_ID>"}'

# 3. Trigger a read-only agentless scan
curl -X POST http://192.0.2.10:3000/api/v1/scanner/targets/<TARGET_ID>/run
```

---

## Sample Scan Report Output (Synthetic Lab Data)

Below is a representative excerpt exported from `GET /api/v1/reports/findings?format=csv` using safe documentation IPs:

```csv
Plugin/Vuln ID,CVE,CVSS,EPSS,KEV,Risk/Severity,Host/IP,OS/Distro,Protocol/Port/Path,Package,Installed Version,Fixed Version,State,Confidence
CVE-2021-44228,CVE-2021-44228,10.0,0.974,true,critical,web-01 (192.0.2.10),ubuntu 22.04,/opt/app/lib/log4j-core-2.14.1.jar,log4j-core,2.14.1,2.17.1,open,agent_exact
CVE-2023-38545,CVE-2023-38545,9.8,0.891,true,critical,api-02 (198.51.100.20),debian 12,ssh:22,curl,7.88.1-10+deb12u1,7.88.1-10+deb12u4,fixed,agentless_ssh
```

---

## Running Tests & Maintenance

```bash
# Run Go unit tests via Docker (no local Go installation required)
docker run --rm -v "${PWD}:/src" -w /src golang:1.23-alpine go test -v ./...

# Stop stack (preserves PostgreSQL volume)
docker compose down

# Stop and remove database volume (clean reset)
docker compose down -v
```

---

## Authorized-Use Security Disclaimer

**HostSentry is strictly intended for authorized vulnerability assessments, defensive security monitoring, patch management, and isolated lab testing on systems you own or have explicit written permission to assess.** Unauthorized scanning, credentialed access, or remediation against third-party systems is prohibited. The authors and contributors assume no liability for misuse.

---

## License

Licensed under the [MIT License](LICENSE) — Copyright (c) 2026 Gokul Balamurugan.

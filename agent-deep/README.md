# PatchGuard Deep Agent (Option B — Syft-Powered 30+ Ecosystem SBOM Scanner)

`patchguard-agent-deep` is the **Option B** enterprise deep-discovery endpoint agent for PatchGuard. It connects to the **exact same Central Server APIs** (`/agent/v1/enroll`, `/agent/v1/heartbeat`, `/agent/v1/inventory`, `/agent/v1/stream`) and persists the **exact same `agent_state.json` schema** as Option A (`patchguard-agent`).

You can upgrade any enrolled server from Option A → Option B (or roll back) **without re-enrolling** simply by reusing the same `--state agent_state.json` file.

---

## Option A vs Option B

| Capability | Option A (`patchguard-agent` Lite) | Option B (`patchguard-agent-deep`) |
|---|---|---|
| Binary size / footprint | Tiny single static Go binary (~8–10 MB) | Tiny static Go binary + optional `syft` CLI sidecar |
| Zero-external-deps | Yes | Yes (automatically falls back to built-in scanner if `syft` is absent) |
| Native OS packages | Linux (`dpkg`/`apk`/`rpm`/Snap), Windows (Registry/Choco/etc.), macOS (Brew/Apps), FreeBSD (`pkg`) | Same native OS + Windows HotFixes (`hotfixes` scope) + services + processes |
| App dependencies / SBOM | Fast built-in Go scanner for major ecosystems | **Full 30+ ecosystems via Anchore Syft** (`sbom` scope: Java/JAR/WAR/EAR, npm/yarn/pnpm, PyPI/Poetry, Go modules, .NET/NuGet, Rust/Cargo, PHP/Composer, Ruby/Gem, CocoaPods, Dart, Elixir, Swift, binaries, licenses, CPEs, PURLs) |
| Identity & Live `Scan Now` | `agent_state.json`, outbound-only HTTPS/WS | Identical (`agent_state.json` drop-in compatible) |

---

## Quick Start

### 1. Install Syft (Optional — Recommended for Full 30+ Ecosystem Coverage)
- **Windows:** `winget install Anchore.Syft` (or place `syft.exe` right beside `patchguard-agent-deep.exe`)
- **macOS:** `brew install syft`
- **Linux / FreeBSD:**
  ```sh
  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
  ```
If `syft` is not found, `patchguard-agent-deep` automatically falls back to its built-in read-only scanner (`app_deps` scope) covering Java/JAR/WAR/EAR, npm/yarn/pnpm, Python/Poetry, Go binaries (`debug/buildinfo`), .NET `*.deps.json`, Rust `Cargo.lock`, PHP `composer.lock`, and Ruby `Gemfile.lock`.

### 2. Run on Any OS (Swap Seamlessly from Option A)
**Windows (PowerShell):**
```powershell
.\patchguard-agent-deep.exe --server http://localhost:3000 --enroll-token "<TOKEN>" --state .\agent_state.json
# Or limit scan to specific app folders:
.\patchguard-agent-deep.exe --server http://localhost:3000 --state .\agent_state.json --scan-paths "C:\inetpub,D:\apps"
```

**Linux / macOS / FreeBSD:**
```sh
./patchguard-agent-deep --server http://your-server:3000 --enroll-token "<TOKEN>" --state ./agent_state.json
```

### 3. Docker Container (Pre-Bundled with Official Anchore Syft)
```sh
docker build -f Dockerfile.deep -t patchguard-agent-deep .
docker run --rm -e PATCHGUARD_SERVER=http://host.docker.internal:3000 -e PATCHGUARD_ENROLL_TOKEN="<TOKEN>" patchguard-agent-deep
```

---

## Build Commands
```sh
go mod tidy
go test -v ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../dist/patchguard-agent-deep.exe .
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../dist/patchguard-agent-deep-linux-amd64 .
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../dist/patchguard-agent-deep-darwin-arm64 .
GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../dist/patchguard-agent-deep-freebsd-amd64 .
```

## Key CLI Flags
| Flag | Default | Purpose |
|---|---|---|
| `--server` | `http://localhost:8080` | Central PatchGuard URL (`http://` or `https://`, any port) |
| `--enroll-token` | `""` | One-time/reusable enrollment token (skip when reusing `agent_state.json`) |
| `--state` | `agent_state.json` | Identity & delta state file (100% compatible with Option A) |
| `--scan-paths` | all fixed drives / `/` | Comma-separated directories to scan (overrides full-drive default) |
| `--syft-bin` | auto-detect | Explicit path to `syft` / `syft.exe` |
| `--no-syft-fallback` | `false` | Mark `sbom` failed instead of falling back when Syft is missing |
| `--max-items` | `50000` | Upper bound on reported SBOM/dependency items |
| `--once` | `false` | Run one full deep scan and exit |
| `--insecure` | `false` | Allow self-signed TLS certs in lab environments |
| `--version` | — | Print version and detected Syft binary path |

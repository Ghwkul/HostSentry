import { useEffect, useState } from 'react'
import { Check, ChevronDown, Copy, Download, HardDrive, KeyRound, Loader2, Plus, Shield, Terminal, Trash2 } from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type { AgentBinary, EnrollmentToken } from '../types'

interface EnrollViewProps {
  tokens: EnrollmentToken[]
  onRefresh: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

type OSGuide = 'linux' | 'windows' | 'macos' | 'freebsd'
type AgentVariant = 'lite' | 'deep'

export function EnrollView({ tokens, onRefresh, onToast }: EnrollViewProps) {
  const [label, setLabel] = useState('prod-fleet')
  const [env, setEnv] = useState('production')
  const [maxUses, setMaxUses] = useState(1)
  const [ttlHours, setTtlHours] = useState(24)
  const [allowedCidrs, setAllowedCidrs] = useState('')
  const [creating, setCreating] = useState(false)
  const [osTab, setOsTab] = useState<OSGuide>('linux')
  const [variant, setVariant] = useState<AgentVariant>('lite')
  const [serverUrl, setServerUrl] = useState(() => window.location.origin)
  const [scanPaths, setScanPaths] = useState('')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [selectedToken, setSelectedToken] = useState<string | null>(null)
  const [binaries, setBinaries] = useState<AgentBinary[]>([])
  const [binLoading, setBinLoading] = useState(true)
  const [openMenuId, setOpenMenuId] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  useEffect(() => {
    setBinLoading(true)
    api
      .getAgentBinaries()
      .then((list) => setBinaries(list))
      .catch(() => setBinaries([]))
      .finally(() => setBinLoading(false))
  }, [])

  const isTokenMapped = (t: EnrollmentToken) =>
    (t.enrolled_hosts && t.enrolled_hosts.length > 0) || t.uses_count >= t.max_uses

  const maskToken = (raw: string) =>
    raw.length > 14 ? `${raw.slice(0, 11)}••••${raw.slice(-4)}` : '••••••••'

  const availableTokens = tokens.filter((t) => !isTokenMapped(t))
  const validSelectedToken =
    selectedToken && availableTokens.some((t) => t.token === selectedToken)
      ? selectedToken
      : null
  const activeToken =
    validSelectedToken || availableTokens[0]?.token || '<CREATE_NEW_TOKEN>'
  const cleanServerUrl = (serverUrl || window.location.origin).trim().replace(/\/+$/, '')
  const isLocalhostUrl = /\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(cleanServerUrl)
  const trimmedScanPaths = scanPaths.trim()
  const scanPathsFlag = trimmedScanPaths ? ` --scan-paths "${trimmedScanPaths}"` : ''

  const binName: Record<OSGuide, string> = {
    linux: variant === 'lite' ? 'patchguard-agent-linux-amd64' : 'patchguard-agent-deep-linux-amd64',
    windows: variant === 'lite' ? 'patchguard-agent.exe' : 'patchguard-agent-deep.exe',
    macos: variant === 'lite' ? 'patchguard-agent-darwin-arm64' : 'patchguard-agent-deep-darwin-arm64',
    freebsd: variant === 'lite' ? 'patchguard-agent-freebsd-amd64' : 'patchguard-agent-deep-freebsd-amd64',
  }

  const syftInstall: Record<OSGuide, string> = {
    linux: '# Optional: install Syft for 30+ ecosystem deep SBOM\ncurl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin\n\n',
    windows: '# Optional: install Syft for 30+ ecosystem deep SBOM\nwinget install Anchore.Syft\n\n',
    macos: '# Optional: install Syft for 30+ ecosystem deep SBOM\nbrew install syft\n\n',
    freebsd: '# Optional: install Syft (or let built-in fallback scanner run)\ncurl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin\n\n',
  }

  const installCommands: Record<OSGuide, string> = {
    linux:
      (variant === 'deep' ? syftInstall.linux : '') +
      `chmod +x ./${binName.linux}\n` +
      `# Enroll, save server URL, and auto-start on every boot:\n` +
      `sudo ./${binName.linux} \\\n` +
      `  --server "${cleanServerUrl}" \\\n` +
      `  --enroll-token "${activeToken}" \\\n` +
      `  --interval 5m${scanPathsFlag} \\\n` +
      `  --install-service`,
    windows:
      (variant === 'deep' ? syftInstall.windows : '') +
      `# Run PowerShell as Administrator to enroll, save server URL & auto-start on boot:\n` +
      `.\\${binName.windows} \`\n` +
      `  --server "${cleanServerUrl}" \`\n` +
      `  --enroll-token "${activeToken}" \`\n` +
      `  --interval 5m${trimmedScanPaths ? ` \`\n  --scan-paths "${trimmedScanPaths}"` : ''} \`\n` +
      `  --install-service`,
    macos:
      (variant === 'deep' ? syftInstall.macos : '') +
      `chmod +x ./${binName.macos}\n` +
      `sudo ./${binName.macos} \\\n` +
      `  --server "${cleanServerUrl}" \\\n` +
      `  --enroll-token "${activeToken}" \\\n` +
      `  --interval 5m${scanPathsFlag} \\\n` +
      `  --install-service`,
    freebsd:
      (variant === 'deep' ? syftInstall.freebsd : '') +
      `chmod +x ./${binName.freebsd}\n` +
      `sudo ./${binName.freebsd} \\\n` +
      `  --server "${cleanServerUrl}" \\\n` +
      `  --enroll-token "${activeToken}" \\\n` +
      `  --interval 5m${scanPathsFlag} \\\n` +
      `  --install-service`,
  }

  const uninstallCommands: Record<OSGuide, string> = {
    linux:
      `# Stop & remove systemd boot service\n` +
      `sudo ./${binName.linux} --uninstall-service 2>/dev/null || true\n` +
      `pkill -f "${binName.linux}" 2>/dev/null || true\n\n` +
      `# Remove binary and local state\n` +
      `sudo rm -f /usr/local/bin/${binName.linux} ./${binName.linux} ./agent_state.json\n` +
      `rm -rf /var/lib/patchguard /etc/patchguard`,
    windows:
      `# Remove auto-start Scheduled Task & stop running agent\n` +
      `.\\${binName.windows} --uninstall-service\n` +
      `Get-Process -Name "${binName.windows.replace('.exe', '')}" -ErrorAction SilentlyContinue | Stop-Process -Force\n\n` +
      `# Remove binary and local state\n` +
      `Remove-Item -Force -ErrorAction SilentlyContinue ".\\${binName.windows}", ".\\agent_state.json"\n` +
      `Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:ProgramData\\PatchGuard"`,
    macos:
      `# Stop launchd service (if installed) & running process\n` +
      `launchctl bootout system/com.patchguard.agent 2>/dev/null || true\n` +
      `pkill -f "${binName.macos}" 2>/dev/null || true\n\n` +
      `# Remove binary, plist, and local state\n` +
      `sudo rm -f /usr/local/bin/${binName.macos} ./${binName.macos} /Library/LaunchDaemons/com.patchguard.agent.plist\n` +
      `rm -rf ./agent_state.json "/Library/Application Support/PatchGuard"`,
    freebsd:
      `# Stop rc.d service (if installed) & running process\n` +
      `service patchguard_agent stop 2>/dev/null || true\n` +
      `pkill -f "${binName.freebsd}" 2>/dev/null || true\n\n` +
      `# Remove binary, rc script, and local state\n` +
      `rm -f /usr/local/bin/${binName.freebsd} ./${binName.freebsd} /usr/local/etc/rc.d/patchguard_agent\n` +
      `rm -rf ./agent_state.json /var/db/patchguard`,
  }

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreating(true)
    try {
      const cidrs = allowedCidrs
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      const created = await api.createToken({
        label: label.trim() || 'fleet-token',
        env,
        max_uses: maxUses,
        ttl_hours: ttlHours,
        allowed_cidrs: cidrs.length > 0 ? cidrs : undefined,
      })
      setSelectedToken(created.token)
      onToast('success', `Created enrollment token "${created.label}"`)
      onRefresh()
    } catch (err) {
      onToast('error', `Token creation failed: ${(err as Error).message}`)
    } finally {
      setCreating(false)
    }
  }

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      setTimeout(() => setCopiedKey(null), 2000)
    } catch {
      onToast('error', 'Clipboard copy failed — copy manually')
    }
  }

  const handleDeleteToken = async (tok: EnrollmentToken) => {
    setOpenMenuId(null)
    if (!window.confirm(`Delete enrollment token "${tok.label}"? Existing enrolled agents are unaffected, but this token cannot be used for new enrollments.`)) {
      return
    }
    setDeletingId(tok.id)
    try {
      await api.deleteToken(tok.id)
      if (selectedToken === tok.token) setSelectedToken(null)
      onToast('success', `Deleted enrollment token "${tok.label}"`)
      onRefresh()
    } catch (err) {
      onToast('error', `Failed to delete token: ${(err as Error).message}`)
    } finally {
      setDeletingId(null)
    }
  }

  const matchingBinaries = binaries.filter((b) => {
    const osMatch = osTab === 'windows' ? b.os === 'windows' : osTab === 'macos' ? b.os === 'macos' : osTab === 'freebsd' ? b.os === 'freebsd' : b.os === 'linux'
    const varMatch = b.variant === variant
    return osMatch && varMatch
  })

  const oneLineFetchCmd = (b: AgentBinary) => {
    const dlUrl = `${cleanServerUrl}${b.download_url}`
    if (b.os === 'windows') {
      return `Invoke-WebRequest -Uri "${dlUrl}" -OutFile ".\\${b.filename}"; .\\${b.filename} --server "${cleanServerUrl}" --enroll-token "${activeToken}" --interval 5m${trimmedScanPaths ? ` --scan-paths "${trimmedScanPaths}"` : ''} --install-service`
    }
    return `curl -fsSL "${dlUrl}" -o ./${b.filename} && chmod +x ./${b.filename} && sudo ./${b.filename} --server "${cleanServerUrl}" --enroll-token "${activeToken}" --interval 5m${scanPathsFlag} --install-service`
  }

  const formatSize = (bytes: number) =>
    bytes >= 1024 * 1024 ? `${(bytes / (1024 * 1024)).toFixed(1)} MB` : `${Math.round(bytes / 1024)} KB`

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Enroll &amp; Download Endpoint Agents</h2>
        <p className="text-xs text-slate-400">
          Generate enrollment tokens, download standalone agent binaries for any OS, and run 1-line auto-start install or uninstall commands.
        </p>
      </div>

      {/* Generator + Install/Uninstall Panel */}
      <div className="grid gap-6 lg:grid-cols-5">
        {/* Create Token Form */}
        <form
          onSubmit={handleCreate}
          className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <KeyRound className="h-4 w-4 text-cyan-400" />
            Generate Enrollment Token
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Label</label>
            <input
              required
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Environment</label>
            <select
              value={env}
              onChange={(e) => setEnv(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="production">production</option>
              <option value="staging">staging</option>
              <option value="dev">dev</option>
            </select>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Max Uses</label>
              <input
                type="number"
                min={1}
                value={maxUses}
                onChange={(e) => setMaxUses(parseInt(e.target.value, 10) || 1)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">TTL (hours)</label>
              <input
                type="number"
                min={1}
                value={ttlHours}
                onChange={(e) => setTtlHours(parseInt(e.target.value, 10) || 1)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Allowed CIDRs / IPs (optional)</label>
            <input
              type="text"
              value={allowedCidrs}
              onChange={(e) => setAllowedCidrs(e.target.value)}
              placeholder="e.g. 192.0.2.0/24, 198.51.100.5"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={creating}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            {creating ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Plus className="h-4 w-4" />
            )}
            Create Token
          </button>
        </form>

        {/* Variant + Server URL + OS Selector */}
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Terminal className="h-4 w-4 text-cyan-400" />
              Agent Variant &amp; Target OS
            </div>

            {/* Agent Variant Toggle */}
            <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
              <button
                type="button"
                onClick={() => setVariant('lite')}
                className={`rounded-md px-3 py-1.5 transition ${
                  variant === 'lite'
                    ? 'bg-cyan-500/20 font-semibold text-cyan-200 ring-1 ring-inset ring-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Option A: Lite Full-Host
              </button>
              <button
                type="button"
                onClick={() => setVariant('deep')}
                className={`rounded-md px-3 py-1.5 transition ${
                  variant === 'deep'
                    ? 'bg-violet-500/20 font-semibold text-violet-200 ring-1 ring-inset ring-violet-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Option B: Deep SBOM / Syft
              </button>
            </div>
          </div>

          <p className="text-xs text-slate-400">
            {variant === 'lite' ? (
              <>
                Single zero-dependency binary (<span className="font-mono text-cyan-300">patchguard-agent</span>) with OS packages, hotfixes, services, processes, and whole-drive app dependency scanning.
              </>
            ) : (
              <>
                Deep SBOM binary (<span className="font-mono text-violet-300">patchguard-agent-deep</span>) using Anchore <span className="font-mono text-slate-200">syft</span> for 30+ ecosystems (with automatic built-in fallback scanner if <span className="font-mono text-slate-200">syft</span> is not installed). Uses the same <span className="font-mono text-slate-300">agent_state.json</span> schema.
              </>
            )}
          </p>

          {/* Editable Server URL & Optional Scan Paths */}
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-400">
                Server URL
              </label>
              <input
                type="text"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                placeholder="https://patchguard.example.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              {isLocalhostUrl && (
                <p className="mt-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-200">
                  Tip: Remote VMs/servers cannot reach <span className="font-mono">localhost</span> — replace with the Central Server&apos;s LAN or public IP (e.g. <span className="font-mono">http://192.0.2.10:3000</span>).
                </p>
              )}
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-400">
                Optional --scan-paths (leave blank for full host)
              </label>
              <input
                type="text"
                value={scanPaths}
                onChange={(e) => setScanPaths(e.target.value)}
                placeholder={osTab === 'windows' ? 'C:\\Apps,D:\\Services' : '/opt,/srv/apps'}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          {/* OS Selector Tabs */}
          <div className="flex flex-wrap gap-1.5 rounded-lg border border-slate-800 bg-slate-950 p-1 text-xs">
            {(['linux', 'windows', 'macos', 'freebsd'] as OSGuide[]).map((os) => (
              <button
                key={os}
                type="button"
                onClick={() => setOsTab(os)}
                className={`flex-1 rounded-md px-3 py-1.5 text-center transition ${
                  osTab === os
                    ? 'bg-cyan-500/20 font-semibold text-cyan-200 ring-1 ring-inset ring-cyan-500/30'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {os === 'windows'
                  ? 'Windows (PowerShell)'
                  : os === 'macos'
                    ? 'macOS'
                    : os === 'freebsd'
                      ? 'FreeBSD'
                      : 'Linux'}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Side-by-Side Install & Uninstall Cards */}
      <div className="grid gap-6 lg:grid-cols-2">
        {/* Install Card */}
        <div className="rounded-xl border border-emerald-500/25 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-emerald-300">
              <Terminal className="h-4 w-4" />
              Install &amp; Enroll ({osTab === 'windows' ? 'Windows PowerShell' : osTab === 'macos' ? 'macOS' : osTab === 'freebsd' ? 'FreeBSD' : 'Linux'})
            </div>
            <button
              type="button"
              onClick={() => handleCopy('install', installCommands[osTab])}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-slate-700 hover:text-white"
            >
              {copiedKey === 'install' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy
                </>
              )}
            </button>
          </div>
          <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950 p-4">
            <pre className="overflow-x-auto whitespace-pre font-mono text-xs leading-relaxed text-emerald-200">
              {installCommands[osTab]}
            </pre>
          </div>
          <p className="mt-2.5 text-[11px] text-slate-400">
            Binary from <span className="font-mono text-slate-300">dist/{binName[osTab]}</span>. Starts outbound-only mTLS/WS stream with 60s heartbeats and never connects directly to PostgreSQL.
          </p>
        </div>

        {/* Uninstall Card */}
        <div className="rounded-xl border border-rose-500/25 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-rose-300">
              <Trash2 className="h-4 w-4" />
              Uninstall &amp; Clean Up ({osTab === 'windows' ? 'Windows PowerShell' : osTab === 'macos' ? 'macOS' : osTab === 'freebsd' ? 'FreeBSD' : 'Linux'})
            </div>
            <button
              type="button"
              onClick={() => handleCopy('uninstall', uninstallCommands[osTab])}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-slate-700 hover:text-white"
            >
              {copiedKey === 'uninstall' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy
                </>
              )}
            </button>
          </div>
          <div className="mt-3 rounded-lg border border-slate-800 bg-slate-950 p-4">
            <pre className="overflow-x-auto whitespace-pre font-mono text-xs leading-relaxed text-rose-200">
              {uninstallCommands[osTab]}
            </pre>
          </div>
          <p className="mt-2.5 text-[11px] text-slate-400">
            Cleanly stops any running agent process/service, removes the binary, and deletes <span className="font-mono text-slate-300">agent_state.json</span> and local state directories.
          </p>
        </div>
      </div>

      {/* Merged Download Agent Binaries Section */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Download className="h-4 w-4 text-cyan-400" />
              Download Endpoint Agents ({binaries.length} compiled binaries)
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              Showing binaries for <strong className="text-slate-200">{osTab}</strong> ({variant === 'deep' ? 'Option B · Deep SBOM' : 'Option A · Lite Full-Host'}), or download any platform below.
            </p>
          </div>
        </div>

        {binLoading ? (
          <div className="flex items-center gap-2 py-6 text-xs text-slate-400">
            <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
            Loading compiled agent binaries...
          </div>
        ) : binaries.length === 0 ? (
          <p className="mt-3 text-xs text-slate-500">No binaries found in dist/.</p>
        ) : (
          <div className="mt-4 space-y-4">
            {/* Highlighted Selected OS + Variant Card */}
            {matchingBinaries.map((b) => {
              const cmd = oneLineFetchCmd(b)
              return (
                <div
                  key={b.filename}
                  className="rounded-xl border border-cyan-500/30 bg-slate-950/80 p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <HardDrive className="h-4 w-4 text-cyan-400" />
                        <span className="font-mono text-sm font-bold text-white">{b.filename}</span>
                        <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                          {b.os}/{b.arch} · {formatSize(b.size_bytes)}
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-400">{b.description}</p>
                    </div>
                    <a
                      href={b.download_url}
                      download={b.filename}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Download {b.filename}
                    </a>
                  </div>

                  {b.sha256 && (
                    <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-[11px]">
                      <Shield className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      <span className="text-slate-500">SHA-256:</span>
                      <span className="truncate font-mono text-slate-300" title={b.sha256}>
                        {b.sha256}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('sha-' + b.filename, b.sha256)}
                        className="ml-auto text-slate-400 hover:text-white"
                      >
                        {copiedKey === 'sha-' + b.filename ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  )}

                  <div className="mt-2.5 rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
                    <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400">
                      <span>1-Line Remote Download, Enroll &amp; Auto-Start</span>
                      <button
                        type="button"
                        onClick={() => handleCopy('fetch-' + b.filename, cmd)}
                        className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200"
                      >
                        {copiedKey === 'fetch-' + b.filename ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" /> Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" /> Copy
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-[11px] text-cyan-200">
                      {cmd}
                    </pre>
                  </div>
                </div>
              )
            })}

            {/* Compact All-Platform Quick Downloads Grid */}
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {binaries.map((b) => (
                <a
                  key={'all-' + b.filename}
                  href={b.download_url}
                  download={b.filename}
                  className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs transition hover:border-cyan-500/40 hover:bg-slate-900"
                >
                  <div className="min-w-0">
                    <div className="truncate font-mono font-semibold text-slate-200" title={b.filename}>
                      {b.filename}
                    </div>
                    <div className="text-[10px] text-slate-500">
                      {b.os}/{b.arch} · {b.variant === 'deep' ? 'Deep SBOM' : 'Lite'} · {formatSize(b.size_bytes)}
                    </div>
                  </div>
                  <Download className="h-3.5 w-3.5 shrink-0 text-cyan-400" />
                </a>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Active Tokens Table with Actions Dropdown */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="border-b border-slate-800 px-5 py-3.5 text-sm font-semibold text-white">
          Enrollment Tokens ({tokens.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Label</th>
                <th className="px-4 py-2.5">Token</th>
                <th className="px-4 py-2.5">Mapped Servers / IPs</th>
                <th className="px-4 py-2.5">Env</th>
                <th className="px-4 py-2.5">Uses</th>
                <th className="px-4 py-2.5">Expires</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {tokens.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No enrollment tokens created yet.
                  </td>
                </tr>
              ) : (
                tokens.map((t) => {
                  const mapped = isTokenMapped(t)
                  return (
                  <tr
                    key={t.id}
                    onClick={() => {
                      if (mapped) {
                        onToast('info', `Token "${t.label}" is already mapped to a server IP and locked from reuse. Create a new token.`)
                        return
                      }
                      setSelectedToken(t.token)
                    }}
                    className={`transition ${
                      mapped
                        ? 'bg-slate-950/30 opacity-80'
                        : `cursor-pointer hover:bg-slate-800/40 ${selectedToken === t.token ? 'bg-cyan-500/5' : ''}`
                    }`}
                  >
                    <td className="px-4 py-3 font-semibold text-slate-200">{t.label}</td>
                    <td className="px-4 py-3 font-mono">
                      {mapped ? (
                        <span className="inline-flex items-center gap-2 text-slate-500" title="Locked: already bound to a server/IP (reuse blocked)">
                          {maskToken(t.token)}
                          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-amber-300">
                            Locked
                          </span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-2 text-cyan-300">
                          {t.token}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              handleCopy(t.id, t.token)
                            }}
                            className="text-slate-400 hover:text-white"
                            title="Copy unused token"
                          >
                            {copiedKey === t.id ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <Copy className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {t.enrolled_hosts && t.enrolled_hosts.length > 0 ? (
                        <div className="flex flex-wrap gap-1.5">
                          {t.enrolled_hosts.map((h) => (
                            <span
                              key={h.asset_id}
                              className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                                h.online
                                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                                  : 'border-slate-700 bg-slate-800/80 text-slate-300'
                              }`}
                              title={`${h.hostname} (${h.distro}) — ${(h.ip_addrs || []).join(', ')}`}
                            >
                              <span
                                className={`h-1.5 w-1.5 rounded-full ${
                                  h.online ? 'bg-emerald-400' : 'bg-slate-500'
                                }`}
                              />
                              <span className="font-sans font-medium">{h.hostname}</span>
                              {h.ip_addrs?.[0] && (
                                <span className="text-slate-400">{h.ip_addrs[0]}</span>
                              )}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <span className="text-[11px] text-slate-500">Unused</span>
                      )}
                    </td>
                    <td className="px-4 py-3 capitalize text-slate-300">{t.env}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {t.uses_count} / {t.max_uses}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {formatRelativeTime(t.expires_at)}
                    </td>
                    <td className="relative px-4 py-3 text-right" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        disabled={deletingId === t.id}
                        onClick={() => setOpenMenuId(openMenuId === t.id ? null : t.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:bg-slate-700 hover:text-white disabled:opacity-50"
                      >
                        {deletingId === t.id ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <>
                            Actions
                            <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                          </>
                        )}
                      </button>

                      {openMenuId === t.id && (
                        <div className="absolute right-4 top-10 z-30 w-44 rounded-lg border border-slate-700 bg-slate-900 py-1 text-left shadow-xl">
                          {!mapped && (
                            <>
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedToken(t.token)
                                  setOpenMenuId(null)
                                  onToast('info', `Selected token "${t.label}" for commands`)
                                }}
                                className="flex w-full items-center gap-2 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                              >
                                <Terminal className="h-3.5 w-3.5 text-cyan-400" />
                                Use in Commands
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  handleCopy('menu-' + t.id, t.token)
                                  setOpenMenuId(null)
                                }}
                                className="flex w-full items-center gap-2 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
                              >
                                <Copy className="h-3.5 w-3.5 text-slate-400" />
                                Copy Token
                              </button>
                              <div className="my-1 border-t border-slate-800" />
                            </>
                          )}
                          <button
                            type="button"
                            onClick={() => handleDeleteToken(t)}
                            className="flex w-full items-center gap-2 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/15"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Delete Token
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

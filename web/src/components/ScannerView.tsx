import { useCallback, useEffect, useState } from 'react'
import { KeyRound, Loader2, Play, Plus, Radar, Server, Trash2 } from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type { ScanCredential, ScanRun, ScanTarget } from '../types'

interface ScannerViewProps {
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
  onRefresh: () => void
}

export function ScannerView({ onToast, onRefresh }: ScannerViewProps) {
  const [creds, setCreds] = useState<ScanCredential[]>([])
  const [targets, setTargets] = useState<ScanTarget[]>([])
  const [runs, setRuns] = useState<ScanRun[]>([])
  const [loading, setLoading] = useState(true)

  // Credential form
  const [cName, setCName] = useState('')
  const [cProto, setCProto] = useState<'ssh' | 'winrm' | 'snmpv3'>('ssh')
  const [cUser, setCUser] = useState('')
  const [cSecret, setCSecret] = useState('')
  const [cKey, setCKey] = useState('')

  // Target form
  const [tName, setTName] = useState('')
  const [tHosts, setTHosts] = useState('')
  const [tProto, setTProto] = useState<'ssh' | 'winrm' | 'snmpv3'>('ssh')
  const [tPort, setTPort] = useState(22)
  const [tCredId, setTCredId] = useState('')
  const [runningId, setRunningId] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [c, t, r] = await Promise.all([
        api.getScanCredentials(),
        api.getScanTargets(),
        api.getScanRuns(),
      ])
      setCreds(c)
      setTargets(t)
      setRuns(r)
    } catch (err) {
      onToast('error', `Scanner load error: ${(err as Error).message}`)
    } finally {
      setLoading(false)
    }
  }, [onToast])

  useEffect(() => {
    void load()
  }, [load])

  const handleAddCred = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createScanCredential({
        name: cName,
        protocol: cProto,
        username: cUser,
        secret: cSecret || undefined,
        private_key: cKey || undefined,
        tofu_enabled: true,
      })
      onToast('success', 'Credential encrypted (AES-256-GCM) and stored in vault')
      setCName('')
      setCUser('')
      setCSecret('')
      setCKey('')
      await load()
    } catch (err) {
      onToast('error', (err as Error).message)
    }
  }

  const handleAddTarget = async (e: React.FormEvent) => {
    e.preventDefault()
    const list = tHosts
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (list.length === 0) {
      onToast('error', 'Enter at least one IP or hostname')
      return
    }
    try {
      await api.createScanTarget({
        name: tName,
        targets: list,
        protocol: tProto,
        port: Number(tPort) || 22,
        credential_id: tCredId || undefined,
      })
      onToast('success', 'Agentless scan target created')
      setTName('')
      setTHosts('')
      await load()
    } catch (err) {
      onToast('error', (err as Error).message)
    }
  }

  const handleRunTarget = async (id: string) => {
    setRunningId(id)
    try {
      await api.runScanTarget(id)
      onToast('success', 'Read-only agentless scan started')
      setTimeout(() => {
        void load()
        onRefresh()
      }, 2500)
    } catch (err) {
      onToast('error', (err as Error).message)
    } finally {
      setRunningId(null)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Credentialed Agentless Scanner</h2>
        <p className="text-xs text-slate-400">
          Nessus-style read-only SSH / WinRM / SNMPv3 discovery for legacy or unsupported servers. Encrypted vault (AES-256-GCM) + hardcoded command allowlist + agent-exact precedence.
        </p>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        {/* Credential Vault */}
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <KeyRound className="h-4 w-4 text-cyan-400" />
            Encrypted Credential Vault ({creds.length})
          </div>
          <form onSubmit={handleAddCred} className="grid gap-2.5 sm:grid-cols-2">
            <input
              type="text"
              required
              value={cName}
              onChange={(e) => setCName(e.target.value)}
              placeholder="Credential label (e.g. prod-ssh-ro)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            <select
              value={cProto}
              onChange={(e) => setCProto(e.target.value as 'ssh' | 'winrm' | 'snmpv3')}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="ssh">SSH (Read-Only)</option>
              <option value="winrm">WinRM (HTTPS)</option>
              <option value="snmpv3">SNMPv3 (authPriv)</option>
            </select>
            <input
              type="text"
              value={cUser}
              onChange={(e) => setCUser(e.target.value)}
              placeholder="Username (e.g. patchguard-ro)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="password"
              value={cSecret}
              onChange={(e) => setCSecret(e.target.value)}
              placeholder="Password / Secret (write-only)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            <textarea
              rows={2}
              value={cKey}
              onChange={(e) => setCKey(e.target.value)}
              placeholder="Optional PEM Private Key (write-only, encrypted at rest)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-[11px] text-white focus:border-cyan-500 focus:outline-none sm:col-span-2"
            />
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 sm:col-span-2"
            >
              <Plus className="h-3.5 w-3.5" />
              Store Encrypted Credential
            </button>
          </form>

          <div className="space-y-2">
            {creds.map((c) => (
              <div key={c.id} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs">
                <div>
                  <span className="font-semibold text-white">{c.name}</span>
                  <span className="ml-2 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                    {c.protocol}
                  </span>
                  <div className="text-[11px] text-slate-400">
                    user: {c.username || '—'} · {c.host_key_fp ? `pinned ${c.host_key_fp.slice(0, 18)}...` : 'TOFU pinning'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => api.deleteScanCredential(c.id).then(load)}
                  className="rounded p-1.5 text-rose-300 hover:bg-rose-500/15"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>

        {/* Scan Targets */}
        <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Server className="h-4 w-4 text-cyan-400" />
            Agentless Scan Targets ({targets.length})
          </div>
          <form onSubmit={handleAddTarget} className="grid gap-2.5 sm:grid-cols-2">
            <input
              type="text"
              required
              value={tName}
              onChange={(e) => setTName(e.target.value)}
              placeholder="Target Group Name (e.g. DMZ Appliances)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            <select
              value={tCredId}
              onChange={(e) => setTCredId(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="">Select Vault Credential...</option>
              {creds.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.protocol})
                </option>
              ))}
            </select>
            <select
              value={tProto}
              onChange={(e) => {
                const p = e.target.value as 'ssh' | 'winrm' | 'snmpv3'
                setTProto(p)
                setTPort(p === 'ssh' ? 22 : p === 'winrm' ? 5986 : 161)
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="ssh">SSH</option>
              <option value="winrm">WinRM</option>
              <option value="snmpv3">SNMPv3</option>
            </select>
            <input
              type="number"
              value={tPort}
              onChange={(e) => setTPort(Number(e.target.value))}
              placeholder="Port"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              required
              value={tHosts}
              onChange={(e) => setTHosts(e.target.value)}
              placeholder="Comma-separated IPs/Hostnames (e.g. 192.0.2.10, 198.51.100.20)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none sm:col-span-2"
            />
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 sm:col-span-2"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Scan Target
            </button>
          </form>

          <div className="space-y-2">
            {targets.map((t) => (
              <div key={t.id} className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs">
                <div>
                  <div className="font-semibold text-white">
                    {t.name}{' '}
                    <span className="ml-1 font-mono text-[10px] uppercase text-cyan-300">
                      {t.protocol}:{t.port}
                    </span>
                  </div>
                  <div className="font-mono text-[11px] text-slate-400">{(t.targets || []).join(', ')}</div>
                  <div className="text-[11px] text-slate-500">
                    Last run: {formatRelativeTime(t.last_run_at)} ({t.last_status})
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={runningId === t.id}
                    onClick={() => handleRunTarget(t.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/30 bg-cyan-500/15 px-2.5 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                  >
                    {runningId === t.id ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
                    Scan
                  </button>
                  <button
                    type="button"
                    onClick={() => api.deleteScanTarget(t.id).then(load)}
                    className="rounded p-1.5 text-rose-300 hover:bg-rose-500/15"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Runs */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
          <Radar className="h-4 w-4 text-cyan-400" />
          Recent Agentless Scan Runs
        </div>
        {loading && runs.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-400">Loading runs...</div>
        ) : runs.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-400">No agentless scan runs recorded yet.</div>
        ) : (
          <div className="space-y-2">
            {runs.map((r) => (
              <div key={r.id} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-white">{r.target_name || r.target_id}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                    {r.status} · {r.hosts_scanned} host(s) · {r.items_ingested} pkg(s) · {r.findings_matched} CVE(s)
                  </span>
                </div>
                {r.error_summary && <div className="mt-1 text-rose-300">{r.error_summary}</div>}
                {r.log_lines && r.log_lines.length > 0 && (
                  <pre className="mt-2 max-h-28 overflow-y-auto rounded bg-slate-900 p-2 font-mono text-[11px] text-slate-300">
                    {r.log_lines.join('\n')}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

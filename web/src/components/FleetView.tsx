import { useState } from 'react'
import {
  ChevronRight,
  Loader2,
  Radar,
  Search,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type { Asset } from '../types'

interface FleetViewProps {
  assets: Asset[]
  onSelectAsset: (asset: Asset) => void
  onDeleted: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

export function FleetView({ assets, onSelectAsset, onDeleted, onToast }: FleetViewProps) {
  const [query, setQuery] = useState('')
  const [scanningId, setScanningId] = useState<string | null>(null)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  const filtered = assets.filter((a) => {
    const q = query.trim().toLowerCase()
    if (!q) return true
    return (
      a.hostname.toLowerCase().includes(q) ||
      a.distro.toLowerCase().includes(q) ||
      a.os_family.toLowerCase().includes(q) ||
      (a.ip_addrs || []).some((ip) => ip.toLowerCase().includes(q)) ||
      (a.env || '').toLowerCase().includes(q)
    )
  })

  const handleScanNow = async (e: React.MouseEvent, asset: Asset) => {
    e.stopPropagation()
    setScanningId(asset.id)
    try {
      const res = await api.scanAsset(asset.id)
      onToast(
        'success',
        res.message ||
          `On-demand scan dispatched to ${asset.hostname} (${res.delivery || res.mode || (asset.online ? 'live stream' : 'queued')})`,
      )
    } catch (err) {
      onToast('error', `Scan failed for ${asset.hostname}: ${(err as Error).message}`)
    } finally {
      setScanningId(null)
    }
  }

  const handleDelete = async (e: React.MouseEvent, asset: Asset) => {
    e.stopPropagation()
    const ok = window.confirm(
      `Delete "${asset.hostname}" and all its inventory & findings from Fleet Inventory?`,
    )
    if (!ok) return
    setDeletingId(asset.id)
    try {
      await api.deleteAsset(asset.id)
      onToast('success', `Deleted endpoint ${asset.hostname}`)
      onDeleted()
    } catch (err) {
      onToast('error', `Delete failed for ${asset.hostname}: ${(err as Error).message}`)
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Fleet Inventory</h2>
          <p className="text-xs text-slate-400">
            {assets.length} enrolled endpoint{assets.length === 1 ? '' : 's'} ·{' '}
            {assets.filter((a) => a.online).length} connected via outbound control stream
          </p>
        </div>
        <div className="relative w-full sm:w-72">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter hostname, OS, IP, env..."
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3 font-medium">Status / Hostname</th>
                <th className="px-4 py-3 font-medium">OS / Distro / Kernel</th>
                <th className="px-4 py-3 font-medium">IP Address</th>
                <th className="px-4 py-3 font-medium">Env</th>
                <th className="px-4 py-3 font-medium">Last Heartbeat</th>
                <th className="px-4 py-3 font-medium">Open CVEs</th>
                <th className="px-4 py-3 text-right font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-sm text-slate-400">
                    <Server className="mx-auto mb-2 h-7 w-7 text-slate-600" />
                    No matching servers found. Enroll an endpoint or adjust your filter.
                  </td>
                </tr>
              ) : (
                filtered.map((asset) => (
                  <tr
                    key={asset.id}
                    onClick={() => onSelectAsset(asset)}
                    className="cursor-pointer transition hover:bg-slate-800/50"
                  >
                    <td className="px-4 py-3.5">
                      <div className="flex items-center gap-2.5">
                        <span
                          className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                            asset.online
                              ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.7)]'
                              : 'bg-slate-600'
                          }`}
                          title={asset.online ? 'Online' : 'Offline'}
                        />
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-white">{asset.hostname}</span>
                            <span
                              className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wide ${
                                asset.online
                                  ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-inset ring-emerald-500/40'
                                  : 'bg-slate-800 text-slate-400 ring-1 ring-inset ring-slate-700'
                              }`}
                            >
                              {asset.online ? 'LIVE' : 'OFFLINE'}
                            </span>
                          </div>
                          <div className="font-mono text-[11px] text-slate-500">
                            {asset.arch} · agent {asset.agent_version || 'dev'}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="text-slate-200">
                        {asset.distro || asset.os_family}{' '}
                        <span className="text-slate-400">{asset.distro_release}</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-500">
                        {asset.kernel_version || asset.os_build_ubr || '—'}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-xs text-slate-300">
                      {(asset.ip_addrs || []).slice(0, 2).join(', ') || '—'}
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="rounded-md border border-slate-700 bg-slate-800/80 px-2 py-0.5 text-xs capitalize text-slate-300">
                        {asset.env || 'prod'}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-xs text-slate-400">
                      {formatRelativeTime(asset.last_seen_at)}
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        {asset.open_findings !== undefined && asset.open_findings > 0 ? (
                          <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/15 px-2 py-0.5 text-xs font-semibold text-rose-300">
                            <ShieldAlert className="h-3 w-3" />
                            {asset.open_findings} open
                          </span>
                        ) : (
                          <span className="text-xs text-slate-500">
                            {asset.open_findings === 0 ? '0 open' : 'Inspect'}
                          </span>
                        )}
                        {(asset.fixed_findings ?? 0) > 0 && (
                          <span className="inline-flex items-center rounded-md border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-xs font-semibold text-emerald-300">
                            {asset.fixed_findings} fixed
                          </span>
                        )}
                        {(asset.removed_findings ?? 0) > 0 && (
                          <span className="inline-flex items-center rounded-md border border-slate-600 bg-slate-800 px-2 py-0.5 text-xs font-semibold text-slate-300">
                            {asset.removed_findings} removed
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <div className="inline-flex items-center gap-2">
                        <button
                          onClick={(e) => handleScanNow(e, asset)}
                          disabled={scanningId === asset.id}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-semibold text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-50"
                        >
                          {scanningId === asset.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Radar className="h-3.5 w-3.5" />
                          )}
                          Scan Now
                        </button>
                        <button
                          onClick={(e) => handleDelete(e, asset)}
                          disabled={deletingId === asset.id}
                          title={`Delete ${asset.hostname}`}
                          className="inline-flex items-center justify-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-50"
                        >
                          {deletingId === asset.id ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Trash2 className="h-3.5 w-3.5" />
                          )}
                        </button>
                        <ChevronRight className="h-4 w-4 text-slate-500" />
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

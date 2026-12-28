import { useMemo, useState } from 'react'
import { Database, Flame, RefreshCw, Search } from 'lucide-react'
import { api } from '../api'
import type { Advisory } from '../types'
import { SeverityBadge } from './SeverityBadge'

interface CveDatabaseViewProps {
  advisories: Advisory[]
  onSelectCve: (idOrVuln: string) => void
  onRefresh: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

export function CveDatabaseView({ advisories, onSelectCve, onRefresh, onToast }: CveDatabaseViewProps) {
  const [query, setQuery] = useState('')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [severityFilter, setSeverityFilter] = useState('all')
  const [kevOnly, setKevOnly] = useState(false)
  const [syncing, setSyncing] = useState(false)

  const sources = useMemo(() => {
    const set = new Set<string>()
    for (const a of advisories) {
      if (a.source) set.add(a.source)
    }
    return ['all', ...Array.from(set).sort()]
  }, [advisories])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return advisories.filter((a) => {
      if (sourceFilter !== 'all' && a.source !== sourceFilter) return false
      if (severityFilter !== 'all' && a.severity.toLowerCase() !== severityFilter) return false
      if (kevOnly && !a.is_kev) return false
      if (!q) return true
      return (
        a.vuln_id.toLowerCase().includes(q) ||
        a.package_name.toLowerCase().includes(q) ||
        (a.ecosystem || '').toLowerCase().includes(q) ||
        (a.distro || '').toLowerCase().includes(q) ||
        (a.summary || '').toLowerCase().includes(q)
      )
    })
  }, [advisories, query, sourceFilter, severityFilter, kevOnly])

  const handleSync = async () => {
    setSyncing(true)
    try {
      const res = await api.syncAdvisories()
      onToast(
        'success',
        `CVE DB synced: ${res.advisories_upserted ?? 0} advisories (${res.new_findings ?? 0} new findings)`,
      )
      onRefresh()
    } catch (err) {
      onToast('error', `Feed sync failed: ${(err as Error).message}`)
    } finally {
      setSyncing(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-white">
            <Database className="h-5 w-5 text-cyan-400" />
            CVE Advisory Database
          </h2>
          <p className="text-xs text-slate-400">
            {advisories.length} total advisories stored in PostgreSQL (CISA KEV, OSV.dev, EPSS, Ubuntu/RHEL/Alpine/MSRC, &amp; built-in feeds)
          </p>
        </div>
        <button
          onClick={handleSync}
          disabled={syncing}
          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
          {syncing ? 'Syncing Feeds...' : 'Sync All Feeds Now'}
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search CVE/GHSA ID, package, distro, summary..."
            className="w-full rounded-lg border border-slate-800 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <select
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value)}
          className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          {sources.map((s) => (
            <option key={s} value={s}>
              Source: {s === 'all' ? 'All Feeds' : s}
            </option>
          ))}
        </select>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="all">Severity: All</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <button
          onClick={() => setKevOnly((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium transition ${
            kevOnly
              ? 'border-rose-500/50 bg-rose-500/20 text-rose-200'
              : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
          }`}
        >
          <Flame className="h-3.5 w-3.5 text-rose-400" />
          CISA KEV Only
        </button>

        <span className="ml-auto text-xs text-slate-500">
          Showing {filtered.length} of {advisories.length}
        </span>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3 font-medium">Vuln ID</th>
                <th className="px-4 py-3 font-medium">Source Feed</th>
                <th className="px-4 py-3 font-medium">Package / Ecosystem</th>
                <th className="px-4 py-3 font-medium">Affected / Fixed</th>
                <th className="px-4 py-3 font-medium">Severity</th>
                <th className="px-4 py-3 font-medium">CVSS / EPSS</th>
                <th className="px-4 py-3 font-medium">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-slate-400">
                    No advisories match your current filters.
                  </td>
                </tr>
              ) : (
                filtered.map((adv) => (
                  <tr
                    key={adv.id}
                    onClick={() => onSelectCve(adv.id)}
                    className="cursor-pointer transition hover:bg-slate-800/50"
                  >
                    <td className="px-4 py-3 font-mono font-semibold text-white">
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation()
                            onSelectCve(adv.id)
                          }}
                          className="text-left text-cyan-300 hover:text-cyan-200 hover:underline"
                        >
                          {adv.vuln_id}
                        </button>
                        {adv.is_kev && (
                          <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-bold text-rose-300 ring-1 ring-inset ring-rose-500/40">
                            KEV
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                        {adv.source}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-semibold text-slate-100">{adv.package_name}</div>
                      <div className="text-[11px] text-slate-400">
                        {adv.ecosystem}
                        {adv.distro ? ` · ${adv.distro}${adv.distro_release ? ` ${adv.distro_release}` : ''}` : ''}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px]">
                      {adv.affected_range && (
                        <div className="text-amber-300">{adv.affected_range}</div>
                      )}
                      {adv.fixed_version && (
                        <div className="text-emerald-400">fix: {adv.fixed_version}</div>
                      )}
                      {!adv.affected_range && !adv.fixed_version && (
                        <span className="text-slate-500">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={adv.severity} />
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-300">
                      <div>CVSS {adv.cvss_score.toFixed(1)}</div>
                      <div className="text-slate-400">EPSS {(adv.epss_score * 100).toFixed(1)}%</div>
                    </td>
                    <td className="max-w-md px-4 py-3 text-slate-300">
                      <div className="line-clamp-2" title={adv.summary}>
                        {adv.summary || '—'}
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

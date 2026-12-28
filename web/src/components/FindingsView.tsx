import { useState } from 'react'
import { AlertTriangle, FileSpreadsheet, FileText, Loader2, RefreshCw, Search, ShieldCheck } from 'lucide-react'
import { api, downloadFile } from '../api'
import type { Finding, FindingState } from '../types'
import { KEVBadge, SeverityBadge } from './SeverityBadge'

interface FindingsViewProps {
  findings: Finding[]
  onSelectCve: (idOrVuln: string) => void
  onRefresh: () => void
  onOpenSimulate: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

const STATES: { value: FindingState; label: string }[] = [
  { value: 'open', label: 'Open' },
  { value: 'fixed', label: 'Fixed' },
  { value: 'removed', label: 'Removed' },
  { value: 'accepted_risk', label: 'Accepted Risk' },
  { value: 'false_positive', label: 'False Positive' },
  { value: 'verified', label: 'Verified' },
]

function stateBadgeClass(state: string): string {
  switch (state.toLowerCase()) {
    case 'open':
      return 'border-rose-500/30 bg-rose-500/15 text-rose-300'
    case 'fixed':
      return 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
    case 'removed':
      return 'border-slate-600 bg-slate-800 text-slate-300'
    case 'verified':
      return 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300'
    default:
      return 'border-amber-500/30 bg-amber-500/15 text-amber-300'
  }
}

export function FindingsView({
  findings,
  onSelectCve,
  onRefresh,
  onOpenSimulate,
  onToast,
}: FindingsViewProps) {
  const [severityFilter, setSeverityFilter] = useState('all')
  const [stateFilter, setStateFilter] = useState('all')
  const [fixFilter, setFixFilter] = useState<'all' | 'fix_ready' | 'awaiting'>('all')
  const [search, setSearch] = useState('')
  const [syncing, setSyncing] = useState(false)
  const [exporting, setExporting] = useState<string | null>(null)
  const [updatingId, setUpdatingId] = useState<string | null>(null)

  const filtered = findings.filter((f) => {
    if (severityFilter !== 'all' && f.severity.toLowerCase() !== severityFilter) return false
    if (stateFilter !== 'all' && f.state.toLowerCase() !== stateFilter) return false
    if (fixFilter === 'fix_ready' && !f.fixed_version) return false
    if (fixFilter === 'awaiting' && !!f.fixed_version) return false
    const q = search.trim().toLowerCase()
    if (!q) return true
    return (
      f.vuln_id.toLowerCase().includes(q) ||
      f.hostname.toLowerCase().includes(q) ||
      f.package_name.toLowerCase().includes(q) ||
      (f.summary || '').toLowerCase().includes(q)
    )
  })

  const handleExport = async (format: 'xlsx' | 'csv') => {
    setExporting(format)
    try {
      const sp = new URLSearchParams({ format })
      if (severityFilter !== 'all') sp.set('severity', severityFilter)
      if (stateFilter !== 'all') sp.set('state', stateFilter)
      if (search.trim()) sp.set('q', search.trim())
      await downloadFile(`/reports/findings?${sp.toString()}`, `patchguard-findings.${format}`)
      onToast('success', `Downloaded ${format.toUpperCase()} report`)
    } catch (err) {
      onToast('error', `Export failed: ${(err as Error).message}`)
    } finally {
      setExporting(null)
    }
  }

  const handleSync = async () => {
    setSyncing(true)
    try {
      const res = await api.syncAdvisories()
      onToast(
        'success',
        res.message ||
          `Feed sync complete (${res.advisories_upserted ?? res.synced ?? 0} advisories, ${res.new_findings ?? res.findings ?? 0} new findings)`,
      )
      onRefresh()
    } catch (err) {
      onToast('error', `Feed sync failed: ${(err as Error).message}`)
    } finally {
      setSyncing(false)
    }
  }

  const handleStateChange = async (finding: Finding, state: FindingState) => {
    setUpdatingId(finding.id)
    try {
      await api.updateFindingState(finding.id, state)
      onToast('success', `Updated ${finding.vuln_id} on ${finding.hostname} to ${state}`)
      onRefresh()
    } catch (err) {
      onToast('error', `Failed to update finding: ${(err as Error).message}`)
    } finally {
      setUpdatingId(null)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">CVEs &amp; Blast Radius</h2>
          <p className="text-xs text-slate-400">
            Showing {filtered.length} of {findings.length} matched vulnerability findings across your fleet
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleExport('xlsx')}
            disabled={exporting !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
          >
            {exporting === 'xlsx' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileSpreadsheet className="h-3.5 w-3.5" />}
            .xlsx
          </button>
          <button
            onClick={() => handleExport('csv')}
            disabled={exporting !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
          >
            {exporting === 'csv' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileText className="h-3.5 w-3.5" />}
            .csv
          </button>
          <button
            onClick={handleSync}
            disabled={syncing}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-200 transition hover:bg-slate-700 disabled:opacity-50"
          >
            {syncing ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            Sync Feeds
          </button>
          <button
            onClick={onOpenSimulate}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25"
          >
            <AlertTriangle className="h-3.5 w-3.5" />
            Simulate New CVE Drop
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search CVE ID, hostname, package..."
            className="w-full rounded-lg border border-slate-800 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
          {[
            { id: 'all', label: 'All' },
            { id: 'open', label: 'Open' },
            { id: 'fixed', label: 'Fixed' },
            { id: 'removed', label: 'Removed' },
          ].map((st) => (
            <button
              key={st.id}
              type="button"
              onClick={() => setStateFilter(st.id)}
              className={`rounded-md px-2.5 py-1 transition ${
                stateFilter === st.id
                  ? 'bg-cyan-500/20 font-semibold text-cyan-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {st.label}
            </button>
          ))}
        </div>
        <select
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value)}
          className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="all">All States</option>
          <option value="open">Open</option>
          <option value="fixed">Fixed</option>
          <option value="removed">Removed</option>
          <option value="accepted_risk">Accepted Risk</option>
          <option value="false_positive">False Positive</option>
          <option value="verified">Verified</option>
        </select>
        <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
          {[
            { id: 'all' as const, label: 'All' },
            { id: 'fix_ready' as const, label: 'Fix Ready' },
            { id: 'awaiting' as const, label: 'Awaiting Fix' },
          ].map((p) => (
            <button
              key={p.id}
              type="button"
              onClick={() => setFixFilter(p.id)}
              className={`rounded-md px-2.5 py-1 transition ${
                fixFilter === p.id
                  ? 'bg-cyan-500/20 font-semibold text-cyan-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3 font-medium">CVE / Severity</th>
                <th className="px-4 py-3 font-medium">Host / Package</th>
                <th className="px-4 py-3 font-medium">Installed → Fixed</th>
                <th className="px-4 py-3 font-medium">CVSS / EPSS</th>
                <th className="px-4 py-3 font-medium">Risk</th>
                <th className="px-4 py-3 text-right font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-12 text-center text-sm text-slate-400">
                    <ShieldCheck className="mx-auto mb-2 h-7 w-7 text-emerald-500/80" />
                    No findings match your current filters.
                  </td>
                </tr>
              ) : (
                filtered.map((f) => (
                  <tr key={f.id} className="transition hover:bg-slate-800/40">
                    <td className="px-4 py-3.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => onSelectCve(f.advisory_id || f.vuln_id)}
                          className="font-mono text-xs font-semibold text-cyan-300 hover:text-cyan-200 hover:underline"
                        >
                          {f.vuln_id}
                        </button>
                        <SeverityBadge severity={f.severity} />
                        {f.is_kev && <KEVBadge />}
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${stateBadgeClass(f.state)}`}
                        >
                          {f.state.replace('_', ' ')}
                        </span>
                      </div>
                      <p className="mt-1 max-w-sm truncate text-xs text-slate-400" title={f.summary}>
                        {f.summary}
                      </p>
                      {f.resolution_note && (
                        <p className="mt-1 max-w-sm text-[11px] text-emerald-300/90">
                          {f.resolution_note}
                        </p>
                      )}
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="text-xs font-semibold text-slate-100">{f.hostname}</div>
                      <div className="font-mono text-[11px] text-cyan-300">{f.package_name}</div>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-[11px]">
                      <span className="text-rose-300">{f.installed_version}</span>
                      <span className="mx-1.5 text-slate-500">→</span>
                      <span className="text-emerald-300">{f.fixed_version || 'pending'}</span>
                    </td>
                    <td className="px-4 py-3.5 font-mono text-xs text-slate-300">
                      <div>CVSS {f.cvss_score.toFixed(1)}</div>
                      <div className="text-[11px] text-slate-500">
                        EPSS {(f.epss_score * 100).toFixed(1)}%
                      </div>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="flex items-center gap-2">
                        <div className="h-1.5 w-14 overflow-hidden rounded-full bg-slate-800">
                          <div
                            className={`h-full rounded-full ${
                              f.risk_score >= 80
                                ? 'bg-rose-500'
                                : f.risk_score >= 60
                                  ? 'bg-orange-500'
                                  : f.risk_score >= 40
                                    ? 'bg-amber-400'
                                    : 'bg-sky-400'
                            }`}
                            style={{ width: `${Math.min(100, Math.max(0, f.risk_score))}%` }}
                          />
                        </div>
                        <span className="font-mono text-xs font-bold text-white">
                          {f.risk_score}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <select
                        value={f.state}
                        disabled={updatingId === f.id}
                        onChange={(e) => handleStateChange(f, e.target.value as FindingState)}
                        className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
                      >
                        {STATES.map((s) => (
                          <option key={s.value} value={s.value}>
                            {s.label}
                          </option>
                        ))}
                      </select>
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

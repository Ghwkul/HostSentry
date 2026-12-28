import { useEffect, useState } from 'react'
import { Download, FileSpreadsheet, FileText, Loader2 } from 'lucide-react'
import { api, downloadFile, formatRelativeTime } from '../api'
import type { Asset, ReportJob } from '../types'

interface ReportsViewProps {
  assets: Asset[]
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

const COLUMNS_23 = [
  'Plugin/Vuln ID',
  'CVE',
  'CVSS',
  'EPSS',
  'KEV',
  'Risk/Severity',
  'Host',
  'IP Address',
  'OS/Distro',
  'Port/Path',
  'Package',
  'Installed Version',
  'Fixed Version',
  'Synopsis',
  'Description',
  'Impact',
  'Solution/Recommendation',
  'See Also/References',
  'CWE',
  'First Seen',
  'Last Seen',
  'State',
  'Confidence/Source',
]

export function ReportsView({ assets, onToast }: ReportsViewProps) {
  const [severity, setSeverity] = useState('')
  const [kev, setKev] = useState(false)
  const [state, setState] = useState('')
  const [hostId, setHostId] = useState('')
  const [q, setQ] = useState('')
  const [downloading, setDownloading] = useState<string | null>(null)
  const [history, setHistory] = useState<ReportJob[]>([])

  const loadHistory = () => {
    api.getReportHistory().then(setHistory).catch(() => {})
  }

  useEffect(() => {
    loadHistory()
  }, [])

  const handleDownload = async (format: 'xlsx' | 'csv') => {
    setDownloading(format)
    try {
      let url = ''
      let fallback = ''
      if (hostId) {
        url = `/assets/${encodeURIComponent(hostId)}/report?format=${format}`
        fallback = `patchguard-host-report.${format}`
      } else {
        const sp = new URLSearchParams({ format })
        if (severity) sp.set('severity', severity)
        if (kev) sp.set('kev', 'true')
        if (state) sp.set('state', state)
        if (q.trim()) sp.set('q', q.trim())
        url = `/reports/findings?${sp.toString()}`
        fallback = `patchguard-findings-report.${format}`
      }
      await downloadFile(url, fallback)
      onToast('success', `Downloaded ${format.toUpperCase()} report`)
      loadHistory()
    } catch (err) {
      onToast('error', `Report export failed: ${(err as Error).message}`)
    } finally {
      setDownloading(null)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Nessus-Style Reports</h2>
        <p className="text-xs text-slate-400">
          Generate branded 3-sheet Excel workbooks (Executive Summary, Host Summary, Detailed Findings) or formula-safe RFC 4180 CSV exports
        </p>
      </div>

      {/* Builder Card */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <select
            value={hostId}
            onChange={(e) => setHostId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">All Servers (Fleet-Wide)</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname}
              </option>
            ))}
          </select>
          <select
            value={severity}
            disabled={!!hostId}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-50"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select
            value={state}
            disabled={!!hostId}
            onChange={(e) => setState(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-50"
          >
            <option value="">All States</option>
            <option value="open">Open</option>
            <option value="accepted_risk">Accepted Risk</option>
            <option value="false_positive">False Positive</option>
            <option value="verified">Verified</option>
          </select>
          <input
            value={q}
            disabled={!!hostId}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Keyword / CVE / package..."
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none disabled:opacity-50"
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={kev}
              disabled={!!hostId}
              onChange={(e) => setKev(e.target.checked)}
              className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-cyan-500"
            />
            CISA KEV actively exploited only
          </label>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => handleDownload('xlsx')}
              disabled={downloading !== null}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              {downloading === 'xlsx' ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <FileSpreadsheet className="h-4 w-4" />
              )}
              Download Excel (.xlsx — 3 sheets)
            </button>
            <button
              onClick={() => handleDownload('csv')}
              disabled={downloading !== null}
              className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
            >
              {downloading === 'csv' ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <FileText className="h-4 w-4" />
              )}
              Download CSV (formula-safe)
            </button>
          </div>
        </div>
      </div>

      {/* 23-Column Schema Preview */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
          <Download className="h-4 w-4 text-cyan-400" />
          23 Canonical Nessus-Style Columns Included
        </div>
        <div className="flex flex-wrap gap-1.5">
          {COLUMNS_23.map((col) => (
            <span
              key={col}
              className="rounded-md border border-slate-800 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-300"
            >
              {col}
            </span>
          ))}
        </div>
      </div>

      {/* Export History */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="border-b border-slate-800 px-5 py-3 text-sm font-semibold text-white">
          Recent Export History ({history.length})
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Time</th>
                <th className="px-4 py-2.5">Format</th>
                <th className="px-4 py-2.5">Scope</th>
                <th className="px-4 py-2.5">Rows</th>
                <th className="px-4 py-2.5">Exported By</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {history.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No reports exported yet.
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id}>
                    <td className="px-4 py-2.5 text-slate-400">{formatRelativeTime(h.created_at)}</td>
                    <td className="px-4 py-2.5 font-mono font-semibold uppercase text-cyan-300">
                      {h.format}
                    </td>
                    <td className="px-4 py-2.5 text-slate-200">{h.scope_label}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{h.row_count}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">{h.actor_username}</td>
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

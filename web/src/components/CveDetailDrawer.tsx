import { useEffect, useState } from 'react'
import {
  AlertTriangle,
  Calendar,
  CheckCircle2,
  Cpu,
  ExternalLink,
  Flame,
  Loader2,
  Server,
  Shield,
  Wrench,
  X,
} from 'lucide-react'
import { api } from '../api'
import type { Advisory, Finding } from '../types'
import { KEVBadge, SeverityBadge } from './SeverityBadge'

interface CveDetailDrawerProps {
  cveKey: string | null
  onClose: () => void
}

export function CveDetailDrawer({ cveKey, onClose }: CveDetailDrawerProps) {
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [advisory, setAdvisory] = useState<Advisory | null>(null)
  const [affected, setAffected] = useState<Finding[]>([])

  useEffect(() => {
    if (!cveKey) {
      setAdvisory(null)
      setAffected([])
      setError(null)
      return
    }
    let cancelled = false
    setLoading(true)
    setError(null)
    api
      .getAdvisoryDetail(cveKey)
      .then((res) => {
        if (cancelled) return
        setAdvisory(res.advisory)
        setAffected(Array.isArray(res.affected_findings) ? res.affected_findings : [])
      })
      .catch((err) => {
        if (!cancelled) setError((err as Error).message)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [cveKey])

  if (!cveKey) return null

  const formatDate = (iso?: string) => {
    if (!iso) return '—'
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-sm">
      <div className="flex h-full w-full max-w-3xl flex-col border-l border-slate-800 bg-slate-950 shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 bg-slate-900/70 px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <Shield className="h-5 w-5 text-cyan-400" />
              <h2 className="font-mono text-lg font-bold text-white">
                {advisory?.vuln_id || cveKey}
              </h2>
              {advisory && <SeverityBadge severity={advisory.severity} />}
              {advisory?.is_kev && <KEVBadge />}
              {advisory?.source && (
                <span className="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                  {advisory.source}
                </span>
              )}
            </div>
            {advisory && (
              <div className="mt-1.5 flex flex-wrap items-center gap-4 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1">
                  <Calendar className="h-3.5 w-3.5 text-slate-500" />
                  Published / Launched: <strong className="text-slate-200">{formatDate(advisory.published_at)}</strong>
                </span>
                <span>
                  Modified: <strong className="text-slate-200">{formatDate(advisory.modified_at)}</strong>
                </span>
              </div>
            )}
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto p-6 text-sm">
          {loading ? (
            <div className="flex items-center justify-center gap-2 py-20 text-slate-400">
              <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
              Fetching full CVE details, configurations &amp; fleet impact...
            </div>
          ) : error ? (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-4 text-xs text-rose-200">
              Failed to load advisory details: {error}
            </div>
          ) : advisory ? (
            <>
              {/* CVSS / EPSS / CWE Scorecard */}
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">CVSS Base Score</div>
                  <div className="mt-1 text-2xl font-bold text-white">{advisory.cvss_score.toFixed(1)}</div>
                  <div className="mt-1 break-all font-mono text-[10px] text-slate-400">
                    {advisory.cvss_vector || 'Vector: derived from feed severity'}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">EPSS Probability</div>
                  <div className="mt-1 text-2xl font-bold text-cyan-300">
                    {(advisory.epss_score * 100).toFixed(1)}%
                  </div>
                  <div className="mt-1 flex items-center gap-1 text-[11px] text-slate-400">
                    {advisory.is_kev ? (
                      <>
                        <Flame className="h-3.5 w-3.5 text-rose-400" />
                        <span className="text-rose-300">CISA KEV Active Exploit</span>
                      </>
                    ) : (
                      <span>30-day exploitation likelihood</span>
                    )}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">Weaknesses &amp; Aliases</div>
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {(advisory.cwe_ids && advisory.cwe_ids.length > 0) ? (
                      advisory.cwe_ids.map((c) => (
                        <span
                          key={c}
                          className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[11px] text-amber-200"
                        >
                          {c}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-500">No CWE mapped</span>
                    )}
                  </div>
                  {advisory.aliases && advisory.aliases.length > 0 && (
                    <div className="mt-2 flex flex-wrap gap-1">
                      {advisory.aliases.slice(0, 4).map((al) => (
                        <span key={al} className="font-mono text-[10px] text-slate-400">
                          {al}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Detailed Description */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Detailed Description
                </h3>
                <p className="mt-2 whitespace-pre-line leading-relaxed text-slate-200">
                  {advisory.description || advisory.summary || 'No detailed description available.'}
                </p>
              </section>

              {/* Impact Analysis */}
              <section className="rounded-xl border border-rose-500/20 bg-rose-500/5 p-4">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-rose-300">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Impact Analysis
                </h3>
                <p className="mt-2 leading-relaxed text-slate-200">
                  {advisory.impact || 'Impact details not specified.'}
                </p>
              </section>

              {/* Recommendations & Remediation */}
              <section className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                  <Wrench className="h-3.5 w-3.5" />
                  Recommendations &amp; Remediation
                </h3>
                <p className="mt-2 leading-relaxed text-slate-200">
                  {advisory.recommendation}
                </p>
                {advisory.fixed_version && (
                  <div className="mt-2.5 inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono text-xs text-emerald-200">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Target Fix Version: {advisory.fixed_version}
                  </div>
                )}
              </section>

              {/* Vulnerable Configurations */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Cpu className="h-3.5 w-3.5 text-cyan-400" />
                  Vulnerable Configurations &amp; Version Ranges
                </h3>
                <div className="mt-2.5 space-y-2">
                  {(advisory.affected_configs || []).map((cfg, idx) => (
                    <div
                      key={idx}
                      className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 font-mono text-[11px] text-slate-300"
                    >
                      {Object.entries(cfg).map(([k, v]) => (
                        <span key={k}>
                          <span className="text-slate-500">{k}:</span>{' '}
                          <span className="text-cyan-200">{String(v)}</span>
                        </span>
                      ))}
                    </div>
                  ))}
                </div>
              </section>

              {/* Affected Servers in Fleet */}
              <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Server className="h-3.5 w-3.5 text-cyan-400" />
                  Impacted Servers in Your Fleet ({affected.length})
                </h3>
                {affected.length === 0 ? (
                  <p className="mt-2 text-xs text-slate-400">
                    No currently enrolled servers are flagged by this CVE.
                  </p>
                ) : (
                  <div className="mt-2.5 overflow-x-auto rounded-lg border border-slate-800">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-950 text-[11px] uppercase text-slate-400">
                        <tr>
                          <th className="px-3 py-2">Host</th>
                          <th className="px-3 py-2">Package</th>
                          <th className="px-3 py-2">Installed</th>
                          <th className="px-3 py-2">Risk</th>
                          <th className="px-3 py-2">State</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800 bg-slate-950/40">
                        {affected.map((f) => (
                          <tr key={f.id}>
                            <td className="px-3 py-2 font-semibold text-white">{f.hostname}</td>
                            <td className="px-3 py-2 text-slate-300">{f.package_name}</td>
                            <td className="px-3 py-2 font-mono text-amber-300">{f.installed_version}</td>
                            <td className="px-3 py-2 font-mono text-slate-200">{f.risk_score}</td>
                            <td className="px-3 py-2 capitalize text-slate-300">{f.state}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* External References */}
              {advisory.references_urls && advisory.references_urls.length > 0 && (
                <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                    References &amp; Advisories
                  </h3>
                  <ul className="mt-2 space-y-1.5">
                    {advisory.references_urls.map((u) => (
                      <li key={u}>
                        <a
                          href={u}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1.5 break-all text-xs text-cyan-400 hover:underline"
                        >
                          <ExternalLink className="h-3 w-3 shrink-0" />
                          {u}
                        </a>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
            </>
          ) : null}
        </div>
      </div>
    </div>
  )
}

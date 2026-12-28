import { useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, Loader2, Package, Search } from 'lucide-react'
import { api } from '../api'
import type { PackageRollup } from '../types'

export function PackagesView() {
  const [packages, setPackages] = useState<PackageRollup[]>([])
  const [loading, setLoading] = useState(true)
  const [q, setQ] = useState('')
  const [cveOnly, setCveOnly] = useState(false)
  const [expanded, setExpanded] = useState<string | null>(null)

  const load = (query: string, onlyCve: boolean) => {
    setLoading(true)
    api
      .getPackages(query, onlyCve)
      .then(setPackages)
      .catch(() => setPackages([]))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    const t = setTimeout(() => load(q, cveOnly), 200)
    return () => clearTimeout(t)
  }, [q, cveOnly])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Software Rollup</h2>
          <p className="text-xs text-slate-400">
            3-level view: Package Title → Versions → Affected Hosts &amp; Fix-Readiness
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-200">
            <input
              type="checkbox"
              checked={cveOnly}
              onChange={(e) => setCveOnly(e.target.checked)}
              className="h-3.5 w-3.5 rounded border-slate-700 bg-slate-950 text-cyan-500"
            />
            Only packages with CVEs
          </label>
          <div className="relative w-64">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search package..."
              className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        {loading ? (
          <div className="flex items-center justify-center py-12 text-xs text-slate-400">
            <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
            Loading software rollups...
          </div>
        ) : packages.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-400">
            <Package className="mx-auto mb-2 h-7 w-7 text-slate-600" />
            No matching packages found.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {packages.map((pkg) => {
              const key = `${pkg.ecosystem}:${pkg.name}`
              const isOpen = expanded === key
              const badge =
                pkg.open_cves === 0
                  ? { label: 'Clean', cls: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' }
                  : pkg.fix_ready
                    ? { label: 'Fix Ready', cls: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300' }
                    : { label: 'Awaiting Vendor', cls: 'border-amber-500/30 bg-amber-500/10 text-amber-300' }

              return (
                <div key={key}>
                  <button
                    onClick={() => setExpanded(isOpen ? null : key)}
                    className="flex w-full items-center justify-between gap-4 px-5 py-3.5 text-left transition hover:bg-slate-800/40"
                  >
                    <div className="flex items-center gap-3">
                      {isOpen ? (
                        <ChevronDown className="h-4 w-4 text-slate-400" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-slate-500" />
                      )}
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-sm font-semibold text-white">
                            {pkg.name}
                          </span>
                          <span className="rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                            {pkg.ecosystem}
                          </span>
                          <span className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${badge.cls}`}>
                            {badge.label}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-4 text-xs">
                      <span className="text-slate-400">
                        {pkg.version_count} version{pkg.version_count === 1 ? '' : 's'}
                      </span>
                      <span className="text-slate-300">
                        {pkg.total_hosts} host{pkg.total_hosts === 1 ? '' : 's'}
                      </span>
                      {pkg.open_cves > 0 && (
                        <span className="rounded-md border border-rose-500/30 bg-rose-500/15 px-2 py-0.5 font-semibold text-rose-300">
                          {pkg.open_cves} CVE{pkg.open_cves === 1 ? '' : 's'}
                        </span>
                      )}
                    </div>
                  </button>
                  {isOpen && (
                    <div className="border-t border-slate-800/60 bg-slate-950/60 px-12 py-3">
                      <table className="w-full text-left text-xs">
                        <thead className="text-[10px] uppercase text-slate-500">
                          <tr>
                            <th className="py-1.5">Version</th>
                            <th className="py-1.5">Hosts</th>
                            <th className="py-1.5">Open CVEs</th>
                            <th className="py-1.5">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {(pkg.versions || []).map((v) => (
                            <tr key={v.version}>
                              <td className="py-2 font-mono text-slate-200">{v.version}</td>
                              <td className="py-2 text-slate-300">{v.host_count}</td>
                              <td className="py-2 font-mono text-rose-300">{v.open_cves}</td>
                              <td className="py-2">
                                {v.open_cves === 0 ? (
                                  <span className="text-emerald-400">Clean</span>
                                ) : v.fix_ready ? (
                                  <span className="text-cyan-300">Fix Ready</span>
                                ) : (
                                  <span className="text-amber-300">Awaiting Vendor</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}

import { useEffect, useMemo, useState } from 'react'
import { Database, Loader2, Package, Search, Server, ShieldAlert } from 'lucide-react'
import { api } from '../api'
import type { Advisory, Asset, Finding, InventorySearchHit } from '../types'
import { KEVBadge, SeverityBadge } from './SeverityBadge'

interface SearchViewProps {
  query: string
  onQueryChange: (q: string) => void
  assets: Asset[]
  findings: Finding[]
  advisories: Advisory[]
  onSelectAsset: (asset: Asset) => void
  onSelectCve: (idOrVuln: string) => void
}

type SearchSection = 'all' | 'servers' | 'inventory' | 'findings' | 'advisories'

export function SearchView({
  query,
  onQueryChange,
  assets,
  findings,
  advisories,
  onSelectAsset,
  onSelectCve,
}: SearchViewProps) {
  const [section, setSection] = useState<SearchSection>('all')
  const [scope, setScope] = useState('all')
  const [invHits, setInvHits] = useState<InventorySearchHit[]>([])
  const [invLoading, setInvLoading] = useState(false)

  useEffect(() => {
    let cancelled = false
    const timer = window.setTimeout(() => {
      setInvLoading(true)
      api
        .searchInventory(query, scope)
        .then((rows) => {
          if (!cancelled) setInvHits(rows)
        })
        .catch(() => {
          if (!cancelled) setInvHits([])
        })
        .finally(() => {
          if (!cancelled) setInvLoading(false)
        })
    }, 200)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [query, scope])

  const q = query.trim().toLowerCase()

  const matchedAssets = useMemo(() => {
    if (!q) return assets
    return assets.filter(
      (a) =>
        a.hostname.toLowerCase().includes(q) ||
        a.distro.toLowerCase().includes(q) ||
        (a.distro_release || '').toLowerCase().includes(q) ||
        (a.kernel_version || '').toLowerCase().includes(q) ||
        (a.ip_addrs || []).some((ip) => ip.toLowerCase().includes(q)),
    )
  }, [assets, q])

  const matchedFindings = useMemo(() => {
    if (!q) return findings.slice(0, 60)
    return findings
      .filter(
        (f) =>
          f.vuln_id.toLowerCase().includes(q) ||
          f.hostname.toLowerCase().includes(q) ||
          f.package_name.toLowerCase().includes(q) ||
          f.installed_version.toLowerCase().includes(q) ||
          (f.summary || '').toLowerCase().includes(q),
      )
      .slice(0, 100)
  }, [findings, q])

  const matchedAdvisories = useMemo(() => {
    if (!q) return advisories.slice(0, 60)
    return advisories
      .filter(
        (a) =>
          a.vuln_id.toLowerCase().includes(q) ||
          a.package_name.toLowerCase().includes(q) ||
          (a.ecosystem || '').toLowerCase().includes(q) ||
          (a.distro || '').toLowerCase().includes(q) ||
          (a.summary || '').toLowerCase().includes(q),
      )
      .slice(0, 100)
  }, [advisories, q])

  const assetById = useMemo(() => {
    const m: Record<string, Asset> = {}
    for (const a of assets) m[a.id] = a
    return m
  }, [assets])

  const sections: { id: SearchSection; label: string; count: number }[] = [
    {
      id: 'all',
      label: 'All Results',
      count: matchedAssets.length + invHits.length + matchedFindings.length + matchedAdvisories.length,
    },
    { id: 'servers', label: 'Servers', count: matchedAssets.length },
    { id: 'inventory', label: 'Packages & Paths', count: invHits.length },
    { id: 'findings', label: 'Vulnerabilities', count: matchedFindings.length },
    { id: 'advisories', label: 'CVE Database', count: matchedAdvisories.length },
  ]

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-lg font-semibold text-white">
            <Search className="h-5 w-5 text-cyan-400" />
            Global Search — Inventories, Packages &amp; CVE Vulnerabilities
          </h2>
          <p className="text-xs text-slate-400">
            Search across all enrolled servers, static/running packages, file paths, open findings, and the CVE database at once.
          </p>
        </div>
      </div>

      {/* Main Search Bar + Scope Filter */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/80 p-3.5">
        <div className="relative min-w-[260px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-cyan-400" />
          <input
            type="text"
            value={query}
            onChange={(e) => onQueryChange(e.target.value)}
            placeholder="Search e.g. log4j, openssl, 2.14.1, CVE-2021-44228, web-01, 192.0.2.10, /opt/app..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-sm text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <select
          value={scope}
          onChange={(e) => setScope(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
        >
          <option value="all">Inventory Scope: All</option>
          <option value="os_pkg">OS Packages</option>
          <option value="app_deps">App Deps / SBOM</option>
          <option value="hotfixes">Hotfixes / KBs</option>
          <option value="processes">Running Processes</option>
          <option value="services">Services</option>
          <option value="network">Network / TLS</option>
        </select>
      </div>

      {/* Section Pills */}
      <div className="flex flex-wrap gap-2">
        {sections.map((s) => (
          <button
            key={s.id}
            onClick={() => setSection(s.id)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              section === s.id
                ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-white'
            }`}
          >
            {s.label} <span className="ml-1 font-mono text-[11px] opacity-80">({s.count})</span>
          </button>
        ))}
      </div>

      {/* 1. Servers */}
      {(section === 'all' || section === 'servers') && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Server className="h-4 w-4 text-cyan-400" />
            Fleet Servers ({matchedAssets.length})
          </h3>
          {matchedAssets.length === 0 ? (
            <p className="text-xs text-slate-500">No matching servers.</p>
          ) : (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {matchedAssets.map((a) => (
                <button
                  key={a.id}
                  onClick={() => onSelectAsset(a)}
                  className="flex flex-col items-start rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-left transition hover:border-cyan-500/40 hover:bg-slate-900"
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <span className="font-semibold text-white">{a.hostname}</span>
                    <span
                      className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold ${
                        a.online ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-800 text-slate-400'
                      }`}
                    >
                      {a.online ? 'LIVE' : 'OFFLINE'}
                    </span>
                  </div>
                  <div className="mt-1 text-xs text-slate-400">
                    {a.distro} {a.distro_release} ({a.arch})
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-500">
                    {(a.ip_addrs || []).slice(0, 2).join(', ') || 'No IP'} · {a.open_findings ?? 0} open CVEs
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>
      )}

      {/* 2. Fleet-Wide Packages / Processes / Paths */}
      {(section === 'all' || section === 'inventory') && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
              <Package className="h-4 w-4 text-cyan-400" />
              Packages, Processes &amp; Paths Across Fleet ({invHits.length})
            </h3>
            {invLoading && <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />}
          </div>
          {invHits.length === 0 ? (
            <p className="text-xs text-slate-500">No matching packages or paths.</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Host</th>
                    <th className="px-3 py-2">Scope</th>
                    <th className="px-3 py-2">Package / Process</th>
                    <th className="px-3 py-2">Version</th>
                    <th className="px-3 py-2">Path / Location</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 bg-slate-950/40">
                  {invHits.slice(0, 100).map((it) => (
                    <tr
                      key={it.id}
                      onClick={() => {
                        const a = assetById[it.asset_id]
                        if (a) onSelectAsset(a)
                      }}
                      className="cursor-pointer hover:bg-slate-800/50"
                    >
                      <td className="px-3 py-2 font-semibold text-cyan-300">{it.hostname}</td>
                      <td className="px-3 py-2 font-mono text-[11px] text-slate-400">{it.collector_scope}</td>
                      <td className="px-3 py-2">
                        <span className="font-medium text-white">{it.name}</span>
                        <span className="ml-1.5 text-[10px] text-slate-500">{it.ecosystem}</span>
                      </td>
                      <td className="px-3 py-2 font-mono text-amber-300">{it.evr || it.version}</td>
                      <td className="max-w-xs truncate px-3 py-2 font-mono text-[11px] text-slate-400" title={it.install_path}>
                        {it.install_path || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* 3. Open CVE Findings */}
      {(section === 'all' || section === 'findings') && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <ShieldAlert className="h-4 w-4 text-rose-400" />
            CVE Findings on Fleet ({matchedFindings.length})
          </h3>
          {matchedFindings.length === 0 ? (
            <p className="text-xs text-slate-500">No matching CVE findings.</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950 text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Vuln ID</th>
                    <th className="px-3 py-2">Host</th>
                    <th className="px-3 py-2">Package</th>
                    <th className="px-3 py-2">Installed → Fixed</th>
                    <th className="px-3 py-2">Risk</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800 bg-slate-950/40">
                  {matchedFindings.map((f) => (
                    <tr key={f.id} className="hover:bg-slate-800/40">
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onSelectCve(f.advisory_id || f.vuln_id)}
                            className="font-mono font-semibold text-cyan-300 hover:underline"
                          >
                            {f.vuln_id}
                          </button>
                          <SeverityBadge severity={f.severity} />
                          {f.is_kev && <KEVBadge />}
                        </div>
                      </td>
                      <td className="px-3 py-2 font-medium text-white">{f.hostname}</td>
                      <td className="px-3 py-2 text-slate-300">{f.package_name}</td>
                      <td className="px-3 py-2 font-mono text-[11px]">
                        <span className="text-amber-300">{f.installed_version}</span>
                        {f.fixed_version && (
                          <span className="text-emerald-400"> → {f.fixed_version}</span>
                        )}
                      </td>
                      <td className="px-3 py-2 font-mono text-white">{f.risk_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* 4. CVE Advisory Database */}
      {(section === 'all' || section === 'advisories') && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
            <Database className="h-4 w-4 text-cyan-400" />
            CVE Advisory Database ({matchedAdvisories.length})
          </h3>
          {matchedAdvisories.length === 0 ? (
            <p className="text-xs text-slate-500">No matching advisories in database.</p>
          ) : (
            <div className="space-y-2">
              {matchedAdvisories.slice(0, 30).map((adv) => (
                <div
                  key={adv.id}
                  onClick={() => onSelectCve(adv.id)}
                  className="flex cursor-pointer flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2.5 text-xs hover:border-cyan-500/40"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-cyan-300">{adv.vuln_id}</span>
                    <SeverityBadge severity={adv.severity} />
                    {adv.is_kev && <KEVBadge />}
                    <span className="font-medium text-white">{adv.package_name}</span>
                    <span className="text-slate-500">({adv.source})</span>
                  </div>
                  <div className="max-w-xl truncate text-slate-400">{adv.summary}</div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  )
}

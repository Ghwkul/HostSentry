import { useEffect, useMemo, useState } from 'react'
import {
  AlertTriangle,
  FileSpreadsheet,
  FileText,
  Globe,
  Loader2,
  Lock,
  Network,
  Package,
  Radar,
  Search,
  Server,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react'
import { api, downloadFile, formatRelativeTime } from '../api'
import type { Asset, Finding, InventoryItem } from '../types'
import { KEVBadge, SeverityBadge } from './SeverityBadge'

interface AssetDrawerProps {
  asset: Asset | null
  onClose: () => void
  onSelectCve: (idOrVuln: string) => void
  onDeleted: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

type DrawerTab = 'findings' | 'packages' | 'network'
type ScopeFilter = 'all' | 'os_pkg' | 'hotfixes' | 'app_deps' | 'services' | 'processes'

function getMetaString(item: InventoryItem, key: string): string {
  const v = item.metadata?.[key]
  if (v === undefined || v === null) return ''
  return String(v)
}

function getMetaArray(item: InventoryItem, key: string): string[] {
  const v = item.metadata?.[key]
  if (!Array.isArray(v)) return []
  return v.map((x) => String(x)).filter(Boolean)
}

function getMetaBool(item: InventoryItem, key: string): boolean {
  const v = item.metadata?.[key]
  return v === true || v === 'true'
}

function getMetaNumber(item: InventoryItem, key: string): number | null {
  const v = item.metadata?.[key]
  if (typeof v === 'number' && !Number.isNaN(v)) return v
  if (typeof v === 'string' && v.trim() !== '' && !Number.isNaN(Number(v))) return Number(v)
  return null
}

function matchesScope(item: InventoryItem, scope: ScopeFilter): boolean {
  if (scope === 'all') return true
  const s = (item.collector_scope || '').toLowerCase()
  if (scope === 'app_deps') return s === 'app_deps' || s === 'sbom'
  return s === scope
}

export function AssetDrawer({ asset, onClose, onSelectCve, onDeleted, onToast }: AssetDrawerProps) {
  const [tab, setTab] = useState<DrawerTab>('findings')
  const [scope, setScope] = useState<ScopeFilter>('all')
  const [loading, setLoading] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [exporting, setExporting] = useState<string | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [items, setItems] = useState<InventoryItem[]>([])
  const [pkgSearch, setPkgSearch] = useState('')
  const [findingSearch, setFindingSearch] = useState('')
  const [findingStateFilter, setFindingStateFilter] = useState<'all' | 'open' | 'fixed' | 'removed'>('all')

  useEffect(() => {
    if (!asset) return
    let cancelled = false
    setLoading(true)
    setScope('all')
    setPkgSearch('')
    setFindingSearch('')
    setFindingStateFilter('all')
    Promise.all([
      api.getAssetFindings(asset.id).catch(() => []),
      api.getAssetInventory(asset.id).catch(() => []),
    ])
      .then(([f, inv]) => {
        if (cancelled) return
        setFindings(f)
        setItems(inv)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [asset])

  // Split out collector_scope === 'network' so Installed Packages stays clutter-free
  const networkItems = useMemo(
    () => items.filter((it) => (it.collector_scope || '').toLowerCase() === 'network'),
    [items],
  )
  const packageItems = useMemo(
    () => items.filter((it) => (it.collector_scope || '').toLowerCase() !== 'network'),
    [items],
  )

  const systemInfoItem = useMemo(
    () => networkItems.find((it) => it.item_type === 'system_info') ?? null,
    [networkItems],
  )
  const nicItems = useMemo(
    () => networkItems.filter((it) => it.item_type === 'network_interface'),
    [networkItems],
  )
  const dnsItem = useMemo(
    () => networkItems.find((it) => it.item_type === 'dns') ?? null,
    [networkItems],
  )
  const tlsItems = useMemo(
    () => networkItems.filter((it) => it.item_type === 'tls_cert'),
    [networkItems],
  )

  const scopeCounts = useMemo(() => {
    const counts: Record<ScopeFilter, number> = {
      all: packageItems.length,
      os_pkg: 0,
      hotfixes: 0,
      app_deps: 0,
      services: 0,
      processes: 0,
    }
    for (const item of packageItems) {
      const s = (item.collector_scope || '').toLowerCase()
      if (s === 'os_pkg') counts.os_pkg++
      else if (s === 'hotfixes') counts.hotfixes++
      else if (s === 'app_deps' || s === 'sbom') counts.app_deps++
      else if (s === 'services') counts.services++
      else if (s === 'processes') counts.processes++
    }
    return counts
  }, [packageItems])

  const filteredItems = useMemo(() => {
    const q = pkgSearch.trim().toLowerCase()
    return packageItems.filter((item) => {
      if (!matchesScope(item, scope)) return false
      if (!q) return true
      const cmdline = getMetaString(item, 'cmdline').toLowerCase()
      return (
        item.name.toLowerCase().includes(q) ||
        (item.version || '').toLowerCase().includes(q) ||
        (item.evr || '').toLowerCase().includes(q) ||
        (item.ecosystem || '').toLowerCase().includes(q) ||
        (item.install_path || '').toLowerCase().includes(q) ||
        cmdline.includes(q)
      )
    })
  }, [packageItems, scope, pkgSearch])

  const findingStateCounts = useMemo(() => {
    const counts = { all: findings.length, open: 0, fixed: 0, removed: 0 }
    for (const f of findings) {
      const s = f.state.toLowerCase()
      if (s === 'open') counts.open++
      else if (s === 'fixed') counts.fixed++
      else if (s === 'removed') counts.removed++
    }
    return counts
  }, [findings])

  const filteredFindings = useMemo(() => {
    const q = findingSearch.trim().toLowerCase()
    return findings.filter((f) => {
      if (findingStateFilter !== 'all' && f.state.toLowerCase() !== findingStateFilter) return false
      if (!q) return true
      return (
        f.vuln_id.toLowerCase().includes(q) ||
        f.package_name.toLowerCase().includes(q) ||
        f.installed_version.toLowerCase().includes(q) ||
        (f.summary || '').toLowerCase().includes(q) ||
        (f.resolution_note || '').toLowerCase().includes(q)
      )
    })
  }, [findings, findingSearch, findingStateFilter])

  if (!asset) return null

  const scopeTabs: { id: ScopeFilter; label: string; count: number }[] = [
    { id: 'all', label: 'All', count: scopeCounts.all },
    { id: 'os_pkg', label: 'OS Packages', count: scopeCounts.os_pkg },
    { id: 'hotfixes', label: 'Hotfixes/KBs', count: scopeCounts.hotfixes },
    { id: 'app_deps', label: 'App Deps / SBOM', count: scopeCounts.app_deps },
    { id: 'services', label: 'Services', count: scopeCounts.services },
    { id: 'processes', label: 'Processes', count: scopeCounts.processes },
  ]

  const handleScan = async () => {
    setScanning(true)
    try {
      const res = await api.scanAsset(asset.id)
      onToast(
        'success',
        res.message || `On-demand scan dispatched to ${asset.hostname}`,
      )
    } catch (err) {
      onToast('error', `Scan failed: ${(err as Error).message}`)
    } finally {
      setScanning(false)
    }
  }

  const handleExport = async (format: 'xlsx' | 'csv') => {
    setExporting(format)
    try {
      await downloadFile(
        `/assets/${encodeURIComponent(asset.id)}/report?format=${format}`,
        `patchguard-${asset.hostname}.${format}`,
      )
      onToast('success', `Downloaded ${asset.hostname} report (.${format})`)
    } catch (err) {
      onToast('error', `Export failed: ${(err as Error).message}`)
    } finally {
      setExporting(null)
    }
  }

  const handleDelete = async () => {
    const ok = window.confirm(
      `Delete "${asset.hostname}" and all its inventory & findings from Fleet Inventory?`,
    )
    if (!ok) return
    setDeleting(true)
    try {
      await api.deleteAsset(asset.id)
      onToast('success', `Deleted endpoint ${asset.hostname}`)
      onClose()
      onDeleted()
    } catch (err) {
      onToast('error', `Delete failed: ${(err as Error).message}`)
    } finally {
      setDeleting(false)
    }
  }

  const cpuCores = systemInfoItem ? getMetaString(systemInfoItem, 'cpu_count') || getMetaString(systemInfoItem, 'cpus') : ''
  const dnsServers = dnsItem ? getMetaArray(dnsItem, 'dns_servers') : []
  const searchDomains = dnsItem ? getMetaArray(dnsItem, 'search_domains') : []
  const defaultGateway = dnsItem ? getMetaString(dnsItem, 'default_gateway') : ''

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-slate-950/70 backdrop-blur-sm" onClick={onClose} />
      <aside className="relative z-10 flex h-full w-full max-w-4xl flex-col border-l border-slate-800 bg-slate-900 shadow-2xl">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-slate-800 px-6 py-4">
          <div>
            <div className="flex items-center gap-2.5">
              <span
                className={`h-2.5 w-2.5 rounded-full ${
                  asset.online ? 'bg-emerald-400' : 'bg-slate-600'
                }`}
              />
              <h2 className="text-lg font-semibold text-white">{asset.hostname}</h2>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              {asset.distro} {asset.distro_release} · {asset.arch} · Kernel{' '}
              <span className="font-mono text-slate-300">{asset.kernel_version || '—'}</span> ·
              Last seen {formatRelativeTime(asset.last_seen_at)}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => handleExport('xlsx')}
              disabled={exporting !== null}
              title="Download server Excel report"
              className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
            >
              {exporting === 'xlsx' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileSpreadsheet className="h-3.5 w-3.5" />}
              .xlsx
            </button>
            <button
              onClick={() => handleExport('csv')}
              disabled={exporting !== null}
              title="Download server CSV report"
              className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
            >
              {exporting === 'csv' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileText className="h-3.5 w-3.5" />}
              .csv
            </button>
            <button
              onClick={handleScan}
              disabled={scanning}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
            >
              {scanning ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              Scan Now
            </button>
            <button
              onClick={handleDelete}
              disabled={deleting}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25 disabled:opacity-50"
            >
              {deleting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Trash2 className="h-3.5 w-3.5" />
              )}
              Delete
            </button>
            <button
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        {/* Top-Level Tabs */}
        <div className="flex border-b border-slate-800 px-6">
          <button
            onClick={() => setTab('findings')}
            className={`flex items-center gap-2 border-b-2 px-4 py-3 text-xs font-semibold uppercase tracking-wider transition ${
              tab === 'findings'
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            Findings ({findings.length})
          </button>
          <button
            onClick={() => setTab('packages')}
            className={`flex items-center gap-2 border-b-2 px-4 py-3 text-xs font-semibold uppercase tracking-wider transition ${
              tab === 'packages'
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Package className="h-3.5 w-3.5" />
            Installed Packages ({packageItems.length})
          </button>
          <button
            onClick={() => setTab('network')}
            className={`flex items-center gap-2 border-b-2 px-4 py-3 text-xs font-semibold uppercase tracking-wider transition ${
              tab === 'network'
                ? 'border-cyan-400 text-cyan-300'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            <Network className="h-3.5 w-3.5" />
            System &amp; Network ({networkItems.length})
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-6">
          {loading ? (
            <div className="flex items-center justify-center py-16 text-sm text-slate-400">
              <Loader2 className="mr-2 h-5 w-5 animate-spin text-cyan-400" />
              Loading host telemetry...
            </div>
          ) : tab === 'findings' ? (
            findings.length === 0 ? (
              <div className="py-12 text-center text-sm text-slate-400">
                No vulnerability findings recorded for this endpoint.
              </div>
            ) : (
              <div className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative min-w-[200px] flex-1">
                    <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
                    <input
                      type="text"
                      value={findingSearch}
                      onChange={(e) => setFindingSearch(e.target.value)}
                      placeholder="Search CVEs, package name, version, summary..."
                      className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                  </div>
                  <div className="flex rounded-lg border border-slate-800 bg-slate-950 p-0.5 text-xs">
                    {[
                      { id: 'all' as const, label: `All (${findingStateCounts.all})` },
                      { id: 'open' as const, label: `Open (${findingStateCounts.open})` },
                      { id: 'fixed' as const, label: `Fixed (${findingStateCounts.fixed})` },
                      { id: 'removed' as const, label: `Removed (${findingStateCounts.removed})` },
                    ].map((st) => (
                      <button
                        key={st.id}
                        type="button"
                        onClick={() => setFindingStateFilter(st.id)}
                        className={`rounded-md px-2.5 py-1 transition ${
                          findingStateFilter === st.id
                            ? 'bg-cyan-500/20 font-semibold text-cyan-200'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {st.label}
                      </button>
                    ))}
                  </div>
                </div>
                {filteredFindings.length === 0 ? (
                  <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-center text-xs text-slate-400">
                    No findings match "{findingSearch}".
                  </div>
                ) : (
                  filteredFindings.map((f) => (
                  <div
                    key={f.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        {f.is_kev && <KEVBadge />}
                        <button
                          type="button"
                          onClick={() => onSelectCve(f.advisory_id || f.vuln_id)}
                          className="font-mono text-sm font-semibold text-cyan-300 hover:text-cyan-200 hover:underline"
                        >
                          {f.vuln_id}
                        </button>
                      </div>
                      <span className="text-xs font-medium text-slate-300">
                        Risk {f.risk_score}/100
                      </span>
                    </div>
                    <p className="mt-2 text-xs text-slate-300">{f.summary}</p>
                    <div className="mt-3 flex flex-wrap gap-x-5 gap-y-1 font-mono text-[11px] text-slate-400">
                      <span>
                        pkg: <span className="text-slate-200">{f.package_name}</span>
                      </span>
                      <span>
                        installed: <span className="text-rose-300">{f.installed_version}</span>
                      </span>
                      <span>
                        fixed: <span className="text-emerald-300">{f.fixed_version || 'n/a'}</span>
                      </span>
                      <span>
                        state:{' '}
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                            f.state.toLowerCase() === 'fixed'
                              ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
                              : f.state.toLowerCase() === 'removed'
                                ? 'border-slate-600 bg-slate-800 text-slate-300'
                                : f.state.toLowerCase() === 'open'
                                  ? 'border-rose-500/30 bg-rose-500/15 text-rose-300'
                                  : 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300'
                          }`}
                        >
                          {f.state.replace('_', ' ')}
                        </span>
                      </span>
                    </div>
                    {f.resolution_note && (
                      <div className="mt-2 rounded-md border border-slate-800 bg-slate-900/80 px-2.5 py-1.5 text-[11px] text-emerald-300">
                        {f.resolution_note}
                      </div>
                    )}
                  </div>
                  ))
                )}
              </div>
            )
          ) : tab === 'packages' ? (
            <div className="space-y-4">
              {/* Scope Filter Tabs */}
              <div className="flex flex-wrap gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-1.5">
                {scopeTabs.map((st) => {
                  const active = scope === st.id
                  return (
                    <button
                      key={st.id}
                      onClick={() => setScope(st.id)}
                      className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition ${
                        active
                          ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-inset ring-cyan-500/40'
                          : 'text-slate-400 hover:bg-slate-800/80 hover:text-slate-200'
                      }`}
                    >
                      <span>{st.label}</span>
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                          active ? 'bg-cyan-500/30 text-cyan-100' : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {st.count}
                      </span>
                    </button>
                  )
                })}
              </div>

              {/* Search Input */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="relative min-w-[240px] flex-1">
                  <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
                  <input
                    type="text"
                    value={pkgSearch}
                    onChange={(e) => setPkgSearch(e.target.value)}
                    placeholder="Search name, version, ecosystem, path, or cmdline..."
                    className="w-full rounded-lg border border-slate-800 bg-slate-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                  />
                </div>
                <span className="text-[11px] text-slate-500">
                  Showing {Math.min(filteredItems.length, 300)} of {filteredItems.length} items
                </span>
              </div>

              {/* Rich Inventory Table */}
              <div className="overflow-x-auto rounded-lg border border-slate-800">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-3 py-2.5 font-medium">Name / Ecosystem</th>
                      <th className="px-3 py-2.5 font-medium">Version / Status</th>
                      <th className="px-3 py-2.5 font-medium">Path / Location</th>
                      <th className="px-3 py-2.5 font-medium">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {filteredItems.slice(0, 300).map((item) => {
                      const conf = (item.confidence || '').toLowerCase()
                      const cmdline = getMetaString(item, 'cmdline')
                      const pid = getMetaString(item, 'pid')
                      const state = getMetaString(item, 'state') || getMetaString(item, 'status')
                      const port = getMetaString(item, 'port') || getMetaString(item, 'listen_port')
                      const isRuntime =
                        item.collector_scope === 'processes' || item.collector_scope === 'services'

                      return (
                        <tr key={item.id || item.item_key} className="align-top hover:bg-slate-800/30">
                          <td className="px-3 py-2.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono font-semibold text-slate-100">
                                {item.name}
                              </span>
                              {item.ecosystem && (
                                <span className="rounded border border-slate-700 bg-slate-800/80 px-1.5 py-0.5 text-[10px] font-medium text-slate-300">
                                  {item.ecosystem}
                                </span>
                              )}
                              {conf && (
                                <span
                                  className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                                    conf === 'exact'
                                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                      : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                                  }`}
                                >
                                  {conf}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-[11px]">
                            <div className="text-slate-200">
                              {item.evr || item.version || (isRuntime ? state || 'running' : '—')}
                            </div>
                            <div className="mt-0.5 flex flex-wrap gap-1.5 text-[10px] text-slate-500">
                              {pid && <span>PID {pid}</span>}
                              {port && <span>:{port}</span>}
                              {isRuntime && state && item.version && <span>{state}</span>}
                            </div>
                          </td>
                          <td className="max-w-[210px] px-3 py-2.5 font-mono text-[11px] text-slate-400">
                            {item.install_path ? (
                              <span className="block truncate" title={item.install_path}>
                                {item.install_path}
                              </span>
                            ) : (
                              <span className="text-slate-600">—</span>
                            )}
                          </td>
                          <td className="max-w-[240px] px-3 py-2.5 text-[11px]">
                            <div className="space-y-1">
                              {item.running_stale && (
                                <span className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-200">
                                  <AlertTriangle className="h-3 w-3" />
                                  Stale binary — restart needed
                                </span>
                              )}
                              {cmdline && (
                                <span
                                  className="block truncate font-mono text-slate-400"
                                  title={cmdline}
                                >
                                  {cmdline}
                                </span>
                              )}
                              {item.sha256 && (
                                <span
                                  className="inline-block rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300/90"
                                  title={`SHA-256: ${item.sha256}`}
                                >
                                  sha256:{item.sha256.slice(0, 12)}
                                </span>
                              )}
                              {!item.running_stale && !cmdline && !item.sha256 && (
                                <span className="text-slate-600">—</span>
                              )}
                            </div>
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
                {filteredItems.length === 0 && (
                  <div className="px-3 py-10 text-center text-xs text-slate-500">
                    No inventory items match the selected scope and search filter.
                  </div>
                )}
              </div>
              {filteredItems.length > 300 && (
                <p className="text-center text-[11px] text-slate-500">
                  Showing first 300 matching items. Refine your search or scope filter to narrow results.
                </p>
              )}
            </div>
          ) : (
            /* System & Network Tab */
            <div className="space-y-6">
              {/* 1. Host & OS Summary Cards */}
              <div>
                <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <Server className="h-3.5 w-3.5 text-cyan-400" />
                  Host &amp; OS Summary
                </div>
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  {[
                    {
                      label: 'Hostname / FQDN',
                      value: asset.fqdn && asset.fqdn !== asset.hostname ? `${asset.hostname} (${asset.fqdn})` : asset.hostname,
                      mono: true,
                    },
                    {
                      label: 'OS / Distro / Release',
                      value: `${asset.distro || asset.os_family} ${asset.distro_release || ''}`.trim() || '—',
                    },
                    {
                      label: 'Architecture',
                      value: asset.arch || '—',
                      mono: true,
                    },
                    {
                      label: 'Kernel / Build',
                      value: asset.kernel_version || asset.os_build_ubr || '—',
                      mono: true,
                    },
                    {
                      label: 'Primary IP(s)',
                      value: (asset.ip_addrs || []).join(', ') || '—',
                      mono: true,
                    },
                    {
                      label: 'CPU Cores',
                      value: cpuCores || '—',
                      mono: true,
                    },
                    {
                      label: 'Agent Version',
                      value: asset.agent_version || 'dev',
                      mono: true,
                    },
                    {
                      label: 'Last Seen',
                      value: formatRelativeTime(asset.last_seen_at),
                    },
                  ].map((card) => (
                    <div
                      key={card.label}
                      className="rounded-lg border border-slate-800 bg-slate-950/60 p-3"
                    >
                      <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                        {card.label}
                      </div>
                      <div
                        className={`mt-1 truncate text-xs font-semibold text-slate-100 ${
                          card.mono ? 'font-mono' : ''
                        }`}
                        title={card.value}
                      >
                        {card.value}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* 2. Network Interfaces Table */}
              <div>
                <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <Network className="h-3.5 w-3.5 text-cyan-400" />
                  Network Interfaces ({nicItems.length})
                </div>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 bg-slate-950 text-[11px] uppercase tracking-wider text-slate-400">
                      <tr>
                        <th className="px-3 py-2.5 font-medium">Interface</th>
                        <th className="px-3 py-2.5 font-medium">Status</th>
                        <th className="px-3 py-2.5 font-medium">IPv4 / IPv6 CIDR</th>
                        <th className="px-3 py-2.5 font-medium">MAC</th>
                        <th className="px-3 py-2.5 font-medium">MTU</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {nicItems.length === 0 ? (
                        <tr>
                          <td colSpan={5} className="px-3 py-6 text-center text-slate-500">
                            No network interface telemetry collected yet. Trigger &quot;Scan Now&quot; with the updated agent.
                          </td>
                        </tr>
                      ) : (
                        nicItems.map((nic) => {
                          const status = (nic.version || getMetaString(nic, 'status') || 'up').toLowerCase()
                          const ipv4 = getMetaArray(nic, 'ipv4')
                          const ipv6 = getMetaArray(nic, 'ipv6')
                          const mac = getMetaString(nic, 'mac')
                          const mtu = getMetaString(nic, 'mtu')
                          return (
                            <tr key={nic.id || nic.item_key} className="align-top hover:bg-slate-800/30">
                              <td className="px-3 py-2.5 font-mono font-semibold text-slate-100">
                                {nic.name}
                              </td>
                              <td className="px-3 py-2.5">
                                <span
                                  className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                                    status === 'up'
                                      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                      : 'border-slate-700 bg-slate-800 text-slate-400'
                                  }`}
                                >
                                  {status}
                                </span>
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-300">
                                {ipv4.length === 0 && ipv6.length === 0 ? (
                                  <span className="text-slate-600">—</span>
                                ) : (
                                  <div className="space-y-0.5">
                                    {ipv4.map((ip) => (
                                      <div key={ip}>{ip}</div>
                                    ))}
                                    {ipv6.map((ip) => (
                                      <div key={ip} className="text-slate-400">
                                        {ip}
                                      </div>
                                    ))}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                                {mac || '—'}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[11px] text-slate-400">
                                {mtu || '—'}
                              </td>
                            </tr>
                          )
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* 3. DNS & Gateway Card */}
              <div>
                <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <Globe className="h-3.5 w-3.5 text-cyan-400" />
                  DNS &amp; Default Gateway
                </div>
                <div className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-4 sm:grid-cols-3">
                  <div>
                    <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                      DNS Servers
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {dnsServers.length === 0 ? (
                        <span className="text-xs text-slate-600">—</span>
                      ) : (
                        dnsServers.map((s) => (
                          <span
                            key={s}
                            className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300"
                          >
                            {s}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                      Search Domains
                    </div>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {searchDomains.length === 0 ? (
                        <span className="text-xs text-slate-600">—</span>
                      ) : (
                        searchDomains.map((d) => (
                          <span
                            key={d}
                            className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                          >
                            {d}
                          </span>
                        ))
                      )}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] font-medium uppercase tracking-wider text-slate-500">
                      Default Gateway
                    </div>
                    <div className="mt-1.5 font-mono text-xs font-semibold text-slate-100">
                      {defaultGateway || '—'}
                    </div>
                  </div>
                </div>
              </div>

              {/* 4. TLS Certificates Table */}
              <div>
                <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-300">
                  <Lock className="h-3.5 w-3.5 text-cyan-400" />
                  TLS Certificates — Hosted Web Apps &amp; APIs ({tlsItems.length})
                </div>
                {tlsItems.length === 0 ? (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-8 text-center text-xs text-slate-400">
                    <Lock className="mx-auto mb-2 h-6 w-6 text-slate-600" />
                    No local TLS listeners detected. TLS certificates appear automatically when HTTPS services listen on ports such as 443, 8443, 9443, or 4443.
                  </div>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-slate-800">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 bg-slate-950 text-[11px] uppercase tracking-wider text-slate-400">
                        <tr>
                          <th className="px-3 py-2.5 font-medium">Endpoint</th>
                          <th className="px-3 py-2.5 font-medium">Subject CN / SANs</th>
                          <th className="px-3 py-2.5 font-medium">Issuer / TLS</th>
                          <th className="px-3 py-2.5 font-medium">Expiry</th>
                          <th className="px-3 py-2.5 font-medium">Fingerprint</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/80">
                        {tlsItems.map((cert) => {
                          const cn = getMetaString(cert, 'subject_cn')
                          const issuer = getMetaString(cert, 'issuer')
                          const sans = getMetaArray(cert, 'sans')
                          const notAfter = getMetaString(cert, 'not_after')
                          const daysRemaining = getMetaNumber(cert, 'days_remaining')
                          const expired =
                            getMetaBool(cert, 'expired') ||
                            (daysRemaining !== null && daysRemaining <= 0)
                          const selfSigned = getMetaBool(cert, 'self_signed')
                          const expiryLabel = expired
                            ? 'EXPIRED'
                            : daysRemaining !== null
                              ? `${daysRemaining}d left`
                              : 'Valid'
                          const expiryStyle = expired
                            ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                            : daysRemaining !== null && daysRemaining <= 30
                              ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                              : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'

                          return (
                            <tr key={cert.id || cert.item_key} className="align-top hover:bg-slate-800/30">
                              <td className="px-3 py-2.5 font-mono font-semibold text-cyan-300">
                                {cert.name}
                              </td>
                              <td className="max-w-[200px] px-3 py-2.5">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span className="font-mono text-slate-100">
                                    {cn || '—'}
                                  </span>
                                  {selfSigned && (
                                    <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
                                      Self-Signed
                                    </span>
                                  )}
                                </div>
                                {sans.length > 0 && (
                                  <div
                                    className="mt-0.5 truncate font-mono text-[10px] text-slate-400"
                                    title={sans.join(', ')}
                                  >
                                    SAN: {sans.join(', ')}
                                  </div>
                                )}
                              </td>
                              <td className="max-w-[180px] px-3 py-2.5">
                                <div className="truncate text-slate-300" title={issuer}>
                                  {issuer || '—'}
                                </div>
                                <div className="mt-0.5 font-mono text-[10px] text-slate-500">
                                  {cert.version || 'TLS'}
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <span
                                  className={`inline-flex rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${expiryStyle}`}
                                >
                                  {expiryLabel}
                                </span>
                                {notAfter && (
                                  <div className="mt-1 font-mono text-[10px] text-slate-400">
                                    {notAfter.slice(0, 10)}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-[10px] text-slate-400">
                                {cert.sha256 ? (
                                  <span
                                    className="inline-block rounded border border-slate-800 bg-slate-950 px-1.5 py-0.5 text-cyan-300/90"
                                    title={`SHA-256: ${cert.sha256}`}
                                  >
                                    {cert.sha256.slice(0, 12)}
                                  </span>
                                ) : (
                                  '—'
                                )}
                              </td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </aside>
    </div>
  )
}

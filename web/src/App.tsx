import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Bell,
  Clock,
  Database,
  Eye,
  FileSpreadsheet,
  FolderGit2,
  KeyRound,
  LayoutDashboard,
  Loader2,
  Lock,
  LogOut,
  Moon,
  Package,
  Radar,
  RefreshCw,
  ScrollText,
  Search,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Users,
  Wrench,
  X,
} from 'lucide-react'
import { api } from './api'
import { AlertsView } from './components/AlertsView'
import { AssetDrawer } from './components/AssetDrawer'
import { AuditView } from './components/AuditView'
import { AutomationView } from './components/AutomationView'
import { CveDatabaseView } from './components/CveDatabaseView'
import { CveDetailDrawer } from './components/CveDetailDrawer'
import { EnrollView } from './components/EnrollView'
import { FindingsView } from './components/FindingsView'
import { FleetView } from './components/FleetView'
import { LoginView } from './components/LoginView'
import { OverviewView } from './components/OverviewView'
import { PackagesView } from './components/PackagesView'
import { PatchingView } from './components/PatchingView'
import { PoliciesView } from './components/PoliciesView'
import { ReportsView } from './components/ReportsView'
import { RepositoriesView } from './components/RepositoriesView'
import { ScannerView } from './components/ScannerView'
import { SearchView } from './components/SearchView'
import { SettingsView } from './components/SettingsView'
import { SimulateCveModal } from './components/SimulateCveModal'
import { UsersView } from './components/UsersView'
import { WatchlistView } from './components/WatchlistView'
import type {
  Advisory,
  Asset,
  AttentionItem,
  AuditLog,
  AuthUser,
  BrandingSettings,
  DashboardSummary,
  EnrollmentToken,
  Finding,
  NavTab,
  Notification,
} from './types'

interface Toast {
  id: number
  type: 'success' | 'error' | 'info'
  message: string
}

const EMPTY_SUMMARY: DashboardSummary = {
  total_assets: 0,
  online_assets: 0,
  open_findings: 0,
  critical_findings: 0,
  high_findings: 0,
  medium_findings: 0,
  low_findings: 0,
  kev_findings: 0,
  unacked_alerts: 0,
  os_distribution: {},
  recent_alerts: [],
}

const DEFAULT_BRANDING: BrandingSettings = {
  company_name: 'HostSentry',
  product_name: 'HostSentry',
  report_title: 'Enterprise Vulnerability Assessment Report',
  report_footer: 'Confidential — Internal Security Use Only',
  primary_color: '#06b6d4',
}

export default function App() {
  const [authChecked, setAuthChecked] = useState(false)
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null)
  const [branding, setBranding] = useState<BrandingSettings>(DEFAULT_BRANDING)

  const [tab, setTab] = useState<NavTab>('overview')
  const [summary, setSummary] = useState<DashboardSummary>(EMPTY_SUMMARY)
  const [attention, setAttention] = useState<AttentionItem[]>([])
  const [assets, setAssets] = useState<Asset[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [notifications, setNotifications] = useState<Notification[]>([])
  const [tokens, setTokens] = useState<EnrollmentToken[]>([])
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([])
  const [advisories, setAdvisories] = useState<Advisory[]>([])
  const [users, setUsers] = useState<AuthUser[]>([])
  const [serverHealth, setServerHealth] = useState<{ status: string; db_ok?: boolean; ws_agents?: number } | null>(null)
  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null)
  const [selectedCveKey, setSelectedCveKey] = useState<string | null>(null)
  const [globalQuery, setGlobalQuery] = useState('')
  const [simulateOpen, setSimulateOpen] = useState(false)
  const [pwdOpen, setPwdOpen] = useState(false)
  const [curPwd, setCurPwd] = useState('')
  const [newPwd, setNewPwd] = useState('')
  const [pwdSaving, setPwdSaving] = useState(false)
  const [sseConnected, setSseConnected] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [apiError, setApiError] = useState<string | null>(null)
  const [theme, setTheme] = useState<'dark' | 'light'>(() =>
    localStorage.getItem('pg_theme') === 'light' ? 'light' : 'dark',
  )
  const [toasts, setToasts] = useState<Toast[]>([])
  const toastSeq = useRef(0)

  useEffect(() => {
    document.documentElement.classList.toggle('theme-light', theme === 'light')
    localStorage.setItem('pg_theme', theme)
  }, [theme])

  const addToast = useCallback((type: Toast['type'], message: string) => {
    const id = ++toastSeq.current
    setToasts((prev) => [...prev.slice(-3), { id, type, message }])
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id))
    }, 5000)
  }, [])

  // Load public branding & check active session on mount
  useEffect(() => {
    api
      .getBranding()
      .then((b) => {
        if (b && (b.company_name || b.product_name)) {
          setBranding({ ...DEFAULT_BRANDING, ...b })
        }
      })
      .catch(() => {})

    api
      .me()
      .then((u) => setCurrentUser(u))
      .catch(() => setCurrentUser(null))
      .finally(() => setAuthChecked(true))
  }, [])

  const isAdmin = currentUser?.role === 'admin'
  const canWriteFindings = isAdmin || currentUser?.role === 'sec_analyst'
  const canRunScans = isAdmin || currentUser?.role === 'patch_operator' || currentUser?.role === 'sec_analyst'
  const canManageTokens = isAdmin

  const loadAll = useCallback(async (silent = false) => {
    if (!currentUser) return
    if (!silent) setRefreshing(true)
    try {
      const [s, a, f, n, l, adv, att, h] = await Promise.all([
        api.getSummary(),
        api.getAssets(),
        api.getFindings(),
        api.getNotifications(),
        api.getAuditLogs().catch(() => []),
        api.getAdvisories(),
        api.getAttention().catch(() => []),
        api.health().catch(() => null),
      ])
      setSummary(s)
      setAssets(a)
      setFindings(f)
      setNotifications(n)
      setAuditLogs(l)
      setAdvisories(adv)
      setAttention(att)
      setServerHealth(h)
      if (currentUser.role === 'admin') {
        const [t, u] = await Promise.all([
          api.getTokens().catch(() => []),
          api.getUsers().catch(() => []),
        ])
        setTokens(t)
        setUsers(u)
      }
      setApiError(null)
    } catch (err) {
      setApiError((err as Error).message)
    } finally {
      if (!silent) setRefreshing(false)
    }
  }, [currentUser])

  useEffect(() => {
    if (!currentUser) return
    loadAll()
    const timer = setInterval(() => loadAll(true), 30000)
    return () => clearInterval(timer)
  }, [currentUser, loadAll])

  // Real-time SSE connection only when signed in
  useEffect(() => {
    if (!currentUser) return
    let es: EventSource | null = null
    let retryTimer: number | null = null
    let unmounted = false

    const connect = () => {
      if (unmounted) return
      es = new EventSource('/api/v1/events', { withCredentials: true })

      es.onopen = () => setSseConnected(true)

      es.onerror = () => {
        setSseConnected(false)
        es?.close()
        if (!unmounted) retryTimer = window.setTimeout(connect, 4000)
      }

      const handleEvent = (ev: MessageEvent) => {
        try {
          const payload = JSON.parse(ev.data) as {
            type?: string
            title?: string
            message?: string
            vuln_id?: string
          }
          if (payload.type === 'alert' || ev.type === 'alert') {
            addToast(
              'info',
              payload.title || payload.message || `New alert${payload.vuln_id ? `: ${payload.vuln_id}` : ''}`,
            )
          }
        } catch {
          // ignore keepalives
        }
        loadAll(true)
      }

      es.onmessage = handleEvent
      es.addEventListener('alert', handleEvent as EventListener)
      es.addEventListener('finding', handleEvent as EventListener)
      es.addEventListener('asset', handleEvent as EventListener)
    }

    connect()
    return () => {
      unmounted = true
      es?.close()
      if (retryTimer) clearTimeout(retryTimer)
    }
  }, [currentUser, addToast, loadAll])

  const handleLogout = async () => {
    await api.logout().catch(() => {})
    setCurrentUser(null)
    setTab('overview')
  }

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    setPwdSaving(true)
    try {
      await api.changePassword(curPwd, newPwd)
      addToast('success', 'Password changed successfully')
      setCurPwd('')
      setNewPwd('')
      setPwdOpen(false)
    } catch (err) {
      addToast('error', `Password change failed: ${(err as Error).message}`)
    } finally {
      setPwdSaving(false)
    }
  }

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-slate-400">
        <Loader2 className="mr-2 h-5 w-5 animate-spin text-cyan-400" />
        Loading HostSentry...
      </div>
    )
  }

  if (!currentUser) {
    return (
      <LoginView
        branding={branding}
        onSuccess={(user) => {
          setCurrentUser(user)
          setTab('overview')
        }}
      />
    )
  }

  const unackedAlerts = notifications.filter((n) => !n.acked).length || summary.unacked_alerts

  const allNavItems: {
    id: NavTab
    label: string
    group: string
    icon: typeof LayoutDashboard
    badge?: number
    show?: boolean
  }[] = [
    { id: 'overview', label: 'Overview', group: 'Posture & Intel', icon: LayoutDashboard, show: true },
    { id: 'search', label: 'Global Search', group: 'Posture & Intel', icon: Search, show: true },
    { id: 'findings', label: 'CVEs & Blast Radius', group: 'Posture & Intel', icon: ShieldAlert, badge: summary.open_findings, show: true },
    { id: 'watchlist', label: 'CVE Watchlist', group: 'Posture & Intel', icon: Eye, show: true },
    { id: 'cve_db', label: 'CVE Database', group: 'Posture & Intel', icon: Database, badge: advisories.length, show: true },
    { id: 'fleet', label: 'Fleet Inventory', group: 'Endpoints & Patch', icon: Server, badge: assets.length, show: true },
    { id: 'patching', label: 'Patch Management', group: 'Endpoints & Patch', icon: Wrench, show: true },
    { id: 'packages', label: 'Packages', group: 'Endpoints & Patch', icon: Package, show: true },
    { id: 'posture', label: 'Compliance Posture', group: 'Endpoints & Patch', icon: ShieldCheck, show: true },
    { id: 'scanner', label: 'Agentless Scanner', group: 'Discovery & Ops', icon: Radar, show: true },
    { id: 'repos', label: 'Repos & Labels', group: 'Discovery & Ops', icon: FolderGit2, show: true },
    { id: 'enroll', label: 'Enroll & Download', group: 'Discovery & Ops', icon: KeyRound, show: canManageTokens },
    { id: 'automation', label: 'Automation', group: 'Discovery & Ops', icon: Clock, show: true },
    { id: 'reports', label: 'Reports', group: 'Governance', icon: FileSpreadsheet, show: true },
    { id: 'alerts', label: 'Alerts', group: 'Governance', icon: Bell, badge: unackedAlerts > 0 ? unackedAlerts : undefined, show: true },
    { id: 'users', label: 'Users', group: 'Governance', icon: Users, show: isAdmin },
    { id: 'settings', label: 'Settings', group: 'Governance', icon: Settings, show: isAdmin },
    { id: 'audit', label: 'Audit Trail', group: 'Governance', icon: ScrollText, show: isAdmin || currentUser.role === 'auditor' },
  ]
  const navItems = allNavItems.filter((item) => item.show)
  const navGroups = Array.from(new Set(navItems.map((i) => i.group)))

  return (
    <div className="pg-shell flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-900/80 md:flex">
        <div className="flex items-center gap-2.5 border-b border-slate-800 px-5 py-4">
          {branding.logo_data_url ? (
            <img
              src={branding.logo_data_url}
              alt={branding.company_name}
              className="h-9 max-w-[44px] rounded object-contain"
            />
          ) : (
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-500/40 bg-cyan-500/15 text-cyan-300">
              <Shield className="h-5 w-5" />
            </div>
          )}
          <div className="min-w-0">
            <div className="truncate text-sm font-bold tracking-tight text-white">
              {branding.product_name || 'PatchGuard'}
            </div>
            <div className="truncate text-[11px] text-slate-400">
              {branding.company_name || 'Continuous CVE Control'}
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-4 overflow-y-auto p-3">
          {navGroups.map((grp) => (
            <div key={grp} className="space-y-1">
              <div className="px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                {grp}
              </div>
              {navItems
                .filter((i) => i.group === grp)
                .map((item) => {
                  const Icon = item.icon
                  const active = tab === item.id
                  return (
                    <button
                      key={item.id}
                      onClick={() => setTab(item.id)}
                      className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition ${
                        active
                          ? 'bg-cyan-500/15 text-cyan-200 ring-1 ring-inset ring-cyan-500/30'
                          : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                      }`}
                    >
                      <span className="flex items-center gap-2.5">
                        <Icon className={`h-4 w-4 ${active ? 'text-cyan-400' : 'text-slate-500'}`} />
                        {item.label}
                      </span>
                      {item.badge !== undefined && (
                        <span
                          className={`rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            item.id === 'alerts' && item.badge > 0
                              ? 'bg-rose-500/20 text-rose-300'
                              : 'bg-slate-800 text-slate-300'
                          }`}
                        >
                          {item.badge}
                        </span>
                      )}
                    </button>
                  )
                })}
            </div>
          ))}
        </nav>

        <div className="border-t border-slate-800 p-4 text-[11px] text-slate-500">
          <div className="flex items-center justify-between">
            <span>Control Stream</span>
            <span className={sseConnected ? 'text-emerald-400' : 'text-amber-400'}>
              {sseConnected ? 'Live' : 'Offline'}
            </span>
          </div>
          <div className="mt-1">Mode: Outbound mTLS · RBAC Active</div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between gap-2 border-b border-slate-800 bg-slate-950/90 px-5 py-3 backdrop-blur">
          <div className="flex items-center gap-3 md:hidden">
            <Shield className="h-5 w-5 text-cyan-400" />
            <span className="text-sm font-bold text-white">{branding.product_name || 'PatchGuard'}</span>
          </div>

          <div className="hidden items-center gap-3 text-xs text-slate-400 md:flex">
            <span className="font-medium text-slate-200">
              {navItems.find((n) => n.id === tab)?.label}
            </span>
            <div className="relative w-64">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                value={globalQuery}
                onChange={(e) => {
                  setGlobalQuery(e.target.value)
                  if (tab !== 'search' && e.target.value.trim()) setTab('search')
                }}
                onFocus={() => {
                  if (tab !== 'search') setTab('search')
                }}
                placeholder="Search servers, packages, CVEs..."
                className="w-full rounded-lg border border-slate-800 bg-slate-900 py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            {apiError && (
              <span className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-rose-300">
                API: {apiError}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <span
              className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-semibold lg:inline-flex ${
                serverHealth?.status === 'ok' && !apiError
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
              }`}
              title={`DB: ${serverHealth?.db_ok ? 'ok' : 'unknown'} · Live WS agents: ${serverHealth?.ws_agents ?? 0}`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  serverHealth?.status === 'ok' && !apiError
                    ? 'animate-pulse bg-emerald-400'
                    : 'bg-rose-400'
                }`}
              />
              {serverHealth?.status === 'ok' && !apiError
                ? `Server: LIVE (${serverHealth.ws_agents ?? 0} ws)`
                : 'Server: OFFLINE'}
            </span>
            <button
              type="button"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 hover:text-white"
              title="Toggle Light / Dark theme"
            >
              {theme === 'dark' ? <Sun className="h-3.5 w-3.5 text-amber-300" /> : <Moon className="h-3.5 w-3.5 text-cyan-300" />}
            </button>
            <button
              onClick={() => loadAll()}
              disabled={refreshing}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-50"
              title="Refresh data"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            </button>
            <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200">
              <span className="font-semibold">{currentUser.username}</span>
              <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                {currentUser.role}
              </span>
            </span>
            <button
              onClick={() => setPwdOpen(true)}
              title="Change password"
              className="rounded-lg border border-slate-800 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
            >
              <Lock className="h-3.5 w-3.5" />
            </button>
            <button
              onClick={handleLogout}
              title="Sign out"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-rose-500/15 hover:text-rose-200"
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        {/* Mobile nav strip */}
        <div className="flex gap-1 overflow-x-auto border-b border-slate-800 bg-slate-900/60 px-3 py-2 md:hidden">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => setTab(item.id)}
              className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-medium ${
                tab === item.id
                  ? 'bg-cyan-500/20 text-cyan-200'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <main className="mx-auto w-full max-w-7xl flex-1 p-5 sm:p-6">
          {tab === 'overview' && (
            <OverviewView
              summary={summary}
              attention={attention}
              sseConnected={sseConnected}
              onNavigate={setTab}
              onOpenSimulate={() => setSimulateOpen(true)}
            />
          )}
          {tab === 'search' && (
            <SearchView
              query={globalQuery}
              onQueryChange={setGlobalQuery}
              assets={assets}
              findings={findings}
              advisories={advisories}
              onSelectAsset={setSelectedAsset}
              onSelectCve={setSelectedCveKey}
            />
          )}
          {tab === 'fleet' && (
            <FleetView
              assets={assets}
              onSelectAsset={setSelectedAsset}
              onDeleted={() => {
                setSelectedAsset(null)
                loadAll(true)
              }}
              onToast={addToast}
            />
          )}
          {tab === 'packages' && <PackagesView />}
          {tab === 'patching' && (
            <PatchingView assets={assets} onToast={addToast} onRefresh={() => loadAll(true)} />
          )}
          {tab === 'posture' && <PoliciesView onToast={addToast} />}
          {tab === 'scanner' && <ScannerView onToast={addToast} onRefresh={() => loadAll(true)} />}
          {tab === 'repos' && <RepositoriesView onToast={addToast} />}
          {tab === 'findings' && (
            <FindingsView
              findings={findings}
              onSelectCve={setSelectedCveKey}
              onRefresh={() => loadAll(true)}
              onOpenSimulate={() => setSimulateOpen(true)}
              onToast={addToast}
            />
          )}
          {tab === 'watchlist' && (
            <WatchlistView
              canWrite={canWriteFindings}
              onSelectCve={setSelectedCveKey}
              onToast={addToast}
            />
          )}
          {tab === 'cve_db' && (
            <CveDatabaseView
              advisories={advisories}
              onSelectCve={setSelectedCveKey}
              onRefresh={() => loadAll(true)}
              onToast={addToast}
            />
          )}
          {tab === 'reports' && <ReportsView assets={assets} onToast={addToast} />}
          {tab === 'alerts' && (
            <AlertsView
              notifications={notifications}
              onRefresh={() => loadAll(true)}
              onToast={addToast}
            />
          )}
          {tab === 'automation' && (
            <AutomationView canRun={canRunScans} onToast={addToast} />
          )}
          {tab === 'enroll' && canManageTokens && (
            <EnrollView
              tokens={tokens}
              onRefresh={() => loadAll(true)}
              onToast={addToast}
            />
          )}
          {tab === 'users' && isAdmin && (
            <UsersView
              users={users}
              currentUser={currentUser}
              onRefresh={() => loadAll(true)}
              onToast={addToast}
            />
          )}
          {tab === 'settings' && isAdmin && (
            <SettingsView
              branding={branding}
              onBrandingUpdated={setBranding}
              onToast={addToast}
            />
          )}
          {tab === 'audit' && <AuditView logs={auditLogs} />}
        </main>
      </div>

      {/* Drawers & Modals */}
      <AssetDrawer
        asset={selectedAsset}
        onClose={() => setSelectedAsset(null)}
        onSelectCve={setSelectedCveKey}
        onDeleted={() => loadAll(true)}
        onToast={addToast}
      />
      <CveDetailDrawer
        cveKey={selectedCveKey}
        onClose={() => setSelectedCveKey(null)}
      />
      <SimulateCveModal
        open={simulateOpen}
        onClose={() => setSimulateOpen(false)}
        onSuccess={() => loadAll(true)}
        onToast={addToast}
      />

      {/* Change Password Modal */}
      {pwdOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm" onClick={() => setPwdOpen(false)} />
          <div className="relative z-10 w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-sm font-semibold text-white">Change Password</h3>
            <form onSubmit={handleChangePassword} className="mt-4 space-y-3">
              <input
                required
                type="password"
                placeholder="Current password"
                value={curPwd}
                onChange={(e) => setCurPwd(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <input
                required
                type="password"
                minLength={8}
                placeholder="New password (min 8 chars)"
                value={newPwd}
                onChange={(e) => setNewPwd(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setPwdOpen(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={pwdSaving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  {pwdSaving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  Update
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Toast Stack */}
      <div className="fixed bottom-4 right-4 z-[60] flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={`flex items-start justify-between gap-2 rounded-lg border px-4 py-3 text-xs shadow-xl backdrop-blur ${
              t.type === 'success'
                ? 'border-emerald-500/40 bg-emerald-950/90 text-emerald-100'
                : t.type === 'error'
                  ? 'border-rose-500/40 bg-rose-950/90 text-rose-100'
                  : 'border-cyan-500/40 bg-slate-900/95 text-cyan-100'
            }`}
          >
            <span>{t.message}</span>
            <button
              onClick={() => setToasts((prev) => prev.filter((x) => x.id !== t.id))}
              className="text-slate-400 hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        ))}
      </div>
    </div>
  )
}

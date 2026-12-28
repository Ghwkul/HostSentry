import type {
  Advisory,
  AgentBinary,
  AlertRule,
  Asset,
  AttentionItem,
  AuditLog,
  AuthUser,
  BrandingSettings,
  DashboardSummary,
  EnrollmentToken,
  Finding,
  FindingState,
  InventoryItem,
  InventorySearchHit,
  JobRun,
  Notification,
  NotificationDelivery,
  PackageRollup,
  ReportJob,
  SimulateCVEPayload,
  SMTPSettings,
  WatchlistItem,
} from './types'

const BASE = '/api/v1'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    credentials: 'include',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.error) msg = String(body.error)
      else if (body?.message) msg = String(body.message)
    } catch {
      // ignore non-json error body
    }
    throw new ApiError(res.status, msg)
  }
  if (res.status === 204) return undefined as T
  return res.json() as Promise<T>
}

export async function downloadFile(urlPath: string, fallbackName: string): Promise<void> {
  const res = await fetch(`${BASE}${urlPath}`, { credentials: 'include' })
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.error) msg = String(body.error)
    } catch {
      // ignore
    }
    throw new ApiError(res.status, msg)
  }
  const cd = res.headers.get('Content-Disposition') || ''
  const match = cd.match(/filename="?([^";]+)"?/i)
  const filename = match?.[1] || fallbackName
  const blob = await res.blob()
  const a = document.createElement('a')
  const href = URL.createObjectURL(blob)
  a.href = href
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(href), 2000)
}

function asArray<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === 'object') {
    const obj = data as Record<string, unknown>
    for (const key of [
      'items',
      'data',
      'assets',
      'findings',
      'advisories',
      'notifications',
      'tokens',
      'audit',
      'logs',
      'inventory',
      'users',
      'rules',
      'deliveries',
      'packages',
      'watchlist',
      'jobs',
      'reports',
    ]) {
      if (Array.isArray(obj[key])) return obj[key] as T[]
    }
  }
  return []
}

export const api = {
  async health(): Promise<{ status: string; db_ok?: boolean; ws_agents?: number; sse_clients?: number }> {
    return request<{ status: string; db_ok?: boolean; ws_agents?: number; sse_clients?: number }>('/health')
  },

  async getSummary(): Promise<DashboardSummary> {
    const raw = await request<Partial<DashboardSummary>>('/dashboard/summary')
    return {
      total_assets: raw.total_assets ?? 0,
      online_assets: raw.online_assets ?? 0,
      open_findings: raw.open_findings ?? 0,
      critical_findings: raw.critical_findings ?? 0,
      high_findings: raw.high_findings ?? 0,
      medium_findings: raw.medium_findings ?? 0,
      low_findings: raw.low_findings ?? 0,
      kev_findings: raw.kev_findings ?? 0,
      unacked_alerts: raw.unacked_alerts ?? 0,
      os_distribution: raw.os_distribution ?? {},
      recent_alerts: Array.isArray(raw.recent_alerts) ? raw.recent_alerts : [],
    }
  },

  async getAssets(): Promise<Asset[]> {
    const raw = await request<unknown>('/assets')
    return asArray<Asset>(raw)
  },

  async getAsset(id: string): Promise<Asset> {
    return request<Asset>(`/assets/${encodeURIComponent(id)}`)
  },

  async scanAsset(id: string): Promise<{ command_id?: string; asset_id?: string; status?: string; delivery?: string; mode?: string; message?: string }> {
    return request(`/assets/${encodeURIComponent(id)}/scan`, { method: 'POST' })
  },

  async deleteAsset(id: string): Promise<{ ok?: boolean; id?: string }> {
    return request(`/assets/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getAssetInventory(id: string): Promise<InventoryItem[]> {
    const raw = await request<unknown>(`/assets/${encodeURIComponent(id)}/inventory`)
    return asArray<InventoryItem>(raw)
  },

  async searchInventory(q: string, scope = 'all'): Promise<InventorySearchHit[]> {
    const params = new URLSearchParams()
    if (q.trim()) params.set('q', q.trim())
    if (scope && scope !== 'all') params.set('scope', scope)
    const raw = await request<unknown>(`/inventory/search?${params.toString()}`)
    return asArray<InventorySearchHit>(raw)
  },

  async getAgentBinaries(): Promise<AgentBinary[]> {
    const raw = await request<unknown>('/agents/binaries')
    return asArray<AgentBinary>(raw)
  },

  async getAssetFindings(id: string): Promise<Finding[]> {
    const raw = await request<unknown>(`/assets/${encodeURIComponent(id)}/findings`)
    return asArray<Finding>(raw)
  },

  async getTokens(): Promise<EnrollmentToken[]> {
    const raw = await request<unknown>('/tokens')
    return asArray<EnrollmentToken>(raw)
  },

  async createToken(payload: { label: string; env: string; max_uses: number; ttl_hours: number; allowed_cidrs?: string[] }): Promise<EnrollmentToken> {
    return request<EnrollmentToken>('/tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  async deleteToken(id: string): Promise<{ ok?: boolean; id?: string }> {
    return request(`/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getAdvisories(): Promise<Advisory[]> {
    const raw = await request<unknown>('/advisories')
    return asArray<Advisory>(raw)
  },

  async getAdvisoryDetail(idOrVuln: string): Promise<{ advisory: Advisory; affected_findings: Finding[] }> {
    return request<{ advisory: Advisory; affected_findings: Finding[] }>(
      `/advisories/${encodeURIComponent(idOrVuln)}`,
    )
  },

  async syncAdvisories(): Promise<{ advisories_upserted?: number; new_findings?: number; synced?: number; findings?: number; message?: string }> {
    return request('/advisories/sync', { method: 'POST' })
  },

  async simulateAdvisory(payload: SimulateCVEPayload): Promise<{ advisory?: Advisory; findings_count?: number; created_count?: number; findings?: Finding[]; affected_count?: number; findings_created?: number; notification?: Notification }> {
    return request('/advisories/simulate', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  async getFindings(params?: { severity?: string; state?: string; q?: string }): Promise<Finding[]> {
    const sp = new URLSearchParams()
    if (params?.severity && params.severity !== 'all') sp.set('severity', params.severity)
    if (params?.state && params.state !== 'all') sp.set('state', params.state)
    if (params?.q) sp.set('q', params.q)
    const qs = sp.toString()
    const raw = await request<unknown>(`/findings${qs ? `?${qs}` : ''}`)
    return asArray<Finding>(raw)
  },

  async updateFindingState(id: string, state: FindingState): Promise<Finding> {
    return request<Finding>(`/findings/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify({ state }),
    })
  },

  async getNotifications(): Promise<Notification[]> {
    const raw = await request<unknown>('/notifications')
    return asArray<Notification>(raw)
  },

  async ackNotification(id: string): Promise<{ status?: string }> {
    return request(`/notifications/${encodeURIComponent(id)}/ack`, { method: 'POST' })
  },

  async getAuditLogs(): Promise<AuditLog[]> {
    const raw = await request<unknown>('/audit')
    return asArray<AuditLog>(raw)
  },

  // --- Wave 1: Auth & Users ---
  async login(username: string, password: string): Promise<{ user: AuthUser }> {
    return request<{ user: AuthUser }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    })
  },

  async logout(): Promise<{ ok?: boolean }> {
    return request('/auth/logout', { method: 'POST' })
  },

  async me(): Promise<AuthUser> {
    const raw = await request<{ user?: AuthUser } & AuthUser>('/auth/me')
    return raw.user ?? raw
  },

  async changePassword(current_password: string, new_password: string): Promise<{ ok?: boolean }> {
    return request('/auth/password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password }),
    })
  },

  async getUsers(): Promise<AuthUser[]> {
    const raw = await request<unknown>('/users')
    return asArray<AuthUser>(raw)
  },

  async createUser(payload: {
    username: string
    email: string
    full_name?: string
    role: string
    password: string
  }): Promise<AuthUser> {
    return request<AuthUser>('/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  async updateUser(
    id: string,
    payload: { email?: string; full_name?: string; role?: string; status?: string },
  ): Promise<AuthUser> {
    return request<AuthUser>(`/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    })
  },

  async deleteUser(id: string): Promise<{ ok?: boolean }> {
    return request(`/users/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async resetUserPassword(id: string, new_password: string): Promise<{ ok?: boolean }> {
    return request(`/users/${encodeURIComponent(id)}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ new_password }),
    })
  },

  // --- Wave 1: SMTP, Alert Rules & Branding ---
  async getSMTP(): Promise<SMTPSettings> {
    return request<SMTPSettings>('/settings/smtp')
  },

  async saveSMTP(payload: SMTPSettings & { password?: string }): Promise<SMTPSettings> {
    return request<SMTPSettings>('/settings/smtp', {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },

  async testSMTP(to?: string): Promise<{ ok?: boolean; message?: string }> {
    return request('/settings/smtp/test', {
      method: 'POST',
      body: JSON.stringify({ to }),
    })
  },

  async getAlertRules(): Promise<AlertRule[]> {
    const raw = await request<unknown>('/alert-rules')
    return asArray<AlertRule>(raw)
  },

  async createAlertRule(payload: {
    name: string
    channel: string
    event_type: string
    min_severity: string
    target_url?: string
    webhook_format?: string
    recipients?: string[]
    cooldown_minutes?: number
    enabled?: boolean
  }): Promise<AlertRule> {
    return request<AlertRule>('/alert-rules', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  async deleteAlertRule(id: string): Promise<{ ok?: boolean }> {
    return request(`/alert-rules/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getDeliveries(): Promise<NotificationDelivery[]> {
    const raw = await request<unknown>('/deliveries')
    return asArray<NotificationDelivery>(raw)
  },

  async getBranding(): Promise<BrandingSettings> {
    return request<BrandingSettings>('/branding')
  },

  async saveBranding(payload: BrandingSettings): Promise<BrandingSettings> {
    return request<BrandingSettings>('/branding', {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },

  // --- Wave 1: Packages, Watchlist, Attention, Automation & Reports ---
  async getPackages(q = '', cveOnly = false): Promise<PackageRollup[]> {
    const sp = new URLSearchParams()
    if (q.trim()) sp.set('q', q.trim())
    if (cveOnly) sp.set('cve_only', 'true')
    const qs = sp.toString()
    const raw = await request<unknown>(`/packages${qs ? `?${qs}` : ''}`)
    return asArray<PackageRollup>(raw)
  },

  async getWatchlist(): Promise<WatchlistItem[]> {
    const raw = await request<unknown>('/watchlist')
    return asArray<WatchlistItem>(raw)
  },

  async addWatchlist(payload: { vuln_id: string; label?: string; notes?: string }): Promise<WatchlistItem> {
    return request<WatchlistItem>('/watchlist', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  async deleteWatchlist(id: string): Promise<{ ok?: boolean }> {
    return request(`/watchlist/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getAttention(): Promise<AttentionItem[]> {
    const raw = await request<unknown>('/attention')
    return asArray<AttentionItem>(raw)
  },

  async getJobs(): Promise<JobRun[]> {
    const raw = await request<unknown>('/automation/jobs')
    return asArray<JobRun>(raw)
  },

  async runJob(name: string): Promise<{ ok?: boolean; message?: string }> {
    return request(`/automation/jobs/${encodeURIComponent(name)}/run`, { method: 'POST' })
  },

  async getReportHistory(): Promise<ReportJob[]> {
    const raw = await request<unknown>('/reports/history')
    return asArray<ReportJob>(raw)
  },

  // --- Wave 2 & 3 Enterprise VA & Patch Management ---
  async getScanCredentials(): Promise<import('./types').ScanCredential[]> {
    const raw = await request<unknown>('/scanner/credentials')
    return asArray(raw)
  },

  async createScanCredential(payload: {
    name: string
    protocol: string
    username: string
    secret?: string
    private_key?: string
    passphrase?: string
    port?: number
    host_key_fp?: string
    tofu_enabled?: boolean
  }): Promise<import('./types').ScanCredential> {
    return request('/scanner/credentials', { method: 'POST', body: JSON.stringify(payload) })
  },

  async deleteScanCredential(id: string): Promise<{ status: string }> {
    return request(`/scanner/credentials/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getScanTargets(): Promise<import('./types').ScanTarget[]> {
    const raw = await request<unknown>('/scanner/targets')
    return asArray(raw)
  },

  async createScanTarget(payload: {
    name: string
    targets: string[]
    protocol: string
    port?: number
    credential_id?: string
    schedule_cron?: string
  }): Promise<import('./types').ScanTarget> {
    return request('/scanner/targets', { method: 'POST', body: JSON.stringify(payload) })
  },

  async deleteScanTarget(id: string): Promise<{ status: string }> {
    return request(`/scanner/targets/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async runScanTarget(id: string): Promise<import('./types').ScanRun> {
    return request(`/scanner/targets/${encodeURIComponent(id)}/run`, { method: 'POST' })
  },

  async getScanRuns(): Promise<import('./types').ScanRun[]> {
    const raw = await request<unknown>('/scanner/runs')
    return asArray(raw)
  },

  async getPosture(): Promise<import('./types').PostureSummary> {
    return request('/posture')
  },

  async createPolicyException(payload: { asset_id: string; check_id: string; reason: string; days: number }): Promise<import('./types').PolicyException> {
    return request('/posture/exceptions', { method: 'POST', body: JSON.stringify(payload) })
  },

  async deletePolicyException(id: string): Promise<{ status: string }> {
    return request(`/posture/exceptions/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getHostLabels(): Promise<import('./types').HostLabel[]> {
    const raw = await request<unknown>('/labels')
    return asArray(raw)
  },

  async createHostLabel(payload: {
    name: string
    color?: string
    description?: string
    rule_field: string
    rule_op?: string
    rule_value: string
  }): Promise<import('./types').HostLabel> {
    return request('/labels', { method: 'POST', body: JSON.stringify(payload) })
  },

  async deleteHostLabel(id: string): Promise<{ status: string }> {
    return request(`/labels/${encodeURIComponent(id)}`, { method: 'DELETE' })
  },

  async getRepositories(): Promise<import('./types').RepositorySummary[]> {
    const raw = await request<unknown>('/repositories')
    return asArray(raw)
  },

  async getPatchCampaigns(): Promise<import('./types').PatchCampaign[]> {
    const raw = await request<unknown>('/patch/campaigns')
    return asArray(raw)
  },

  async createPatchCampaign(payload: {
    name: string
    mode: 'dry_run' | 'apply'
    ring_strategy?: string
    only_with_cves?: boolean
    asset_ids?: string[]
  }): Promise<import('./types').PatchCampaign> {
    return request('/patch/campaigns', { method: 'POST', body: JSON.stringify(payload) })
  },

  async getPatchCampaign(id: string): Promise<import('./types').PatchCampaign> {
    return request(`/patch/campaigns/${encodeURIComponent(id)}`)
  },

  async approvePatchCampaign(id: string): Promise<import('./types').PatchCampaign> {
    return request(`/patch/campaigns/${encodeURIComponent(id)}/approve`, { method: 'POST' })
  },

  async runPatchCampaign(id: string): Promise<import('./types').PatchCampaign> {
    return request(`/patch/campaigns/${encodeURIComponent(id)}/run`, { method: 'POST' })
  },

  async abortPatchCampaign(id: string): Promise<import('./types').PatchCampaign> {
    return request(`/patch/campaigns/${encodeURIComponent(id)}/abort`, { method: 'POST' })
  },
}

export function formatRelativeTime(iso?: string | null): string {
  if (!iso) return 'Never'
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return 'Unknown'
  const diff = Math.max(0, Math.floor((Date.now() - t) / 1000))
  if (diff < 10) return 'Just now'
  if (diff < 60) return `${diff}s ago`
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
  return `${Math.floor(diff / 86400)}d ago`
}

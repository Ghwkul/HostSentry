export interface Asset {
  id: string
  tenant_id?: string
  agent_id: string
  hostname: string
  fqdn?: string
  os_family: string
  distro: string
  distro_release: string
  os_build_ubr?: string
  kernel_version: string
  arch: string
  ip_addrs: string[]
  env: string
  criticality: number
  internet_exposed: boolean
  status: string
  agent_version: string
  last_seen_at?: string | null
  fingerprint?: string
  created_at: string
  online: boolean
  open_findings?: number
  critical_findings?: number
  fixed_findings?: number
  removed_findings?: number
  pending_reboot?: boolean
}

export interface TokenEnrolledHost {
  asset_id: string
  hostname: string
  ip_addrs: string[]
  distro: string
  online: boolean
}

export interface EnrollmentToken {
  id: string
  token: string
  label: string
  env: string
  expires_at: string
  max_uses: number
  uses_count: number
  allowed_cidrs?: string[]
  enrolled_hosts?: TokenEnrolledHost[]
  created_at: string
}

export interface InventoryItem {
  id: string
  asset_id: string
  collector_scope: string
  item_key: string
  item_type: string
  ecosystem: string
  name: string
  source_pkg?: string
  purl_base?: string
  version: string
  evr?: string
  arch?: string
  install_path?: string
  confidence?: string
  sha256?: string
  running_stale?: boolean
  metadata?: Record<string, unknown>
  updated_at: string
}

export interface Advisory {
  id: string
  vuln_id: string
  source: string
  ecosystem: string
  distro?: string
  distro_release?: string
  package_name: string
  source_pkg?: string
  purl_base?: string
  version_scheme?: string
  affected_range?: string
  fixed_version?: string
  cvss_score: number
  cvss_vector?: string
  epss_score: number
  is_kev: boolean
  severity: string
  summary: string
  description?: string
  cwe_ids?: string[]
  impact?: string
  recommendation?: string
  affected_configs?: Record<string, unknown>[]
  references_urls?: string[]
  aliases?: string[]
  published_at?: string
  modified_at?: string
  status?: string
}

export type FindingState = 'open' | 'fixed' | 'removed' | 'accepted_risk' | 'false_positive' | 'verified'

export interface Finding {
  id: string
  asset_id: string
  hostname: string
  distro: string
  distro_release: string
  vuln_id: string
  advisory_id: string
  package_name: string
  installed_version: string
  fixed_version: string
  match_basis?: string
  confidence?: string
  risk_score: number
  severity: string
  is_kev: boolean
  cvss_score: number
  epss_score: number
  state: FindingState | string
  resolution_note?: string
  resolved_at?: string | null
  summary: string
  first_seen_at: string
  last_seen_at: string
}

export interface Notification {
  id: string
  type: string
  severity: string
  title: string
  message: string
  vuln_id?: string
  affected_count: number
  acked: boolean
  created_at: string
}

export interface AuditLog {
  id: string
  actor_type: string
  actor_id: string
  action: string
  resource_type: string
  resource_id: string
  details?: Record<string, unknown>
  created_at: string
}

export interface DashboardSummary {
  total_assets: number
  online_assets: number
  open_findings: number
  critical_findings: number
  high_findings: number
  medium_findings: number
  low_findings: number
  kev_findings: number
  unacked_alerts: number
  os_distribution: Record<string, number>
  recent_alerts: Notification[]
}

export interface SimulateCVEPayload {
  vuln_id: string
  source: string
  ecosystem: string
  distro: string
  distro_release: string
  package_name: string
  version_scheme: string
  affected_range: string
  fixed_version: string
  cvss_score: number
  epss_score: number
  is_kev: boolean
  severity: string
  summary: string
}

export interface SSEEvent {
  type: string
  data: unknown
  timestamp: string
}

export interface InventorySearchHit extends InventoryItem {
  hostname: string
  distro: string
  distro_release: string
  asset_online: boolean
}

export interface AgentBinary {
  filename: string
  os: 'windows' | 'linux' | 'macos' | 'freebsd' | string
  arch: string
  variant: 'lite' | 'deep' | string
  description: string
  size_bytes: number
  sha256: string
  download_url: string
  updated_at: string
}

export type UserRole =
  | 'admin'
  | 'sec_analyst'
  | 'patch_operator'
  | 'patch_approver'
  | 'auditor'
  | 'viewer'

export interface AuthUser {
  id: string
  username: string
  email: string
  full_name?: string
  role: UserRole | string
  status: string
  permissions?: string[]
  last_login_at?: string | null
  created_at: string
}

export interface SMTPSettings {
  id?: string
  host: string
  port: number
  tls_mode: 'starttls' | 'tls' | 'none' | string
  username: string
  password_set?: boolean
  from_address: string
  from_name: string
  default_recipients: string[]
  digest_enabled: boolean
  digest_hour: number
  cooldown_minutes: number
  enabled: boolean
  updated_at?: string
}

export interface AlertRule {
  id: string
  name: string
  channel: 'email' | 'webhook' | string
  event_type: string
  min_severity: string
  target_url?: string
  webhook_format?: string
  recipients?: string[]
  cooldown_minutes: number
  enabled: boolean
  created_at: string
}

export interface NotificationDelivery {
  id: string
  rule_id?: string
  notification_id?: string
  channel: string
  recipient: string
  subject: string
  status: string
  attempt_count: number
  error?: string
  created_at: string
}

export interface BrandingSettings {
  id?: string
  company_name: string
  product_name: string
  report_title: string
  report_footer: string
  logo_data_url?: string
  primary_color: string
  updated_at?: string
}

export interface WatchlistItem {
  id: string
  vuln_id: string
  label: string
  notes?: string
  state: 'Awaiting vendor' | 'Awaiting repo' | 'Awaiting advisory' | 'Fix ready' | 'Resolved' | string
  affected_hosts: number
  fix_ready_hosts: number
  created_at: string
}

export interface PackageVersionGroup {
  version: string
  host_count: number
  open_cves: number
  fix_ready: boolean
  hosts?: { asset_id: string; hostname: string; online: boolean }[]
}

export interface PackageRollup {
  name: string
  ecosystem: string
  total_hosts: number
  version_count: number
  open_cves: number
  critical_cves: number
  fix_ready: boolean
  versions: PackageVersionGroup[]
}

export interface AttentionItem {
  id: string
  type: 'stale_host' | 'expiring_tls' | 'kev_finding' | 'feed_stale' | string
  severity: string
  title: string
  detail: string
  asset_id?: string
  hostname?: string
  vuln_id?: string
  created_at?: string
}

export interface JobRun {
  id: string
  job_name: string
  status: string
  items_processed: number
  duration_ms: number
  error?: string
  started_at: string
  finished_at?: string | null
  next_run_at?: string | null
}

export interface ReportJob {
  id: string
  format: 'xlsx' | 'csv' | string
  scope_label: string
  row_count: number
  actor_username: string
  filters?: Record<string, unknown>
  created_at: string
}

export interface ScanCredential {
  id: string
  name: string
  protocol: 'ssh' | 'winrm' | 'snmpv3' | string
  username: string
  port: number
  host_key_fp?: string
  tofu_enabled: boolean
  has_secret: boolean
  has_private_key: boolean
  created_by?: string
  created_at: string
  updated_at: string
}

export interface ScanTarget {
  id: string
  name: string
  targets: string[]
  protocol: string
  port: number
  credential_id?: string
  credential_name?: string
  schedule_cron?: string
  enabled: boolean
  last_run_at?: string | null
  last_status: string
  created_at: string
}

export interface ScanRun {
  id: string
  target_id: string
  target_name?: string
  status: string
  hosts_scanned: number
  items_ingested: number
  findings_matched: number
  error_summary?: string
  log_lines: string[]
  started_at: string
  finished_at?: string | null
}

export interface PostureCheckResult {
  check_id: string
  title: string
  category: string
  asset_id: string
  hostname: string
  status: 'pass' | 'fail' | 'unknown' | 'excepted' | string
  detail: string
  last_seen_at?: string | null
  excepted_until?: string | null
}

export interface PolicyException {
  id: string
  asset_id: string
  hostname?: string
  check_id: string
  reason: string
  requested_by: string
  approved_by: string
  expires_at: string
  created_at: string
}

export interface PostureSummary {
  score_pct: number
  pass_count: number
  fail_count: number
  unknown_count: number
  excepted_count: number
  checks: PostureCheckResult[]
  exceptions: PolicyException[]
}

export interface HostLabel {
  id: string
  name: string
  color: string
  description: string
  rule_field: string
  rule_op: string
  rule_value: string
  member_count: number
  created_at: string
}

export interface RepositorySummary {
  ecosystem: string
  source: string
  host_count: number
  hosts: string[]
  item_count: number
  health_note: string
}

export interface PatchCampaignTask {
  id: string
  campaign_id: string
  asset_id: string
  hostname: string
  ring: number
  package_name: string
  current_version: string
  target_version: string
  vuln_ids: string[]
  status: string
  output_log?: string
  updated_at: string
}

export interface PatchCampaign {
  id: string
  name: string
  mode: 'dry_run' | 'apply' | string
  status: string
  ring_strategy: string
  only_with_cves: boolean
  created_by: string
  approved_by?: string
  approved_at?: string | null
  started_at?: string | null
  finished_at?: string | null
  summary: string
  total_tasks: number
  patched_tasks: number
  failed_tasks: number
  tasks?: PatchCampaignTask[]
  created_at: string
}

export type NavTab =
  | 'overview'
  | 'search'
  | 'fleet'
  | 'packages'
  | 'findings'
  | 'patching'
  | 'posture'
  | 'scanner'
  | 'repos'
  | 'watchlist'
  | 'cve_db'
  | 'reports'
  | 'alerts'
  | 'automation'
  | 'enroll'
  | 'users'
  | 'settings'
  | 'audit'

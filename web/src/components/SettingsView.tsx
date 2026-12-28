import { useEffect, useState } from 'react'
import {
  Bell,
  CheckCircle2,
  Loader2,
  Mail,
  Palette,
  Plus,
  Send,
  Trash2,
  Upload,
} from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type {
  AlertRule,
  BrandingSettings,
  NotificationDelivery,
  SMTPSettings,
} from '../types'

interface SettingsViewProps {
  branding: BrandingSettings
  onBrandingUpdated: (b: BrandingSettings) => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

type SettingsTab = 'smtp' | 'channels' | 'branding'

function detectWebhookClient(url: string): string {
  const u = url.trim().toLowerCase()
  if (!u) return 'generic'
  if (u.includes('hooks.slack.com')) return 'slack'
  if (u.includes('discord.com/api/webhooks') || u.includes('discordapp.com/api/webhooks')) return 'discord'
  if (u.includes('webhook.office.com') || u.includes('logic.azure.com')) return 'teams'
  if (u.includes('mattermost')) return 'mattermost'
  if (u.includes('ntfy.sh') || u.includes('/ntfy')) return 'ntfy'
  return 'generic'
}

export function SettingsView({ branding, onBrandingUpdated, onToast }: SettingsViewProps) {
  const [subTab, setSubTab] = useState<SettingsTab>('smtp')
  const [smtp, setSmtp] = useState<SMTPSettings>({
    host: '',
    port: 587,
    tls_mode: 'starttls',
    username: '',
    password_set: false,
    from_address: '',
    from_name: 'HostSentry Alerts',
    default_recipients: [],
    digest_enabled: false,
    digest_hour: 8,
    cooldown_minutes: 30,
    enabled: false,
  })
  const [smtpPassword, setSmtpPassword] = useState('')
  const [recipientsText, setRecipientsText] = useState('')
  const [testTo, setTestTo] = useState('')
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)

  const [rules, setRules] = useState<AlertRule[]>([])
  const [deliveries, setDeliveries] = useState<NotificationDelivery[]>([])
  const [ruleForm, setRuleForm] = useState({
    name: '',
    channel: 'webhook',
    event_type: 'new_cve',
    min_severity: 'high',
    target_url: '',
    recipients: '',
    cooldown_minutes: 30,
  })

  const [brandForm, setBrandForm] = useState<BrandingSettings>(branding)

  useEffect(() => {
    setBrandForm(branding)
  }, [branding])

  const loadSettingsData = async () => {
    const [s, r, d] = await Promise.all([
      api.getSMTP().catch(() => null),
      api.getAlertRules().catch(() => []),
      api.getDeliveries().catch(() => []),
    ])
    if (s) {
      setSmtp(s)
      setRecipientsText((s.default_recipients || []).join(', '))
    }
    setRules(r)
    setDeliveries(d)
  }

  useEffect(() => {
    loadSettingsData()
  }, [])

  const handleSaveSMTP = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const recipients = recipientsText
        .split(',')
        .map((x) => x.trim())
        .filter(Boolean)
      const res = await api.saveSMTP({
        ...smtp,
        default_recipients: recipients,
        ...(smtpPassword ? { password: smtpPassword } : {}),
      })
      setSmtp(res)
      setSmtpPassword('')
      onToast('success', 'SMTP settings saved')
    } catch (err) {
      onToast('error', `Failed to save SMTP: ${(err as Error).message}`)
    } finally {
      setSaving(false)
    }
  }

  const handleTestSMTP = async () => {
    setTesting(true)
    try {
      const res = await api.testSMTP(testTo.trim() || undefined)
      onToast('success', res.message || 'Test email sent successfully')
      loadSettingsData()
    } catch (err) {
      onToast('error', `Test email failed: ${(err as Error).message}`)
    } finally {
      setTesting(false)
    }
  }

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createAlertRule({
        name: ruleForm.name.trim(),
        channel: ruleForm.channel,
        event_type: ruleForm.event_type,
        min_severity: ruleForm.min_severity,
        target_url: ruleForm.channel === 'webhook' ? ruleForm.target_url.trim() : undefined,
        webhook_format:
          ruleForm.channel === 'webhook' ? detectWebhookClient(ruleForm.target_url) : undefined,
        recipients:
          ruleForm.channel === 'email'
            ? ruleForm.recipients.split(',').map((x) => x.trim()).filter(Boolean)
            : undefined,
        cooldown_minutes: ruleForm.cooldown_minutes,
        enabled: true,
      })
      setRuleForm({
        name: '',
        channel: 'webhook',
        event_type: 'new_cve',
        min_severity: 'high',
        target_url: '',
        recipients: '',
        cooldown_minutes: 30,
      })
      onToast('success', 'Alert routing rule created')
      loadSettingsData()
    } catch (err) {
      onToast('error', `Failed to create rule: ${(err as Error).message}`)
    }
  }

  const handleDeleteRule = async (id: string) => {
    try {
      await api.deleteAlertRule(id)
      onToast('success', 'Rule deleted')
      loadSettingsData()
    } catch (err) {
      onToast('error', `Delete failed: ${(err as Error).message}`)
    }
  }

  const handleLogoUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    if (file.size > 512 * 1024) {
      onToast('error', 'Logo must be <= 512 KB')
      return
    }
    const reader = new FileReader()
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setBrandForm((prev) => ({ ...prev, logo_data_url: reader.result as string }))
      }
    }
    reader.readAsDataURL(file)
  }

  const handleSaveBranding = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      const updated = await api.saveBranding(brandForm)
      onBrandingUpdated(updated)
      onToast('success', 'Company branding saved and applied')
    } catch (err) {
      onToast('error', `Branding save failed: ${(err as Error).message}`)
    } finally {
      setSaving(false)
    }
  }

  const detectedFormat = detectWebhookClient(ruleForm.target_url)

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Platform Settings (Admin Only)</h2>
        <p className="text-xs text-slate-400">
          Configure outbound Email (SMTP), multi-channel alert routing, and Company Branding (CMS)
        </p>
      </div>

      {/* Sub-tabs */}
      <div className="flex flex-wrap gap-1.5 rounded-lg border border-slate-800 bg-slate-900/70 p-1.5 text-xs">
        {[
          { id: 'smtp' as SettingsTab, label: 'Email (SMTP) Alerts', icon: Mail },
          { id: 'channels' as SettingsTab, label: 'Alert Channels & Rules', icon: Bell },
          { id: 'branding' as SettingsTab, label: 'Company Branding (CMS)', icon: Palette },
        ].map((t) => {
          const Icon = t.icon
          const active = subTab === t.id
          return (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id)}
              className={`inline-flex items-center gap-2 rounded-md px-3.5 py-2 font-medium transition ${
                active
                  ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-inset ring-cyan-500/30'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {t.label}
            </button>
          )
        })}
      </div>

      {subTab === 'smtp' && (
        <form
          onSubmit={handleSaveSMTP}
          className="space-y-5 rounded-xl border border-slate-800 bg-slate-900/70 p-6"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Mail className="h-4 w-4 text-cyan-400" />
              SMTP Server Configuration
            </div>
            <label className="inline-flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={smtp.enabled}
                onChange={(e) => setSmtp({ ...smtp, enabled: e.target.checked })}
                className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-cyan-500"
              />
              Enable SMTP Alerts
            </label>
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label className="mb-1 block text-xs text-slate-400">SMTP Host</label>
              <input
                value={smtp.host}
                onChange={(e) => setSmtp({ ...smtp, host: e.target.value })}
                placeholder="smtp.office365.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Port</label>
              <input
                type="number"
                value={smtp.port}
                onChange={(e) => setSmtp({ ...smtp, port: parseInt(e.target.value, 10) || 587 })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">TLS Mode</label>
              <select
                value={smtp.tls_mode}
                onChange={(e) => setSmtp({ ...smtp, tls_mode: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="starttls">STARTTLS (587)</option>
                <option value="tls">Implicit TLS (465)</option>
                <option value="none">None (internal relay)</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Username</label>
              <input
                value={smtp.username}
                onChange={(e) => setSmtp({ ...smtp, username: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <div className="mb-1 flex items-center justify-between">
                <label className="text-xs text-slate-400">Password</label>
                {smtp.password_set && (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300">
                    <CheckCircle2 className="h-2.5 w-2.5" />
                    Saved
                  </span>
                )}
              </div>
              <input
                type="password"
                value={smtpPassword}
                onChange={(e) => setSmtpPassword(e.target.value)}
                placeholder={smtp.password_set ? 'Leave blank to keep' : 'Enter SMTP password'}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">From Address</label>
              <input
                type="email"
                value={smtp.from_address}
                onChange={(e) => setSmtp({ ...smtp, from_address: e.target.value })}
                placeholder="alerts@company.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">From Name</label>
              <input
                value={smtp.from_name}
                onChange={(e) => setSmtp({ ...smtp, from_name: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Cooldown (min)</label>
              <input
                type="number"
                min={0}
                value={smtp.cooldown_minutes}
                onChange={(e) =>
                  setSmtp({ ...smtp, cooldown_minutes: parseInt(e.target.value, 10) || 0 })
                }
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-400">
              Default Recipients (comma-separated emails)
            </label>
            <input
              value={recipientsText}
              onChange={(e) => setRecipientsText(e.target.value)}
              placeholder="secops@company.com, ops@company.com"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-800 pt-4">
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="email"
                value={testTo}
                onChange={(e) => setTestTo(e.target.value)}
                placeholder="Test recipient email"
                className="w-56 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <button
                type="button"
                onClick={handleTestSMTP}
                disabled={testing}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-semibold text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
                Send Test Email
              </button>
            </div>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              Save SMTP Settings
            </button>
          </div>
        </form>
      )}

      {subTab === 'channels' && (
        <div className="space-y-6">
          <form
            onSubmit={handleCreateRule}
            className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-5"
          >
            <div className="text-sm font-semibold text-white">Add Alert Routing Rule</div>
            <div className="grid gap-3 sm:grid-cols-4">
              <input
                required
                placeholder="Rule name"
                value={ruleForm.name}
                onChange={(e) => setRuleForm({ ...ruleForm, name: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <select
                value={ruleForm.channel}
                onChange={(e) => setRuleForm({ ...ruleForm, channel: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="webhook">Webhook (Slack/Teams/Discord/ntfy)</option>
                <option value="email">Email (SMTP)</option>
              </select>
              <select
                value={ruleForm.event_type}
                onChange={(e) => setRuleForm({ ...ruleForm, event_type: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="new_cve">New CVE Blast Radius</option>
                <option value="kev">CISA KEV Alert</option>
                <option value="host_down">Host Down / Stale</option>
                <option value="expiring_tls">Expiring TLS Cert</option>
              </select>
              <select
                value={ruleForm.min_severity}
                onChange={(e) => setRuleForm({ ...ruleForm, min_severity: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="critical">Critical only</option>
                <option value="high">High+</option>
                <option value="medium">Medium+</option>
                <option value="low">All (Low+)</option>
              </select>
            </div>
            {ruleForm.channel === 'webhook' ? (
              <div className="flex flex-wrap items-center gap-2">
                <input
                  required
                  placeholder="https://hooks.slack.com/services/..."
                  value={ruleForm.target_url}
                  onChange={(e) => setRuleForm({ ...ruleForm, target_url: e.target.value })}
                  className="min-w-[260px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
                <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1.5 text-[11px] font-semibold uppercase text-cyan-300">
                  Detected: {detectedFormat}
                </span>
              </div>
            ) : (
              <input
                required
                placeholder="Recipients (comma-separated emails)"
                value={ruleForm.recipients}
                onChange={(e) => setRuleForm({ ...ruleForm, recipients: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            )}
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Rule
            </button>
          </form>

          {/* Rules List */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
            <div className="border-b border-slate-800 px-5 py-3 text-sm font-semibold text-white">
              Active Rules ({rules.length})
            </div>
            <div className="divide-y divide-slate-800/80">
              {rules.length === 0 ? (
                <div className="px-5 py-8 text-center text-xs text-slate-500">
                  No routing rules configured yet.
                </div>
              ) : (
                rules.map((r) => (
                  <div key={r.id} className="flex items-center justify-between gap-3 px-5 py-3 text-xs">
                    <div>
                      <div className="font-semibold text-white">{r.name}</div>
                      <div className="text-[11px] text-slate-400">
                        {r.channel.toUpperCase()} {r.webhook_format ? `(${r.webhook_format})` : ''} · {r.event_type} · min {r.min_severity}
                      </div>
                    </div>
                    <button
                      onClick={() => handleDeleteRule(r.id)}
                      className="rounded-md border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Delivery Log */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
            <div className="border-b border-slate-800 px-5 py-3 text-sm font-semibold text-white">
              Recent Delivery Log ({deliveries.length})
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Time</th>
                    <th className="px-4 py-2.5">Channel</th>
                    <th className="px-4 py-2.5">Recipient</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Error</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {deliveries.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                        No outbound deliveries logged yet.
                      </td>
                    </tr>
                  ) : (
                    deliveries.slice(0, 30).map((d) => (
                      <tr key={d.id}>
                        <td className="px-4 py-2.5 text-slate-400">{formatRelativeTime(d.created_at)}</td>
                        <td className="px-4 py-2.5 uppercase text-slate-300">{d.channel}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">{d.recipient}</td>
                        <td className="px-4 py-2.5">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                              d.status === 'sent'
                                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                            }`}
                          >
                            {d.status}
                          </span>
                        </td>
                        <td className="max-w-xs truncate px-4 py-2.5 text-rose-300/80">
                          {d.error || '—'}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {subTab === 'branding' && (
        <form
          onSubmit={handleSaveBranding}
          className="space-y-5 rounded-xl border border-slate-800 bg-slate-900/70 p-6"
        >
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Palette className="h-4 w-4 text-cyan-400" />
            Company Branding (CMS)
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Company Name</label>
              <input
                value={brandForm.company_name}
                onChange={(e) => setBrandForm({ ...brandForm, company_name: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Product Name</label>
              <input
                value={brandForm.product_name}
                onChange={(e) => setBrandForm({ ...brandForm, product_name: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Report Title</label>
              <input
                value={brandForm.report_title}
                onChange={(e) => setBrandForm({ ...brandForm, report_title: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Primary Accent Color</label>
              <div className="flex items-center gap-2">
                <input
                  type="color"
                  value={brandForm.primary_color || '#06b6d4'}
                  onChange={(e) => setBrandForm({ ...brandForm, primary_color: e.target.value })}
                  className="h-9 w-12 cursor-pointer rounded border border-slate-700 bg-slate-950"
                />
                <input
                  value={brandForm.primary_color}
                  onChange={(e) => setBrandForm({ ...brandForm, primary_color: e.target.value })}
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
          </div>

          <div>
            <label className="mb-1 block text-xs text-slate-400">Report Footer</label>
            <input
              value={brandForm.report_footer}
              onChange={(e) => setBrandForm({ ...brandForm, report_footer: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-4 rounded-lg border border-slate-800 bg-slate-950/60 p-4">
            {brandForm.logo_data_url ? (
              <img
                src={brandForm.logo_data_url}
                alt="Logo preview"
                className="h-12 max-w-[160px] rounded bg-slate-900 object-contain p-1"
              />
            ) : (
              <div className="flex h-12 w-24 items-center justify-center rounded border border-dashed border-slate-700 text-[10px] text-slate-500">
                No logo
              </div>
            )}
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700">
              <Upload className="h-3.5 w-3.5" />
              Upload Logo (PNG/JPG/SVG ≤512 KB)
              <input
                type="file"
                accept="image/png,image/jpeg,image/svg+xml"
                onChange={handleLogoUpload}
                className="hidden"
              />
            </label>
            {brandForm.logo_data_url && (
              <button
                type="button"
                onClick={() => setBrandForm({ ...brandForm, logo_data_url: '' })}
                className="text-xs text-rose-300 hover:underline"
              >
                Remove
              </button>
            )}
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
            >
              {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
              Save Branding
            </button>
          </div>
        </form>
      )}
    </div>
  )
}

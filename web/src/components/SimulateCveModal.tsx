import { useState } from 'react'
import { AlertTriangle, Loader2, X, Zap } from 'lucide-react'
import { api } from '../api'
import type { SimulateCVEPayload } from '../types'

interface SimulateCveModalProps {
  open: boolean
  onClose: () => void
  onSuccess: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

const PRESETS: Record<string, Partial<SimulateCVEPayload>> = {
  openssl: {
    vuln_id: 'CVE-2026-99999',
    ecosystem: 'apk',
    distro: 'alpine',
    distro_release: '',
    package_name: 'openssl',
    version_scheme: 'apk',
    affected_range: '< 9.9.9-r0',
    fixed_version: '9.9.9-r0',
    cvss_score: 9.8,
    epss_score: 0.94,
    is_kev: true,
    severity: 'critical',
    summary: 'Simulated critical zero-day remote code execution in OpenSSL TLS handshake parser.',
  },
  nginx: {
    vuln_id: 'CVE-2026-88888',
    ecosystem: 'deb',
    distro: 'ubuntu',
    distro_release: '22.04',
    package_name: 'nginx',
    version_scheme: 'dpkg',
    affected_range: '< 9.9.0-1ubuntu1',
    fixed_version: '9.9.0-1ubuntu1',
    cvss_score: 9.1,
    epss_score: 0.87,
    is_kev: true,
    severity: 'critical',
    summary: 'Simulated HTTP/2 request smuggling & heap overflow in Nginx worker process.',
  },
  curl: {
    vuln_id: 'CVE-2026-77777',
    ecosystem: 'apk',
    distro: 'alpine',
    distro_release: '',
    package_name: 'curl',
    version_scheme: 'apk',
    affected_range: '< 99.0.0-r0',
    fixed_version: '99.0.0-r0',
    cvss_score: 8.8,
    epss_score: 0.72,
    is_kev: false,
    severity: 'high',
    summary: 'Simulated buffer overflow in curl SOCKS5 proxy hostname handling.',
  },
}

export function SimulateCveModal({
  open,
  onClose,
  onSuccess,
  onToast,
}: SimulateCveModalProps) {
  const [submitting, setSubmitting] = useState(false)
  const [form, setForm] = useState<SimulateCVEPayload>({
    vuln_id: 'CVE-2026-99999',
    source: 'simulated',
    ecosystem: 'apk',
    distro: '',
    distro_release: '',
    package_name: 'openssl',
    version_scheme: 'generic',
    affected_range: '< 9.9.9',
    fixed_version: '9.9.9',
    cvss_score: 9.8,
    epss_score: 0.94,
    is_kev: true,
    severity: 'critical',
    summary: 'Simulated critical zero-day remote code execution in OpenSSL TLS handshake parser.',
  })

  if (!open) return null

  const applyPreset = (key: string) => {
    const preset = PRESETS[key]
    if (!preset) return
    setForm((prev) => ({ ...prev, ...preset, source: 'simulated' }))
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      const res = await api.simulateAdvisory(form)
      const count =
        res.findings_count ??
        res.created_count ??
        res.affected_count ??
        res.findings_created ??
        0
      onToast(
        'info',
        `Blast radius computed for ${form.vuln_id}: ${count} affected host${count === 1 ? '' : 's'}`,
      )
      onSuccess()
      onClose()
    } catch (err) {
      onToast('error', `Simulation failed: ${(err as Error).message}`)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm" onClick={onClose} />
      <div className="relative z-10 w-full max-w-xl rounded-xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
          <div className="flex items-center gap-2.5">
            <span className="rounded-lg border border-rose-500/30 bg-rose-500/15 p-1.5 text-rose-300">
              <AlertTriangle className="h-4 w-4" />
            </span>
            <div>
              <h2 className="text-base font-semibold text-white">Simulate New CVE Drop</h2>
              <p className="text-xs text-slate-400">
                Runs instant reverse-index blast-radius match across all enrolled servers
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 p-6">
          <div className="flex items-center gap-2 text-xs">
            <span className="text-slate-400">Quick presets:</span>
            {Object.keys(PRESETS).map((k) => (
              <button
                key={k}
                type="button"
                onClick={() => applyPreset(k)}
                className="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-[11px] text-cyan-300 transition hover:bg-slate-700"
              >
                {k}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">CVE ID</label>
              <input
                required
                value={form.vuln_id}
                onChange={(e) => setForm({ ...form, vuln_id: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Package Name</label>
              <input
                required
                value={form.package_name}
                onChange={(e) => setForm({ ...form, package_name: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Ecosystem</label>
              <input
                value={form.ecosystem}
                onChange={(e) => setForm({ ...form, ecosystem: e.target.value })}
                placeholder="apk / deb / rpm / npm"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Fixed Version</label>
              <input
                value={form.fixed_version}
                onChange={(e) => setForm({ ...form, fixed_version: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">Severity</label>
              <select
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-300">CVSS Score</label>
              <input
                type="number"
                step="0.1"
                min="0"
                max="10"
                value={form.cvss_score}
                onChange={(e) => setForm({ ...form, cvss_score: parseFloat(e.target.value) || 0 })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex items-center gap-2">
            <input
              id="sim-kev"
              type="checkbox"
              checked={form.is_kev}
              onChange={(e) => setForm({ ...form, is_kev: e.target.checked })}
              className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-rose-500 focus:ring-rose-500"
            />
            <label htmlFor="sim-kev" className="text-xs text-slate-300">
              Mark as actively exploited (CISA KEV)
            </label>
          </div>

          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Summary</label>
            <textarea
              rows={2}
              value={form.summary}
              onChange={(e) => setForm({ ...form, summary: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="flex justify-end gap-2 border-t border-slate-800 pt-4">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-rose-500 px-4 py-2 text-xs font-semibold text-white transition hover:bg-rose-400 disabled:opacity-50"
            >
              {submitting ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Zap className="h-3.5 w-3.5" />
              )}
              Drop CVE &amp; Compute Blast Radius
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}

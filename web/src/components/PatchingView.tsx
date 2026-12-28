import { useCallback, useEffect, useState } from 'react'
import {
  CheckCircle2,
  Download,
  Loader2,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  StopCircle,
  Wrench,
  XCircle,
} from 'lucide-react'
import { api, downloadFile, formatRelativeTime } from '../api'
import type { Asset, PatchCampaign } from '../types'

interface PatchingViewProps {
  assets: Asset[]
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
  onRefresh: () => void
}

function campaignStatusBadge(status: string): string {
  switch (status.toLowerCase()) {
    case 'completed':
    case 'approved':
      return 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
    case 'running':
      return 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300'
    case 'pending_approval':
      return 'border-amber-500/30 bg-amber-500/15 text-amber-300'
    case 'aborted':
    case 'failed':
      return 'border-rose-500/30 bg-rose-500/15 text-rose-300'
    default:
      return 'border-slate-700 bg-slate-800 text-slate-300'
  }
}

export function PatchingView({ assets, onToast, onRefresh }: PatchingViewProps) {
  const [campaigns, setCampaigns] = useState<PatchCampaign[]>([])
  const [selected, setSelected] = useState<PatchCampaign | null>(null)
  const [loading, setLoading] = useState(true)
  const [creating, setCreating] = useState(false)
  const [exportingEvidence, setExportingEvidence] = useState(false)

  const [name, setName] = useState('')
  const [mode, setMode] = useState<'dry_run' | 'apply'>('dry_run')
  const [ringStrategy, setRingStrategy] = useState('canary_first')
  const [targetAssetId, setTargetAssetId] = useState('all')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const list = await api.getPatchCampaigns()
      setCampaigns(list)
      if (selected) {
        const refreshed = await api.getPatchCampaign(selected.id).catch(() => null)
        if (refreshed) setSelected(refreshed)
      }
    } catch (err) {
      onToast('error', `Failed to load patch campaigns: ${(err as Error).message}`)
    } finally {
      setLoading(false)
    }
  }, [onToast, selected])

  useEffect(() => {
    void load()
  }, [])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setCreating(true)
    try {
      const c = await api.createPatchCampaign({
        name: name.trim() || `CVE Patch Wave ${new Date().toISOString().slice(0, 10)}`,
        mode,
        ring_strategy: ringStrategy,
        only_with_cves: true,
        asset_ids: targetAssetId === 'all' ? [] : [targetAssetId],
      })
      onToast('success', `Created patch campaign "${c.name}" (${c.total_tasks} tasks)`)
      setName('')
      await load()
      const detail = await api.getPatchCampaign(c.id)
      setSelected(detail)
    } catch (err) {
      onToast('error', `Create failed: ${(err as Error).message}`)
    } finally {
      setCreating(false)
    }
  }

  const handleApprove = async (id: string) => {
    try {
      const c = await api.approvePatchCampaign(id)
      setSelected(c)
      onToast('success', 'Campaign approved for declarative Apply rollout')
      await load()
    } catch (err) {
      onToast('error', (err as Error).message)
    }
  }

  const handleRun = async (id: string) => {
    try {
      const c = await api.runPatchCampaign(id)
      setSelected(c)
      onToast('success', 'Dispatched declarative package upgrades to live agents')
      await load()
      onRefresh()
    } catch (err) {
      onToast('error', (err as Error).message)
    }
  }

  const handleAbort = async (id: string) => {
    try {
      const c = await api.abortPatchCampaign(id)
      setSelected(c)
      onToast('info', 'Campaign aborted')
      await load()
    } catch (err) {
      onToast('error', (err as Error).message)
    }
  }

  const handleDownloadEvidence = async () => {
    setExportingEvidence(true)
    try {
      await downloadFile('/api/v1/evidence/export', `patchguard-evidence-${new Date().toISOString().slice(0, 10)}.zip`)
      onToast('success', 'Downloaded Ed25519-signed Audit Evidence ZIP')
    } catch (err) {
      onToast('error', `Evidence export failed: ${(err as Error).message}`)
    } finally {
      setExportingEvidence(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Enterprise Patch Management</h2>
          <p className="text-xs text-slate-400">
            Zero-arbitrary-shell declarative remediation: Dry-Run → Approve → Canary Ring → Live Agent Upgrade → Auto-Verify.
          </p>
        </div>
        <button
          type="button"
          onClick={handleDownloadEvidence}
          disabled={exportingEvidence}
          className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
        >
          {exportingEvidence ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
          Export Signed Evidence ZIP
        </button>
      </div>

      {/* Create Campaign */}
      <form onSubmit={handleCreate} className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 md:grid-cols-5">
        <div className="md:col-span-2">
          <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">Campaign Name</label>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Critical OpenSSL & Kernel Wave"
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>
        <div>
          <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">Target Scope</label>
          <select
            value={targetAssetId}
            onChange={(e) => setTargetAssetId(e.target.value)}
            className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="all">All Servers ({assets.length})</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.hostname} ({a.open_findings ?? 0} open)
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-[11px] font-medium uppercase tracking-wider text-slate-400">Mode &amp; Ring</label>
          <div className="mt-1 flex gap-1.5">
            <select
              value={mode}
              onChange={(e) => setMode(e.target.value as 'dry_run' | 'apply')}
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="dry_run">Dry-Run</option>
              <option value="apply">Apply</option>
            </select>
            <select
              value={ringStrategy}
              onChange={(e) => setRingStrategy(e.target.value)}
              className="w-1/2 rounded-lg border border-slate-700 bg-slate-950 px-2 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            >
              <option value="canary_first">Canary Ring</option>
              <option value="all_at_once">All Rings</option>
            </select>
          </div>
        </div>
        <div className="flex items-end">
          <button
            type="submit"
            disabled={creating}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            {creating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
            Plan Fix-Ready Wave
          </button>
        </div>
      </form>

      <div className="grid gap-5 lg:grid-cols-12">
        {/* Campaigns List */}
        <div className="space-y-2.5 lg:col-span-5">
          {loading && campaigns.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center text-xs text-slate-400">
              <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-cyan-400" />
              Loading patch campaigns...
            </div>
          ) : campaigns.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center text-xs text-slate-400">
              <Wrench className="mx-auto mb-2 h-6 w-6 text-cyan-400" />
              No patch campaigns yet. Plan a Dry-Run wave from open Fix-Ready CVEs above.
            </div>
          ) : (
            campaigns.map((c) => (
              <button
                key={c.id}
                type="button"
                onClick={() => api.getPatchCampaign(c.id).then(setSelected)}
                className={`w-full rounded-xl border p-4 text-left transition ${
                  selected?.id === c.id
                    ? 'border-cyan-500/50 bg-cyan-500/10'
                    : 'border-slate-800 bg-slate-900/70 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-white">{c.name}</span>
                  <span className={`rounded border px-2 py-0.5 text-[10px] font-semibold uppercase ${campaignStatusBadge(c.status)}`}>
                    {c.status.replace('_', ' ')}
                  </span>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-slate-400">
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
                    {c.mode}
                  </span>
                  <span>{c.total_tasks} fix-ready pkg(s)</span>
                  <span className="text-emerald-300">{c.patched_tasks} done</span>
                  {c.failed_tasks > 0 && <span className="text-rose-300">{c.failed_tasks} failed</span>}
                  <span>{formatRelativeTime(c.created_at)}</span>
                </div>
              </button>
            ))
          )}
        </div>

        {/* Selected Campaign Detail */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 lg:col-span-7">
          {!selected ? (
            <div className="py-16 text-center text-xs text-slate-400">
              Select a patch campaign to inspect allowlisted package tasks, approve, or dispatch.
            </div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-base font-semibold text-white">{selected.name}</h3>
                  <p className="text-xs text-slate-400">
                    Created by {selected.created_by || 'console'} · Strategy: {selected.ring_strategy}
                    {selected.approved_by ? ` · Approved by ${selected.approved_by}` : ''}
                  </p>
                </div>
                <div className="flex flex-wrap gap-2">
                  {(selected.status === 'draft' || selected.status === 'pending_approval') && (
                    <button
                      type="button"
                      onClick={() => handleApprove(selected.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25"
                    >
                      <CheckCircle2 className="h-3.5 w-3.5" />
                      Approve Apply
                    </button>
                  )}
                  {(selected.status === 'approved' || selected.status === 'draft') && (
                    <button
                      type="button"
                      onClick={() => handleRun(selected.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
                    >
                      <Play className="h-3.5 w-3.5" />
                      Dispatch to Agents
                    </button>
                  )}
                  {selected.status === 'running' && (
                    <button
                      type="button"
                      onClick={() => handleAbort(selected.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-200 hover:bg-rose-500/25"
                    >
                      <StopCircle className="h-3.5 w-3.5" />
                      Abort
                    </button>
                  )}
                </div>
              </div>

              <div className="max-h-[420px] overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                      <th className="py-2 pr-3">Ring</th>
                      <th className="py-2 pr-3">Host / Package</th>
                      <th className="py-2 pr-3">Version Upgrade</th>
                      <th className="py-2 pr-3">CVEs</th>
                      <th className="py-2 text-right">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(selected.tasks || []).map((t) => (
                      <tr key={t.id}>
                        <td className="py-2.5 pr-3 font-mono text-slate-400">R{t.ring}</td>
                        <td className="py-2.5 pr-3">
                          <div className="font-semibold text-white">{t.hostname}</div>
                          <div className="font-mono text-cyan-300">{t.package_name}</div>
                        </td>
                        <td className="py-2.5 pr-3 font-mono">
                          <span className="text-rose-300">{t.current_version}</span>
                          <span className="mx-1 text-slate-500">→</span>
                          <span className="text-emerald-300">{t.target_version}</span>
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300">
                          {(t.vuln_ids || []).slice(0, 3).join(', ')}
                        </td>
                        <td className="py-2.5 text-right">
                          <span className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[10px] uppercase text-slate-200">
                            {t.status === 'failed' ? (
                              <XCircle className="h-3 w-3 text-rose-400" />
                            ) : t.status === 'patched' || t.status === 'already_fixed' || t.status === 'dry_run_ok' ? (
                              <ShieldCheck className="h-3 w-3 text-emerald-400" />
                            ) : (
                              <ShieldAlert className="h-3 w-3 text-cyan-400" />
                            )}
                            {t.status}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

import { useCallback, useEffect, useState } from 'react'
import { AlertTriangle, CheckCircle2, HelpCircle, Loader2, ShieldCheck, XCircle } from 'lucide-react'
import { api } from '../api'
import type { PostureSummary } from '../types'

interface PoliciesViewProps {
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

export function PoliciesView({ onToast }: PoliciesViewProps) {
  const [data, setData] = useState<PostureSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [statusFilter, setStatusFilter] = useState('all')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getPosture()
      setData(res)
    } catch (err) {
      onToast('error', `Failed to load posture scorecard: ${(err as Error).message}`)
    } finally {
      setLoading(false)
    }
  }, [onToast])

  useEffect(() => {
    void load()
  }, [load])

  const checks = (data?.checks || []).filter((c) => statusFilter === 'all' || c.status === statusFilter)

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Read-Only Compliance Scorecard</h2>
          <p className="text-xs text-slate-400">
            Typed Go posture checks across the fleet. Endpoints unseen for &gt;36h automatically flip to Unknown (never falsely green).
          </p>
        </div>
        {data && (
          <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-4 py-2 text-right">
            <div className="text-[11px] uppercase tracking-wider text-cyan-300">Fleet Compliance</div>
            <div className="text-2xl font-bold text-white">{data.score_pct}%</div>
          </div>
        )}
      </div>

      {data && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'pass' ? 'all' : 'pass')}
            className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-left"
          >
            <div className="text-xs text-emerald-300">Passing</div>
            <div className="mt-1 text-2xl font-bold text-white">{data.pass_count}</div>
          </button>
          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'fail' ? 'all' : 'fail')}
            className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-left"
          >
            <div className="text-xs text-rose-300">Failing</div>
            <div className="mt-1 text-2xl font-bold text-white">{data.fail_count}</div>
          </button>
          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'unknown' ? 'all' : 'unknown')}
            className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-left"
          >
            <div className="text-xs text-amber-300">Unknown (&gt;36h / Missing)</div>
            <div className="mt-1 text-2xl font-bold text-white">{data.unknown_count}</div>
          </button>
          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'excepted' ? 'all' : 'excepted')}
            className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 p-3 text-left"
          >
            <div className="text-xs text-cyan-300">Excepted</div>
            <div className="mt-1 text-2xl font-bold text-white">{data.excepted_count}</div>
          </button>
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        {loading ? (
          <div className="py-12 text-center text-xs text-slate-400">
            <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-cyan-400" />
            Evaluating fleet compliance checks...
          </div>
        ) : checks.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-400">
            <ShieldCheck className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
            No posture checks match the current filter.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">Host</th>
                  <th className="px-4 py-3">Policy Check</th>
                  <th className="px-4 py-3">Category</th>
                  <th className="px-4 py-3">Detail</th>
                  <th className="px-4 py-3 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {checks.map((c, idx) => (
                  <tr key={`${c.asset_id}-${c.check_id}-${idx}`} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-semibold text-white">{c.hostname}</td>
                    <td className="px-4 py-3 text-slate-200">{c.title}</td>
                    <td className="px-4 py-3 text-slate-400">{c.category}</td>
                    <td className="px-4 py-3 text-slate-300">{c.detail}</td>
                    <td className="px-4 py-3 text-right">
                      <span
                        className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          c.status === 'pass'
                            ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
                            : c.status === 'fail'
                              ? 'border-rose-500/30 bg-rose-500/15 text-rose-300'
                              : c.status === 'excepted'
                                ? 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300'
                                : 'border-amber-500/30 bg-amber-500/15 text-amber-300'
                        }`}
                      >
                        {c.status === 'pass' && <CheckCircle2 className="h-3 w-3" />}
                        {c.status === 'fail' && <XCircle className="h-3 w-3" />}
                        {c.status === 'unknown' && <HelpCircle className="h-3 w-3" />}
                        {c.status === 'excepted' && <AlertTriangle className="h-3 w-3" />}
                        {c.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

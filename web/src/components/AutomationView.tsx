import { useEffect, useState } from 'react'
import { Clock, Loader2, Play } from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type { JobRun } from '../types'

interface AutomationViewProps {
  canRun: boolean
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

export function AutomationView({ canRun, onToast }: AutomationViewProps) {
  const [jobs, setJobs] = useState<JobRun[]>([])
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState<string | null>(null)

  const load = () => {
    setLoading(true)
    api
      .getJobs()
      .then(setJobs)
      .catch(() => setJobs([]))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
  }, [])

  const handleRun = async (name: string) => {
    setRunning(name)
    try {
      const res = await api.runJob(name)
      onToast('success', res.message || `Triggered job "${name}"`)
      load()
    } catch (err) {
      onToast('error', `Job trigger failed: ${(err as Error).message}`)
    } finally {
      setRunning(null)
    }
  }

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-white">Automation &amp; Jobs Console</h2>
        <p className="text-xs text-slate-400">
          Monitor scheduled feed syncs, OSV batch checks, and background tasks with 1-click Run Now
        </p>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        {loading ? (
          <div className="flex items-center justify-center py-12 text-xs text-slate-400">
            <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
            Loading job history...
          </div>
        ) : jobs.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-400">
            <Clock className="mx-auto mb-2 h-7 w-7 text-slate-600" />
            No scheduled jobs recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/60 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Job Name</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Items</th>
                  <th className="px-4 py-3">Duration</th>
                  <th className="px-4 py-3">Last Run</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {jobs.map((j) => (
                  <tr key={j.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono font-semibold text-white">{j.job_name}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${
                          j.status === 'ok' || j.status === 'success'
                            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                            : j.status === 'running'
                              ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
                              : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                        }`}
                      >
                        {j.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{j.items_processed}</td>
                    <td className="px-4 py-3 font-mono text-slate-400">{j.duration_ms} ms</td>
                    <td className="px-4 py-3 text-slate-400">{formatRelativeTime(j.started_at)}</td>
                    <td className="px-4 py-3 text-right">
                      {canRun && (
                        <button
                          onClick={() => handleRun(j.job_name)}
                          disabled={running === j.job_name}
                          className="inline-flex items-center gap-1 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
                        >
                          {running === j.job_name ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Play className="h-3 w-3" />
                          )}
                          Run Now
                        </button>
                      )}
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

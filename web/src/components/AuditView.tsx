import { ScrollText } from 'lucide-react'
import { formatRelativeTime } from '../api'
import type { AuditLog } from '../types'

interface AuditViewProps {
  logs: AuditLog[]
}

export function AuditView({ logs }: AuditViewProps) {
  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-white">Audit Trail</h2>
        <p className="text-xs text-slate-400">
          Append-only record of agent enrollments, on-demand scans, CVE drops, feed syncs, and finding state transitions
        </p>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3">Time</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Action</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {logs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-12 text-center text-slate-400">
                    <ScrollText className="mx-auto mb-2 h-7 w-7 text-slate-600" />
                    No audit events recorded yet.
                  </td>
                </tr>
              ) : (
                logs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30">
                    <td className="whitespace-nowrap px-4 py-3 text-slate-400">
                      {formatRelativeTime(log.created_at)}
                    </td>
                    <td className="px-4 py-3">
                      <span className="font-mono text-slate-200">{log.actor_id}</span>
                      <span className="ml-1.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-slate-400">
                        {log.actor_type}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono font-semibold text-cyan-300">
                      {log.action}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {log.resource_type}
                      {log.resource_id ? `:${log.resource_id.slice(0, 8)}` : ''}
                    </td>
                    <td className="max-w-md truncate px-4 py-3 font-mono text-[11px] text-slate-400">
                      {log.details ? JSON.stringify(log.details) : '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}

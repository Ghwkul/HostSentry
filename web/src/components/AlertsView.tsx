import { useState } from 'react'
import { Bell, CheckCircle2, Loader2 } from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type { Notification } from '../types'
import { SeverityBadge } from './SeverityBadge'

interface AlertsViewProps {
  notifications: Notification[]
  onRefresh: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

export function AlertsView({ notifications, onRefresh, onToast }: AlertsViewProps) {
  const [ackingId, setAckingId] = useState<string | null>(null)
  const unacked = notifications.filter((n) => !n.acked).length

  const handleAck = async (n: Notification) => {
    setAckingId(n.id)
    try {
      await api.ackNotification(n.id)
      onToast('success', `Acknowledged alert: ${n.title}`)
      onRefresh()
    } catch (err) {
      onToast('error', `Ack failed: ${(err as Error).message}`)
    } finally {
      setAckingId(null)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-white">Alerts &amp; Notifications</h2>
          <p className="text-xs text-slate-400">
            Anti-flood grouped blast-radius alerts streamed in real time via SSE · {unacked} unacknowledged
          </p>
        </div>
      </div>

      {notifications.length === 0 ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 py-14 text-center text-sm text-slate-400">
          <Bell className="mx-auto mb-2 h-7 w-7 text-slate-600" />
          No alerts have fired yet.
        </div>
      ) : (
        <div className="space-y-3">
          {notifications.map((n) => (
            <div
              key={n.id}
              className={`flex flex-wrap items-start justify-between gap-4 rounded-xl border p-4 transition ${
                n.acked
                  ? 'border-slate-800/70 bg-slate-900/40 opacity-75'
                  : 'border-slate-700 bg-slate-900/90'
              }`}
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={n.severity} />
                  {n.vuln_id && (
                    <span className="font-mono text-xs font-semibold text-cyan-300">
                      {n.vuln_id}
                    </span>
                  )}
                  {n.affected_count > 0 && (
                    <span className="rounded-md border border-rose-500/30 bg-rose-500/15 px-2 py-0.5 text-[11px] font-semibold text-rose-200">
                      Blast radius: {n.affected_count} host{n.affected_count === 1 ? '' : 's'}
                    </span>
                  )}
                  <span className="text-xs text-slate-500">
                    {formatRelativeTime(n.created_at)}
                  </span>
                </div>
                <h3 className="mt-2 text-sm font-semibold text-white">{n.title}</h3>
                <p className="mt-1 text-xs text-slate-300">{n.message}</p>
              </div>
              <div className="shrink-0">
                {n.acked ? (
                  <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    Acked
                  </span>
                ) : (
                  <button
                    onClick={() => handleAck(n)}
                    disabled={ackingId === n.id}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
                  >
                    {ackingId === n.id ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <CheckCircle2 className="h-3.5 w-3.5" />
                    )}
                    Acknowledge
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

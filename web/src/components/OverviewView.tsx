import {
  Activity,
  AlertTriangle,
  Bell,
  Server,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  ArrowUpRight,
} from 'lucide-react'
import { formatRelativeTime } from '../api'
import type { AttentionItem, DashboardSummary, NavTab } from '../types'
import { SeverityBadge } from './SeverityBadge'

interface OverviewViewProps {
  summary: DashboardSummary
  attention?: AttentionItem[]
  sseConnected: boolean
  onNavigate: (tab: NavTab) => void
  onOpenSimulate: () => void
}

export function OverviewView({
  summary,
  attention = [],
  sseConnected,
  onNavigate,
  onOpenSimulate,
}: OverviewViewProps) {
  const totalSev = Math.max(
    1,
    summary.critical_findings +
      summary.high_findings +
      summary.medium_findings +
      summary.low_findings,
  )

  const osEntries = Object.entries(summary.os_distribution).sort((a, b) => b[1] - a[1])
  const totalOs = Math.max(
    1,
    osEntries.reduce((acc, [, v]) => acc + v, 0),
  )

  const cards = [
    {
      label: 'Total Servers',
      value: summary.total_assets,
      sub: `${summary.online_assets} online right now`,
      icon: Server,
      accent: 'text-cyan-400',
      ring: 'border-cyan-500/20 bg-cyan-500/10',
      tab: 'fleet' as NavTab,
    },
    {
      label: 'Online Agents',
      value: summary.online_assets,
      sub:
        summary.total_assets > 0
          ? `${Math.round((summary.online_assets / summary.total_assets) * 100)}% fleet connected`
          : 'Waiting for enrollment',
      icon: Wifi,
      accent: 'text-emerald-400',
      ring: 'border-emerald-500/20 bg-emerald-500/10',
      tab: 'fleet' as NavTab,
    },
    {
      label: 'Critical / KEV CVEs',
      value: summary.critical_findings,
      sub: `${summary.kev_findings} actively exploited (CISA KEV)`,
      icon: ShieldAlert,
      accent: 'text-rose-400',
      ring: 'border-rose-500/20 bg-rose-500/10',
      tab: 'findings' as NavTab,
    },
    {
      label: 'Unacked Alerts',
      value: summary.unacked_alerts,
      sub: `${summary.open_findings} total open findings`,
      icon: Bell,
      accent: 'text-amber-400',
      ring: 'border-amber-500/20 bg-amber-500/10',
      tab: 'alerts' as NavTab,
    },
  ]

  const feedStaleItem = attention.find((it) => it.type === 'feed_stale')
  const nonFeedAttention = attention.filter((it) => it.type !== 'feed_stale')

  return (
    <div className="space-y-6">
      {/* Feed Freshness / Stale Banner */}
      {feedStaleItem && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
            <span className="font-semibold">{feedStaleItem.title}:</span>
            <span className="text-amber-100/90">{feedStaleItem.detail}</span>
          </div>
          <button
            onClick={() => onNavigate('automation')}
            className="rounded-md border border-amber-400/40 bg-amber-500/20 px-2.5 py-1 font-semibold hover:bg-amber-500/30"
          >
            Open Automation
          </button>
        </div>
      )}

      {/* Header Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-gradient-to-r from-slate-900 via-slate-900 to-cyan-950/30 p-5">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="text-lg font-semibold text-white">Executive Security Posture</h2>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                sseConnected
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  sseConnected ? 'animate-pulse bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              {sseConnected ? 'Live SSE Stream' : 'Reconnecting'}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Continuous outbound-only multi-OS monitoring with instant reverse-index CVE blast-radius detection.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={onOpenSimulate}
            className="inline-flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3.5 py-2 text-xs font-semibold text-rose-200 transition hover:bg-rose-500/25"
          >
            <AlertTriangle className="h-3.5 w-3.5" />
            Simulate New CVE Drop
          </button>
          <button
            onClick={() => onNavigate('enroll')}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
          >
            Enroll Server
            <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {cards.map((card) => {
          const Icon = card.icon
          return (
            <button
              key={card.label}
              onClick={() => onNavigate(card.tab)}
              className="group flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-left transition hover:border-slate-700 hover:bg-slate-900"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  {card.label}
                </span>
                <span className={`rounded-lg border p-2 ${card.ring}`}>
                  <Icon className={`h-4 w-4 ${card.accent}`} />
                </span>
              </div>
              <div className="mt-4">
                <div className="text-3xl font-bold tracking-tight text-white">
                  {card.value}
                </div>
                <div className="mt-1 text-xs text-slate-400 group-hover:text-slate-300">
                  {card.sub}
                </div>
              </div>
            </button>
          )
        })}
      </div>

      {/* Needs Attention Strip */}
      {nonFeedAttention.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5" />
              Needs Attention ({nonFeedAttention.length})
            </div>
            <button
              onClick={() => onNavigate('fleet')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Inspect Fleet
            </button>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {nonFeedAttention.slice(0, 6).map((item) => (
              <div
                key={item.id}
                className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <SeverityBadge severity={item.severity} />
                  <span className="font-mono text-[10px] uppercase text-slate-500">
                    {item.type.replace('_', ' ')}
                  </span>
                </div>
                <div className="mt-2 font-semibold text-slate-100">{item.title}</div>
                <div className="mt-0.5 truncate text-[11px] text-slate-400">{item.detail}</div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Middle Row: Severity Bar + OS Distribution */}
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">Open Findings Severity Breakdown</h3>
            <span className="text-xs text-slate-400">{summary.open_findings} open</span>
          </div>

          <div className="mt-4 flex h-4 w-full overflow-hidden rounded-full bg-slate-800">
            {summary.critical_findings > 0 && (
              <div
                className="bg-rose-500 transition-all"
                style={{ width: `${(summary.critical_findings / totalSev) * 100}%` }}
                title={`Critical: ${summary.critical_findings}`}
              />
            )}
            {summary.high_findings > 0 && (
              <div
                className="bg-orange-500 transition-all"
                style={{ width: `${(summary.high_findings / totalSev) * 100}%` }}
                title={`High: ${summary.high_findings}`}
              />
            )}
            {summary.medium_findings > 0 && (
              <div
                className="bg-amber-400 transition-all"
                style={{ width: `${(summary.medium_findings / totalSev) * 100}%` }}
                title={`Medium: ${summary.medium_findings}`}
              />
            )}
            {summary.low_findings > 0 && (
              <div
                className="bg-sky-500 transition-all"
                style={{ width: `${(summary.low_findings / totalSev) * 100}%` }}
                title={`Low: ${summary.low_findings}`}
              />
            )}
          </div>

          <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              { label: 'Critical', val: summary.critical_findings, color: 'bg-rose-500' },
              { label: 'High', val: summary.high_findings, color: 'bg-orange-500' },
              { label: 'Medium', val: summary.medium_findings, color: 'bg-amber-400' },
              { label: 'Low', val: summary.low_findings, color: 'bg-sky-500' },
            ].map((item) => (
              <div
                key={item.label}
                className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3"
              >
                <div className="flex items-center gap-2 text-xs text-slate-400">
                  <span className={`h-2 w-2 rounded-full ${item.color}`} />
                  {item.label}
                </div>
                <div className="mt-1 text-xl font-bold text-white">{item.val}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 lg:col-span-2">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">OS Distribution</h3>
            <Activity className="h-4 w-4 text-slate-500" />
          </div>
          {osEntries.length === 0 ? (
            <div className="mt-6 flex flex-col items-center justify-center py-6 text-center text-xs text-slate-500">
              <Server className="mb-2 h-6 w-6 text-slate-600" />
              No endpoints reported yet.
            </div>
          ) : (
            <div className="mt-4 space-y-3">
              {osEntries.map(([os, count]) => (
                <div key={os}>
                  <div className="mb-1 flex items-center justify-between text-xs">
                    <span className="font-medium capitalize text-slate-200">{os}</span>
                    <span className="text-slate-400">
                      {count} ({Math.round((count / totalOs) * 100)}%)
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-cyan-500/80 transition-all"
                      style={{ width: `${(count / totalOs) * 100}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent Blast-Radius Alerts */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <h3 className="text-sm font-semibold text-white">Recent Blast-Radius Alerts</h3>
          <button
            onClick={() => onNavigate('alerts')}
            className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
          >
            View all alerts
          </button>
        </div>
        {summary.recent_alerts.length === 0 ? (
          <div className="flex items-center justify-center gap-2 px-5 py-10 text-sm text-slate-400">
            <ShieldCheck className="h-5 w-5 text-emerald-400" />
            All clear — no recent blast-radius alerts.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {summary.recent_alerts.slice(0, 6).map((alert) => (
              <div
                key={alert.id}
                className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 transition hover:bg-slate-800/40"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={alert.severity} />
                    {alert.vuln_id && (
                      <span className="font-mono text-xs text-cyan-300">{alert.vuln_id}</span>
                    )}
                    <span className="text-sm font-medium text-slate-100">{alert.title}</span>
                  </div>
                  <p className="mt-0.5 truncate text-xs text-slate-400">{alert.message}</p>
                </div>
                <div className="flex items-center gap-3 text-xs">
                  {alert.affected_count > 0 && (
                    <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 font-medium text-slate-200">
                      {alert.affected_count} host{alert.affected_count === 1 ? '' : 's'}
                    </span>
                  )}
                  <span className="text-slate-500">{formatRelativeTime(alert.created_at)}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

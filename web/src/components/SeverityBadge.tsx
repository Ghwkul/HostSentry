interface SeverityBadgeProps {
  severity: string
  className?: string
}

const STYLES: Record<string, string> = {
  critical: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  high: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  low: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  info: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
}

export function SeverityBadge({ severity, className = '' }: SeverityBadgeProps) {
  const key = (severity || 'info').toLowerCase()
  const style = STYLES[key] ?? STYLES.info
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide ${style} ${className}`}
    >
      {key}
    </span>
  )
}

export function KEVBadge() {
  return (
    <span className="inline-flex items-center rounded-md border border-fuchsia-500/40 bg-fuchsia-500/15 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-wider text-fuchsia-300">
      KEV
    </span>
  )
}

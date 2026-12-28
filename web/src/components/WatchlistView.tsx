import { useEffect, useState } from 'react'
import { Eye, Loader2, Plus, Trash2 } from 'lucide-react'
import { api } from '../api'
import type { WatchlistItem } from '../types'

interface WatchlistViewProps {
  canWrite: boolean
  onSelectCve: (cve: string) => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

const STATE_STYLES: Record<string, string> = {
  'Fix ready': 'border-cyan-500/30 bg-cyan-500/15 text-cyan-200',
  Resolved: 'border-emerald-500/30 bg-emerald-500/15 text-emerald-200',
  'Awaiting vendor': 'border-amber-500/30 bg-amber-500/15 text-amber-200',
  'Awaiting repo': 'border-orange-500/30 bg-orange-500/15 text-orange-200',
  'Awaiting advisory': 'border-slate-600 bg-slate-800 text-slate-300',
}

export function WatchlistView({ canWrite, onSelectCve, onToast }: WatchlistViewProps) {
  const [items, setItems] = useState<WatchlistItem[]>([])
  const [loading, setLoading] = useState(true)
  const [vulnId, setVulnId] = useState('')
  const [label, setLabel] = useState('')
  const [notes, setNotes] = useState('')
  const [adding, setAdding] = useState(false)

  const load = () => {
    setLoading(true)
    api
      .getWatchlist()
      .then(setItems)
      .catch(() => setItems([]))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
  }, [])

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!vulnId.trim()) return
    setAdding(true)
    try {
      await api.addWatchlist({
        vuln_id: vulnId.trim().toUpperCase(),
        label: label.trim() || undefined,
        notes: notes.trim() || undefined,
      })
      setVulnId('')
      setLabel('')
      setNotes('')
      onToast('success', 'Added CVE to watchlist')
      load()
    } catch (err) {
      onToast('error', `Add failed: ${(err as Error).message}`)
    } finally {
      setAdding(false)
    }
  }

  const handleDelete = async (id: string) => {
    try {
      await api.deleteWatchlist(id)
      onToast('success', 'Removed from watchlist')
      load()
    } catch (err) {
      onToast('error', `Remove failed: ${(err as Error).message}`)
    }
  }

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-semibold text-white">CVE Watchlist</h2>
        <p className="text-xs text-slate-400">
          Pin urgent zero-days and track honest remediation waiting states across your fleet
        </p>
      </div>

      {canWrite && (
        <form
          onSubmit={handleAdd}
          className="grid gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4 sm:grid-cols-4"
        >
          <input
            required
            value={vulnId}
            onChange={(e) => setVulnId(e.target.value)}
            placeholder="CVE-2021-44228"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Label (e.g. Log4Shell)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <input
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Optional notes"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={adding}
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
          >
            {adding ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
            Pin CVE
          </button>
        </form>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        {loading ? (
          <div className="flex items-center justify-center py-12 text-xs text-slate-400">
            <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
            Loading watchlist...
          </div>
        ) : items.length === 0 ? (
          <div className="py-12 text-center text-xs text-slate-400">
            <Eye className="mx-auto mb-2 h-7 w-7 text-slate-600" />
            No CVEs pinned yet. Add an urgent CVE above to track waiting states.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {items.map((w) => (
              <div
                key={w.id}
                className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 hover:bg-slate-800/30"
              >
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      onClick={() => onSelectCve(w.vuln_id)}
                      className="font-mono text-sm font-semibold text-cyan-300 hover:underline"
                    >
                      {w.vuln_id}
                    </button>
                    {w.label && (
                      <span className="text-xs font-medium text-slate-200">{w.label}</span>
                    )}
                    <span
                      className={`rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        STATE_STYLES[w.state] ?? STATE_STYLES['Awaiting advisory']
                      }`}
                    >
                      {w.state}
                    </span>
                  </div>
                  {w.notes && <p className="mt-1 text-xs text-slate-400">{w.notes}</p>}
                </div>
                <div className="flex items-center gap-4 text-xs">
                  <span className="text-slate-300">
                    {w.affected_hosts} affected host{w.affected_hosts === 1 ? '' : 's'}
                  </span>
                  <span className="text-cyan-300">{w.fix_ready_hosts} fix ready</span>
                  {canWrite && (
                    <button
                      onClick={() => handleDelete(w.id)}
                      className="rounded-md border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}

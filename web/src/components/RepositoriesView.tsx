import { useCallback, useEffect, useState } from 'react'
import { FolderGit2, Loader2, Plus, Tag, Trash2 } from 'lucide-react'
import { api } from '../api'
import type { HostLabel, RepositorySummary } from '../types'

interface RepositoriesViewProps {
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

export function RepositoriesView({ onToast }: RepositoriesViewProps) {
  const [repos, setRepos] = useState<RepositorySummary[]>([])
  const [labels, setLabels] = useState<HostLabel[]>([])
  const [loading, setLoading] = useState(true)

  const [lName, setLName] = useState('')
  const [lField, setLField] = useState('distro')
  const [lValue, setLValue] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [r, l] = await Promise.all([api.getRepositories(), api.getHostLabels()])
      setRepos(r)
      setLabels(l)
    } catch (err) {
      onToast('error', `Failed to load repositories/labels: ${(err as Error).message}`)
    } finally {
      setLoading(false)
    }
  }, [onToast])

  useEffect(() => {
    void load()
  }, [load])

  const handleAddLabel = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.createHostLabel({
        name: lName,
        rule_field: lField,
        rule_op: 'contains',
        rule_value: lValue,
      })
      onToast('success', `Created dynamic host label "${lName}"`)
      setLName('')
      setLValue('')
      await load()
    } catch (err) {
      onToast('error', (err as Error).message)
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-lg font-semibold text-white">Repositories &amp; Dynamic Host Labels</h2>
        <p className="text-xs text-slate-400">
          Inspect package ecosystems/sources across servers (including ESM/EOL warnings) and manage auto-evaluated host groups.
        </p>
      </div>

      {/* Dynamic Host Labels */}
      <div className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Tag className="h-4 w-4 text-cyan-400" />
          Dynamic Host Labels ({labels.length})
        </div>
        <form onSubmit={handleAddLabel} className="grid gap-2.5 sm:grid-cols-4">
          <input
            type="text"
            required
            value={lName}
            onChange={(e) => setLName(e.target.value)}
            placeholder="Label Name (e.g. Ubuntu Fleet)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <select
            value={lField}
            onChange={(e) => setLField(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="distro">Distro</option>
            <option value="os_family">OS Family</option>
            <option value="env">Environment</option>
            <option value="internet_exposed">Internet Exposed</option>
            <option value="critical_findings">Has Critical CVEs</option>
          </select>
          <input
            type="text"
            required
            value={lValue}
            onChange={(e) => setLValue(e.target.value)}
            placeholder="Match Value (e.g. ubuntu)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400"
          >
            <Plus className="h-3.5 w-3.5" />
            Add Auto-Label
          </button>
        </form>

        <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {labels.map((l) => (
            <div key={l.id} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2.5 text-xs">
              <div>
                <div className="flex items-center gap-2 font-semibold text-white">
                  <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: l.color || '#06b6d4' }} />
                  {l.name}
                  <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                    {l.member_count} host(s)
                  </span>
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-400">
                  {l.rule_field} {l.rule_op} "{l.rule_value}"
                </div>
              </div>
              <button
                type="button"
                onClick={() => api.deleteHostLabel(l.id).then(load)}
                className="rounded p-1.5 text-rose-300 hover:bg-rose-500/15"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* Package Repositories */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="flex items-center gap-2 border-b border-slate-800 px-4 py-3 text-sm font-semibold text-white">
          <FolderGit2 className="h-4 w-4 text-cyan-400" />
          Discovered Package Sources &amp; Ecosystems ({repos.length})
        </div>
        {loading ? (
          <div className="py-10 text-center text-xs text-slate-400">
            <Loader2 className="mx-auto mb-2 h-5 w-5 animate-spin text-cyan-400" />
            Aggregating repositories...
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3">Ecosystem</th>
                  <th className="px-4 py-3">Source / OS Channel</th>
                  <th className="px-4 py-3">Hosts</th>
                  <th className="px-4 py-3">Packages</th>
                  <th className="px-4 py-3 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {repos.map((r, i) => (
                  <tr key={`${r.ecosystem}-${r.source}-${i}`} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono font-semibold text-cyan-300">{r.ecosystem}</td>
                    <td className="px-4 py-3 text-white">{r.source}</td>
                    <td className="px-4 py-3 text-slate-300">
                      {r.host_count} ({(r.hosts || []).slice(0, 3).join(', ')})
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{r.item_count}</td>
                    <td className="px-4 py-3 text-right">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                          r.health_note.includes('Warning')
                            ? 'border-amber-500/30 bg-amber-500/15 text-amber-300'
                            : 'border-emerald-500/30 bg-emerald-500/15 text-emerald-300'
                        }`}
                      >
                        {r.health_note}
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

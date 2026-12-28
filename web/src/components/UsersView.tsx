import { useState } from 'react'
import {
  ChevronDown,
  KeyRound,
  Loader2,
  Plus,
  ShieldCheck,
  Trash2,
  UserCheck,
  UserX,
  X,
} from 'lucide-react'
import { api, formatRelativeTime } from '../api'
import type { AuthUser, UserRole } from '../types'

interface UsersViewProps {
  users: AuthUser[]
  currentUser: AuthUser
  onRefresh: () => void
  onToast: (type: 'success' | 'error' | 'info', msg: string) => void
}

const ROLE_OPTIONS: { value: UserRole; label: string; desc: string }[] = [
  { value: 'admin', label: 'Admin', desc: 'Full access (*), users, SMTP, branding, tokens, delete, reports' },
  { value: 'sec_analyst', label: 'Security Analyst', desc: 'Read, triage findings, watchlist, sync/simulate, reports' },
  { value: 'patch_operator', label: 'Patch Operator', desc: 'Read, trigger Scan Now, reports' },
  { value: 'patch_approver', label: 'Patch Approver', desc: 'Read, approve exceptions/campaigns, reports' },
  { value: 'auditor', label: 'Auditor', desc: 'Read-only, audit trail, reports' },
  { value: 'viewer', label: 'Viewer', desc: 'Read-only posture & Report Export (CSV/XLSX)' },
]

export function UsersView({ users, currentUser, onRefresh, onToast }: UsersViewProps) {
  const [createOpen, setCreateOpen] = useState(false)
  const [resetTarget, setResetTarget] = useState<AuthUser | null>(null)
  const [menuId, setMenuId] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const [newForm, setNewForm] = useState({
    username: '',
    email: '',
    full_name: '',
    role: 'viewer' as UserRole,
    password: '',
  })
  const [newPassword, setNewPassword] = useState('')

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    try {
      await api.createUser(newForm)
      onToast('success', `Created user "${newForm.username}" (${newForm.role})`)
      setNewForm({ username: '', email: '', full_name: '', role: 'viewer', password: '' })
      setCreateOpen(false)
      onRefresh()
    } catch (err) {
      onToast('error', `Create user failed: ${(err as Error).message}`)
    } finally {
      setSaving(false)
    }
  }

  const handleRoleChange = async (user: AuthUser, role: string) => {
    try {
      await api.updateUser(user.id, { role })
      onToast('success', `Updated ${user.username} role to ${role}`)
      onRefresh()
    } catch (err) {
      onToast('error', `Role update failed: ${(err as Error).message}`)
    }
  }

  const handleToggleStatus = async (user: AuthUser) => {
    const next = user.status === 'active' ? 'disabled' : 'active'
    setMenuId(null)
    try {
      await api.updateUser(user.id, { status: next })
      onToast('success', `${user.username} marked ${next}`)
      onRefresh()
    } catch (err) {
      onToast('error', `Status update failed: ${(err as Error).message}`)
    }
  }

  const handleDelete = async (user: AuthUser) => {
    setMenuId(null)
    if (user.id === currentUser.id) {
      onToast('error', 'You cannot delete your own active account')
      return
    }
    if (!window.confirm(`Delete user "${user.username}"?`)) return
    try {
      await api.deleteUser(user.id)
      onToast('success', `Deleted user "${user.username}"`)
      onRefresh()
    } catch (err) {
      onToast('error', `Delete failed: ${(err as Error).message}`)
    }
  }

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!resetTarget) return
    setSaving(true)
    try {
      await api.resetUserPassword(resetTarget.id, newPassword)
      onToast('success', `Password reset for "${resetTarget.username}"`)
      setResetTarget(null)
      setNewPassword('')
    } catch (err) {
      onToast('error', `Reset failed: ${(err as Error).message}`)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">User Management &amp; RBAC</h2>
          <p className="text-xs text-slate-400">
            Manage platform accounts, assign 6-role permissions, and reset passwords securely
          </p>
        </div>
        <button
          onClick={() => setCreateOpen(true)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
        >
          <Plus className="h-3.5 w-3.5" />
          Create User
        </button>
      </div>

      {/* Users Table */}
      <div className="overflow-visible rounded-xl border border-slate-800 bg-slate-900/70">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 uppercase tracking-wider text-slate-400">
                <th className="px-4 py-3 font-medium">User</th>
                <th className="px-4 py-3 font-medium">Role</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Last Login</th>
                <th className="px-4 py-3 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {users.map((u) => (
                <tr key={u.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3">
                    <div className="font-semibold text-white">
                      {u.username}
                      {u.id === currentUser.id && (
                        <span className="ml-2 rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] text-cyan-300">
                          you
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-400">{u.email}</div>
                  </td>
                  <td className="px-4 py-3">
                    <select
                      value={u.role}
                      disabled={u.id === currentUser.id}
                      onChange={(e) => handleRoleChange(u, e.target.value)}
                      className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200 focus:border-cyan-500 focus:outline-none disabled:opacity-60"
                    >
                      {ROLE_OPTIONS.map((r) => (
                        <option key={r.value} value={r.value}>
                          {r.label}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        u.status === 'active'
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                          : 'border-slate-700 bg-slate-800 text-slate-400'
                      }`}
                    >
                      {u.status}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-slate-400">
                    {formatRelativeTime(u.last_login_at)}
                  </td>
                  <td className="relative px-4 py-3 text-right">
                    <div className="inline-block text-left">
                      <button
                        onClick={() => setMenuId(menuId === u.id ? null : u.id)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700"
                      >
                        Actions
                        <ChevronDown className="h-3.5 w-3.5" />
                      </button>
                      {menuId === u.id && (
                        <div className="absolute right-4 z-30 mt-1 w-44 rounded-lg border border-slate-700 bg-slate-900 py-1 shadow-xl">
                          <button
                            onClick={() => {
                              setMenuId(null)
                              setResetTarget(u)
                              setNewPassword('')
                            }}
                            className="flex w-full items-center gap-2 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800"
                          >
                            <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                            Reset Password
                          </button>
                          <button
                            onClick={() => handleToggleStatus(u)}
                            disabled={u.id === currentUser.id}
                            className="flex w-full items-center gap-2 px-3 py-2 text-xs text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                          >
                            {u.status === 'active' ? (
                              <>
                                <UserX className="h-3.5 w-3.5 text-amber-400" />
                                Disable User
                              </>
                            ) : (
                              <>
                                <UserCheck className="h-3.5 w-3.5 text-emerald-400" />
                                Enable User
                              </>
                            )}
                          </button>
                          <button
                            onClick={() => handleDelete(u)}
                            disabled={u.id === currentUser.id}
                            className="flex w-full items-center gap-2 px-3 py-2 text-xs text-rose-300 hover:bg-rose-500/10 disabled:opacity-40"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Delete User
                          </button>
                        </div>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* 6-Role RBAC Reference Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
          <ShieldCheck className="h-4 w-4 text-cyan-400" />
          6-Role RBAC Permission Matrix
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {ROLE_OPTIONS.map((r) => (
            <div
              key={r.value}
              className="rounded-lg border border-slate-800 bg-slate-950/60 p-3"
            >
              <div className="font-mono text-xs font-semibold text-cyan-300">{r.value}</div>
              <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{r.desc}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Create User Modal */}
      {createOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm" onClick={() => setCreateOpen(false)} />
          <div className="relative z-10 w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-semibold text-white">Create User Account</h3>
              <button onClick={() => setCreateOpen(false)} className="text-slate-400 hover:text-white">
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCreate} className="mt-4 space-y-3">
              <input
                required
                placeholder="Username"
                value={newForm.username}
                onChange={(e) => setNewForm({ ...newForm, username: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <input
                required
                type="email"
                placeholder="Email"
                value={newForm.email}
                onChange={(e) => setNewForm({ ...newForm, email: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <input
                placeholder="Full name (optional)"
                value={newForm.full_name}
                onChange={(e) => setNewForm({ ...newForm, full_name: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <select
                value={newForm.role}
                onChange={(e) => setNewForm({ ...newForm, role: e.target.value as UserRole })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              >
                {ROLE_OPTIONS.map((r) => (
                  <option key={r.value} value={r.value}>
                    {r.label} ({r.value})
                  </option>
                ))}
              </select>
              <input
                required
                type="password"
                minLength={8}
                placeholder="Initial password (min 8 chars)"
                value={newForm.password}
                onChange={(e) => setNewForm({ ...newForm, password: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  Create
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reset Password Modal */}
      {resetTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
          <div className="fixed inset-0 bg-slate-950/75 backdrop-blur-sm" onClick={() => setResetTarget(null)} />
          <div className="relative z-10 w-full max-w-sm rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-2xl">
            <h3 className="text-sm font-semibold text-white">
              Reset Password — {resetTarget.username}
            </h3>
            <form onSubmit={handleResetPassword} className="mt-4 space-y-3">
              <input
                required
                type="password"
                minLength={8}
                placeholder="New password (min 8 chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
              />
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setResetTarget(null)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-50"
                >
                  {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                  Reset
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}

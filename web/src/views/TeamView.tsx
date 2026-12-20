import React, { useEffect, useState } from 'react'
import { Plus, Trash2, Users, X } from 'lucide-react'
import { api, UserAccount } from '../api'

interface Props {
  currentUserId: string
}

export function TeamView({ currentUserId }: Props) {
  const [users, setUsers] = useState<UserAccount[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const [showCreate, setShowCreate] = useState(false)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('member')

  const load = async () => {
    setError('')
    try {
      setUsers(await api.listUsers())
    } catch (e) {
      setError((e as Error).message)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNotice('')
    try {
      await api.createUser({ email, name, password, role })
      setShowCreate(false)
      setName('')
      setEmail('')
      setPassword('')
      setRole('member')
      setNotice('User account created.')
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleRoleChange = async (u: UserAccount, nextRole: string) => {
    setError('')
    try {
      await api.updateUserRole(u.id, nextRole)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  const handleDelete = async (u: UserAccount) => {
    if (!confirm(`Delete user "${u.email}"? This revokes all their sessions and project memberships.`)) return
    setError('')
    try {
      await api.deleteUser(u.id)
      await load()
    } catch (err) {
      setError((err as Error).message)
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Team</h1>
          <p className="page-desc">
            Manage organization accounts. Admins have access to all projects; members access projects they are explicitly assigned to.
          </p>
        </div>
        <button className="btn btn-primary" onClick={() => setShowCreate(true)}>
          <Plus size={14} /> Add user
        </button>
      </div>

      {error && <div className="alert err">{error}</div>}
      {notice && <div className="alert ok">{notice}</div>}

      <div className="card">
        <div className="table-scroll">
          {users.length === 0 ? (
            <div className="empty">
              <div className="empty-icon"><Users size={18} /></div>
              <div className="empty-title">No users</div>
            </div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>User</th>
                  <th>Organization role</th>
                  <th>Created</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div style={{ fontWeight: 500 }}>
                        {u.name} {u.id === currentUserId && <span className="tag" style={{ marginLeft: 6 }}>You</span>}
                      </div>
                      <div className="hint mono">{u.email}</div>
                    </td>
                    <td style={{ width: 170 }}>
                      <select
                        className="select-clean"
                        value={u.role}
                        onChange={(e) => handleRoleChange(u, e.target.value)}
                      >
                        <option value="admin">Admin</option>
                        <option value="member">Member</option>
                      </select>
                    </td>
                    <td className="hint">{new Date(u.created_at).toLocaleDateString()}</td>
                    <td style={{ textAlign: 'right' }}>
                      {u.id !== currentUserId && (
                        <button className="btn btn-ghost btn-icon-sm" title="Delete user" onClick={() => handleDelete(u)}>
                          <Trash2 size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {showCreate && (
        <div className="overlay" onClick={() => setShowCreate(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="drawer-head">
              <div className="drawer-title">Add user</div>
              <button className="btn btn-ghost btn-icon-sm" aria-label="Close" onClick={() => setShowCreate(false)}><X size={16} /></button>
            </div>
            <form style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }} onSubmit={handleCreate}>
              <div className="drawer-body form-stack">
                <div className="field">
                  <label className="label">Full name</label>
                  <input className="input" required autoFocus placeholder="Jordan Lee" value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Email</label>
                  <input className="input" type="email" required placeholder="jordan@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
                </div>
                <div className="field">
                  <label className="label">Initial password</label>
                  <input className="input" type="password" required minLength={8} placeholder="At least 8 characters" value={password} onChange={(e) => setPassword(e.target.value)} />
                  <span className="hint">The user can change their password from their account menu after signing in.</span>
                </div>
                <div className="field">
                  <label className="label">Organization role</label>
                  <select className="select-clean" value={role} onChange={(e) => setRole(e.target.value)}>
                    <option value="member">Member (project-scoped access)</option>
                    <option value="admin">Admin (full access to all projects and users)</option>
                  </select>
                </div>
              </div>
              <div className="drawer-foot">
                <button type="button" className="btn" onClick={() => setShowCreate(false)}>Cancel</button>
                <button type="submit" className="btn btn-primary">Create user</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}

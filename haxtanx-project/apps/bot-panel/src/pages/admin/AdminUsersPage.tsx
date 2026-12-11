import { useCallback, useEffect, useState } from 'react';
import {
  isFullOwner,
  type AuthenticatedUser,
  type UserAccountStatus
} from '@haxtanx/shared';
import { AlertIcon, RefreshIcon } from '../../components/Icons';
import { UserStatusBadge } from '../../components/StatusBadges';
import {
  fetchAdminUsers,
  grantFullOwnerRole,
  PanelApiError,
  revokeFullOwnerRole,
  updateAdminUserStatus
} from '../../lib/api';

export function AdminUsersPage() {
  const [users, setUsers] = useState<AuthenticatedUser[]>([]);
  const [statusFilter, setStatusFilter] = useState<string>('');
  const [roleFilter, setRoleFilter] = useState<string>('');
  const [reasonInput, setReasonInput] = useState('');
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ tone: 'emerald' | 'rose'; text: string } | null>(null);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchAdminUsers({
        page: 1,
        pageSize: 50,
        status: statusFilter || undefined,
        role: roleFilter || undefined
      });
      setUsers(res.items);
    } catch (err) {
      setBanner({
        tone: 'rose',
        text: err instanceof PanelApiError ? err.message : 'Unable to load user directory.'
      });
    } finally {
      setLoading(false);
    }
  }, [statusFilter, roleFilter]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const handleStatusChange = async (userId: string, nextStatus: UserAccountStatus) => {
    setBanner(null);
    try {
      const res = await updateAdminUserStatus(userId, nextStatus, reasonInput.trim() || undefined);
      setUsers((prev) => prev.map((u) => (u.id === userId ? res.user : u)));
      setBanner({
        tone: 'emerald',
        text: `Updated user status to "${nextStatus}" (audit logged).`
      });
    } catch (err) {
      setBanner({
        tone: 'rose',
        text: err instanceof PanelApiError ? `${err.code}: ${err.message}` : 'Status update failed.'
      });
    }
  };

  const handleToggleFullOwner = async (target: AuthenticatedUser) => {
    setBanner(null);
    const hasOwner = isFullOwner(target.roles);
    try {
      const res = hasOwner
        ? await revokeFullOwnerRole(target.id, reasonInput.trim() || undefined)
        : await grantFullOwnerRole(target.id, reasonInput.trim() || undefined);
      setUsers((prev) => prev.map((u) => (u.id === target.id ? res.user : u)));
      setBanner({
        tone: 'emerald',
        text: hasOwner
          ? `Revoked Full Owner role from ${target.username || target.id}.`
          : `Granted Full Owner role to ${target.username || target.id}.`
      });
    } catch (err) {
      setBanner({
        tone: 'rose',
        text: err instanceof PanelApiError ? `${err.code}: ${err.message}` : 'Role update failed.'
      });
    }
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Full Owner RBAC
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
            Users & Role Administration
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadUsers()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
        >
          <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </header>

      {banner && (
        <div
          role="status"
          className={`rounded-xl border p-4 flex items-center gap-2.5 text-xs ${
            banner.tone === 'emerald'
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-500'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-400'
          }`}
        >
          <AlertIcon className="h-4 w-4 shrink-0" />
          <span>{banner.text}</span>
        </div>
      )}

      <div className="rounded-xl border hx-border hx-surface p-4 flex flex-wrap items-center gap-3">
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter users by account status"
          className="rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary"
        >
          <option value="">All Statuses</option>
          <option value="active">Active</option>
          <option value="suspended">Suspended</option>
          <option value="disabled">Disabled</option>
        </select>

        <select
          value={roleFilter}
          onChange={(e) => setRoleFilter(e.target.value)}
          aria-label="Filter users by role"
          className="rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary"
        >
          <option value="">All Roles</option>
          <option value="customer">Customer</option>
          <option value="full_owner">Full Owner</option>
        </select>

        <input
          type="text"
          value={reasonInput}
          onChange={(e) => setReasonInput(e.target.value)}
          placeholder="Optional audit reason for next action..."
          className="flex-1 min-w-[220px] rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary"
        />
      </div>

      <div className="rounded-xl border hx-border hx-surface overflow-hidden">
        {loading ? (
          <div className="p-10 text-center text-sm hx-text-secondary">Loading accounts...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b hx-border hx-elevated font-mono uppercase hx-text-muted">
                  <th className="py-3 px-4">User</th>
                  <th className="py-3 px-4">Identity</th>
                  <th className="py-3 px-4">Roles</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y hx-border">
                {users.map((u) => {
                  const owner = isFullOwner(u.roles);
                  return (
                    <tr key={u.id}>
                      <td className="py-3.5 px-4">
                        <p className="font-semibold hx-text-primary">{u.name || 'Unnamed'}</p>
                        <p className="font-mono text-[11px] hx-text-muted">@{u.username || '—'}</p>
                      </td>
                      <td className="py-3.5 px-4 font-mono hx-text-secondary">
                        <p>{u.email || '—'}</p>
                        <p className="text-[11px] hx-text-muted">{u.phoneNumber || ''}</p>
                      </td>
                      <td className="py-3.5 px-4 font-mono hx-text-primary">
                        {u.roles.join(', ')}
                      </td>
                      <td className="py-3.5 px-4">
                        <UserStatusBadge status={u.accountStatus} />
                      </td>
                      <td className="py-3.5 px-4 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          <select
                            aria-label={`Change status for ${u.username || u.id}`}
                            value={u.accountStatus}
                            onChange={(e) =>
                              void handleStatusChange(u.id, e.target.value as UserAccountStatus)
                            }
                            className="rounded border hx-border hx-elevated px-2 py-1 text-[11px] font-mono hx-text-primary"
                          >
                            <option value="active">active</option>
                            <option value="suspended">suspended</option>
                            <option value="disabled">disabled</option>
                          </select>
                          <button
                            type="button"
                            onClick={() => void handleToggleFullOwner(u)}
                            className={`px-2.5 py-1 rounded border text-[11px] font-semibold cursor-pointer ${
                              owner
                                ? 'border-amber-500/40 text-amber-500 hover:bg-amber-500/10'
                                : 'border-emerald-500/40 text-emerald-500 hover:bg-emerald-500/10'
                            }`}
                          >
                            {owner ? 'Revoke Owner' : 'Grant Owner'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

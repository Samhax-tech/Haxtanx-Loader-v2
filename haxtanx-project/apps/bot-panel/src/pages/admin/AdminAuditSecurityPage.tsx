import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  ROLE_PERMISSIONS,
  SYSTEM_ROLES,
  type AuditLogRecord
} from '@haxtanx/shared';
import { RefreshIcon } from '../../components/Icons';
import {
  fetchAdminAuditLogs,
  fetchAdminStatus,
  PanelApiError,
  type AdminStatusDto
} from '../../lib/api';

export function AdminAuditLogsPage() {
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [actionFilter, setActionFilter] = useState('');
  const [targetTypeFilter, setTargetTypeFilter] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAdminAuditLogs({
        page,
        pageSize: 25,
        action: actionFilter.trim() || undefined,
        targetType: targetTypeFilter.trim() || undefined
      });
      setLogs(res.items);
      setTotalPages(Math.max(1, res.meta.totalPages));
    } catch (err) {
      setError(err instanceof PanelApiError ? err.message : 'Unable to fetch audit logs.');
    } finally {
      setLoading(false);
    }
  }, [page, actionFilter, targetTypeFilter]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const handleFilterSubmit = (event: FormEvent) => {
    event.preventDefault();
    setPage(1);
    void loadLogs();
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Strictly Append-Only Ledger
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
            Audit Logs
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadLogs()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
        >
          <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </header>

      <form
        onSubmit={handleFilterSubmit}
        className="rounded-xl border hx-border hx-surface p-4 flex flex-wrap items-center gap-3"
      >
        <input
          type="text"
          value={actionFilter}
          onChange={(e) => setActionFilter(e.target.value)}
          placeholder="Filter action (e.g. admin.role_granted)"
          className="flex-1 min-w-[200px] rounded-lg border hx-border hx-elevated px-3 py-2 text-xs font-mono hx-text-primary"
        />
        <input
          type="text"
          value={targetTypeFilter}
          onChange={(e) => setTargetTypeFilter(e.target.value)}
          placeholder="Target type (e.g. user, bot, session)"
          className="w-56 rounded-lg border hx-border hx-elevated px-3 py-2 text-xs font-mono hx-text-primary"
        />
        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
        >
          Apply Filters
        </button>
      </form>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
          {error}
        </div>
      )}

      <div className="rounded-xl border hx-border hx-surface overflow-hidden">
        {loading ? (
          <div className="p-10 text-center text-sm hx-text-secondary">Loading audit ledger...</div>
        ) : logs.length === 0 ? (
          <div className="p-10 text-center text-xs hx-text-secondary">No matching entries.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b hx-border hx-elevated font-mono uppercase hx-text-muted">
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">Action</th>
                  <th className="py-3 px-4">Target</th>
                  <th className="py-3 px-4">Actor User ID</th>
                  <th className="py-3 px-4">IP</th>
                </tr>
              </thead>
              <tbody className="divide-y hx-border font-mono">
                {logs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="py-3 px-4 hx-text-muted whitespace-nowrap">
                      {new Date(entry.createdAt).toLocaleString()}
                    </td>
                    <td className="py-3 px-4 text-emerald-500">{entry.action}</td>
                    <td className="py-3 px-4 hx-text-primary">
                      {entry.targetType}
                      {entry.targetId ? `:${entry.targetId.slice(0, 8)}` : ''}
                    </td>
                    <td className="py-3 px-4 hx-text-secondary">
                      {entry.actorUserId ? entry.actorUserId.slice(0, 12) : 'system'}
                    </td>
                    <td className="py-3 px-4 hx-text-muted">{entry.ipAddress ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="flex items-center justify-between text-xs font-mono hx-text-secondary">
        <span>
          Page {page} of {totalPages}
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            className="px-3 py-1.5 rounded border hx-border hx-surface disabled:opacity-50 cursor-pointer"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="px-3 py-1.5 rounded border hx-border hx-surface disabled:opacity-50 cursor-pointer"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}

export function AdminSecurityPage() {
  const [status, setStatus] = useState<AdminStatusDto | null>(null);

  useEffect(() => {
    void fetchAdminStatus()
      .then(setStatus)
      .catch(() => undefined);
  }, []);

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <header>
        <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
          Security Architecture
        </p>
        <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
          RBAC & Control-Plane Information
        </h1>
      </header>

      <section className="rounded-xl border hx-border hx-surface p-6 space-y-3 text-xs">
        <h2 className="font-display text-base font-bold hx-text-primary">
          MAIN_OWNER_WHATSAPP_IDENTITY Policy
        </h2>
        <p className="hx-text-secondary leading-relaxed">
          Configured:{' '}
          <strong className="font-mono hx-text-primary">
            {status?.mainOwnerWhatsAppIdentity.configured ? 'Yes' : 'No'}
          </strong>{' '}
          · Status:{' '}
          <strong className="font-mono text-emerald-500">
            {status?.mainOwnerWhatsAppIdentity.verificationStatus ?? 'unverified_metadata_only'}
          </strong>
          . WhatsApp JID metadata is strictly non-authoritative and never bypasses PostgreSQL
          role verification.
        </p>
      </section>

      <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {[SYSTEM_ROLES.CUSTOMER, SYSTEM_ROLES.FULL_OWNER].map((role) => (
          <div key={role} className="rounded-xl border hx-border hx-surface p-5 space-y-3">
            <h2 className="font-display text-base font-bold hx-text-primary font-mono">{role}</h2>
            <ul className="space-y-1 text-xs font-mono hx-text-secondary">
              {(ROLE_PERMISSIONS[role] ?? []).map((perm) => (
                <li key={perm} className="rounded border hx-border hx-elevated px-2.5 py-1.5">
                  {perm}
                </li>
              ))}
            </ul>
          </div>
        ))}
      </section>
    </div>
  );
}

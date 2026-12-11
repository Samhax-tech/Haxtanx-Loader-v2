import { useCallback, useEffect, useMemo, useState } from 'react';
import type { AuditLogRecord, AuthenticatedUser, BotResource } from '@haxtanx/shared';
import { RefreshIcon } from '../../components/Icons';
import { WsStatusBadge } from '../../components/StatusBadges';
import {
  fetchAdminAuditLogs,
  fetchAdminBots,
  fetchAdminStatus,
  fetchAdminUsers,
  PanelApiError,
  type AdminStatusDto
} from '../../lib/api';
import { Link } from '../../lib/router';
import { useBotWebSocket, type WsSubscriptionRequest } from '../../lib/ws';

export function AdminOverviewPage() {
  const [adminStatus, setAdminStatus] = useState<AdminStatusDto | null>(null);
  const [users, setUsers] = useState<AuthenticatedUser[]>([]);
  const [userTotal, setUserTotal] = useState(0);
  const [bots, setBots] = useState<BotResource[]>([]);
  const [botTotal, setBotTotal] = useState(0);
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusRes, usersRes, botsRes, auditRes] = await Promise.all([
        fetchAdminStatus(),
        fetchAdminUsers({ page: 1, pageSize: 10 }),
        fetchAdminBots({ page: 1, pageSize: 10 }),
        fetchAdminAuditLogs({ page: 1, pageSize: 10 })
      ]);
      setAdminStatus(statusRes);
      setUsers(usersRes.items);
      setUserTotal(usersRes.meta.total);
      setBots(botsRes.items);
      setBotTotal(botsRes.meta.total);
      setLogs(auditRes.items);
    } catch (err) {
      setError(err instanceof PanelApiError ? err.message : 'Unable to load admin overview.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const wsSubs = useMemo<WsSubscriptionRequest[]>(() => [{ channel: 'admin:bots' }], []);
  const ws = useBotWebSocket({
    enabled: true,
    subscriptions: wsSubs
  });

  return (
    <div className="mx-auto max-w-7xl space-y-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Full Owner Control Plane
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
            Platform Overview
          </h1>
        </div>
        <div className="flex items-center gap-2.5">
          <WsStatusBadge status={ws.status} />
          <button
            type="button"
            onClick={() => void loadOverview()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
          >
            <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-400">
          {error}
        </div>
      )}

      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border hx-border hx-surface p-5">
          <p className="text-xs font-mono uppercase hx-text-muted">Registered Accounts</p>
          <p className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary mt-2">
            {userTotal}
          </p>
          <Link
            to="/admin/users"
            className="inline-block text-xs text-emerald-500 font-medium mt-2 hover:underline"
          >
            Manage users →
          </Link>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5">
          <p className="text-xs font-mono uppercase hx-text-muted">Global Bot Instances</p>
          <p className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary mt-2">
            {botTotal}
          </p>
          <Link
            to="/admin/bots"
            className="inline-block text-xs text-emerald-500 font-medium mt-2 hover:underline"
          >
            Manage fleet →
          </Link>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5">
          <p className="text-xs font-mono uppercase hx-text-muted">RBAC Enforcement</p>
          <p className="font-mono text-xl font-bold text-emerald-500 mt-2">
            {adminStatus?.rbacEnforced ? 'ACTIVE (PG + WS)' : 'Checking...'}
          </p>
          <p className="text-[11px] font-mono hx-text-muted mt-1">
            Module: {adminStatus?.module ?? '@haxtanx/admin'}
          </p>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5">
          <p className="text-xs font-mono uppercase hx-text-muted">Main Owner WhatsApp ID</p>
          <p className="font-mono text-sm font-bold hx-text-primary mt-2">
            {adminStatus?.mainOwnerWhatsAppIdentity.configured ? 'Configured' : 'Unset'}
          </p>
          <p className="text-[11px] font-mono hx-text-muted mt-1">
            {adminStatus?.mainOwnerWhatsAppIdentity.verificationStatus ?? 'unverified_metadata_only'}
          </p>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-bold hx-text-primary">
              Recent Global Bot Stream (admin:bots)
            </h2>
            <span className="text-[11px] font-mono hx-text-muted">
              {ws.events.length} events
            </span>
          </div>
          {ws.events.length === 0 ? (
            <p className="text-xs hx-text-muted">
              Listening on authenticated <code>admin:bots</code> channel...
            </p>
          ) : (
            <ul className="space-y-1.5 font-mono text-xs max-h-56 overflow-y-auto">
              {ws.events.map((evt) => (
                <li
                  key={evt.id}
                  className="rounded border hx-border hx-elevated px-3 py-2 flex items-center justify-between gap-2"
                >
                  <span className="text-emerald-500">{evt.eventType}</span>
                  <span className="hx-text-secondary truncate flex-1">
                    {evt.botId ?? evt.channel}
                  </span>
                  <span className="hx-text-muted">
                    {new Date(evt.timestamp).toLocaleTimeString()}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-bold hx-text-primary">
              Latest Immutable Audit Entries
            </h2>
            <Link to="/admin/audit-logs" className="text-xs text-emerald-500 hover:underline">
              Full Ledger
            </Link>
          </div>
          {logs.length === 0 ? (
            <p className="text-xs hx-text-muted">No audit entries returned.</p>
          ) : (
            <ul className="space-y-1.5 font-mono text-xs max-h-56 overflow-y-auto">
              {logs.map((entry) => (
                <li
                  key={entry.id}
                  className="rounded border hx-border hx-elevated px-3 py-2 flex items-center justify-between gap-2"
                >
                  <span className="text-emerald-500 truncate">{entry.action}</span>
                  <span className="hx-text-muted shrink-0">
                    {new Date(entry.createdAt).toLocaleTimeString()}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <h2 className="font-display text-base font-bold hx-text-primary">Newest Accounts</h2>
          <div className="divide-y hx-border text-xs">
            {users.slice(0, 5).map((u) => (
              <div key={u.id} className="py-2.5 flex items-center justify-between gap-3">
                <span className="font-mono hx-text-primary truncate">
                  @{u.username || u.email || u.id.slice(0, 8)}
                </span>
                <span className="font-mono hx-text-muted">{u.roles.join(', ')}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border hx-border hx-surface p-5 space-y-3">
          <h2 className="font-display text-base font-bold hx-text-primary">Newest Bots</h2>
          <div className="divide-y hx-border text-xs">
            {bots.slice(0, 5).map((b) => (
              <div key={b.id} className="py-2.5 flex items-center justify-between gap-3">
                <Link
                  to={`/dashboard/bots/${b.id}`}
                  className="font-medium text-emerald-500 hover:underline truncate"
                >
                  {b.name}
                </Link>
                <span className="font-mono hx-text-muted capitalize">{b.status}</span>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}

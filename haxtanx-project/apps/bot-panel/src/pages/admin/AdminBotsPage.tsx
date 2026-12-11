import { useCallback, useEffect, useState, type FormEvent } from 'react';
import type { BotResource, BotStatus } from '@haxtanx/shared';
import { AlertIcon, RefreshIcon } from '../../components/Icons';
import { BotStatusBadge } from '../../components/StatusBadges';
import {
  fetchAdminBots,
  PanelApiError,
  transferAdminBotOwnership,
  updateAdminBotStatus
} from '../../lib/api';
import { Link } from '../../lib/router';

export function AdminBotsPage() {
  const [bots, setBots] = useState<BotResource[]>([]);
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [banner, setBanner] = useState<{ tone: 'emerald' | 'rose'; text: string } | null>(null);

  const [transferTargetBot, setTransferTargetBot] = useState<BotResource | null>(null);
  const [newOwnerId, setNewOwnerId] = useState('');
  const [transferReason, setTransferReason] = useState('');
  const [transferring, setTransferring] = useState(false);

  const loadBots = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetchAdminBots({
        page: 1,
        pageSize: 50,
        status: statusFilter || undefined
      });
      setBots(res.items);
    } catch (err) {
      setBanner({
        tone: 'rose',
        text: err instanceof PanelApiError ? err.message : 'Unable to load global bots.'
      });
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    void loadBots();
  }, [loadBots]);

  const handleStatusChange = async (botId: string, nextStatus: BotStatus) => {
    setBanner(null);
    try {
      const res = await updateAdminBotStatus(botId, nextStatus, 'Admin status override');
      setBots((prev) => prev.map((b) => (b.id === botId ? res.bot : b)));
      setBanner({
        tone: 'emerald',
        text: `Bot ${res.bot.name} status overridden to "${nextStatus}".`
      });
    } catch (err) {
      setBanner({
        tone: 'rose',
        text: err instanceof PanelApiError ? err.message : 'Status override failed.'
      });
    }
  };

  const handleTransfer = async (event: FormEvent) => {
    event.preventDefault();
    if (!transferTargetBot) return;
    setTransferring(true);
    setBanner(null);
    try {
      const res = await transferAdminBotOwnership(
        transferTargetBot.id,
        newOwnerId.trim(),
        transferReason.trim() || undefined
      );
      setBots((prev) => prev.map((b) => (b.id === res.bot.id ? res.bot : b)));
      setBanner({
        tone: 'emerald',
        text: `Transferred ownership of "${res.bot.name}" to ${res.bot.ownerUserId}.`
      });
      setTransferTargetBot(null);
      setNewOwnerId('');
      setTransferReason('');
    } catch (err) {
      setBanner({
        tone: 'rose',
        text: err instanceof PanelApiError ? `${err.code}: ${err.message}` : 'Transfer failed.'
      });
    } finally {
      setTransferring(false);
    }
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Cross-Tenant Fleet Control
          </p>
          <h1 className="font-display text-2xl sm:text-3xl font-extrabold hx-text-primary mt-1">
            Global Bot Administration
          </h1>
        </div>
        <div className="flex items-center gap-2.5">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter global bots"
            className="rounded-lg border hx-border hx-surface px-3 py-2 text-xs hx-text-primary"
          >
            <option value="">All Statuses</option>
            <option value="inactive">Inactive</option>
            <option value="provisioning">Provisioning</option>
            <option value="active">Active</option>
            <option value="suspended">Suspended</option>
            <option value="archived">Archived</option>
          </select>
          <button
            type="button"
            onClick={() => void loadBots()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
          >
            <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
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

      <div className="rounded-xl border hx-border hx-surface overflow-hidden">
        {loading ? (
          <div className="p-10 text-center text-sm hx-text-secondary">Loading bots...</div>
        ) : bots.length === 0 ? (
          <div className="p-10 text-center text-xs hx-text-secondary">No bots found.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b hx-border hx-elevated font-mono uppercase hx-text-muted">
                  <th className="py-3 px-4">Bot</th>
                  <th className="py-3 px-4">Owner User ID</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y hx-border">
                {bots.map((bot) => (
                  <tr key={bot.id}>
                    <td className="py-3.5 px-4">
                      <Link
                        to={`/dashboard/bots/${bot.id}`}
                        className="font-semibold text-emerald-500 hover:underline"
                      >
                        {bot.name}
                      </Link>
                      <p className="font-mono text-[11px] hx-text-muted">{bot.id}</p>
                    </td>
                    <td className="py-3.5 px-4 font-mono hx-text-secondary">{bot.ownerUserId}</td>
                    <td className="py-3.5 px-4">
                      <BotStatusBadge status={bot.status} />
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <div className="inline-flex flex-wrap justify-end gap-1.5">
                        <select
                          aria-label={`Override status for ${bot.name}`}
                          value={bot.status}
                          onChange={(e) =>
                            void handleStatusChange(bot.id, e.target.value as BotStatus)
                          }
                          className="rounded border hx-border hx-elevated px-2 py-1 font-mono text-[11px] hx-text-primary"
                        >
                          <option value="inactive">inactive</option>
                          <option value="provisioning">provisioning</option>
                          <option value="active">active</option>
                          <option value="suspended">suspended</option>
                          <option value="archived">archived</option>
                        </select>
                        <button
                          type="button"
                          onClick={() => setTransferTargetBot(bot)}
                          className="px-2.5 py-1 rounded border hx-border hx-elevated text-[11px] font-semibold hx-text-primary hover:border-emerald-500/50 cursor-pointer"
                        >
                          Transfer Owner
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {transferTargetBot && (
        <div
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
        >
          <div className="w-full max-w-md rounded-xl border hx-border hx-surface p-6 space-y-4">
            <h2 className="font-display text-lg font-bold hx-text-primary">
              Transfer Bot Ownership
            </h2>
            <p className="text-xs hx-text-secondary">
              Moving <strong>{transferTargetBot.name}</strong> revokes the previous owner&apos;s live
              WebSocket subscriptions automatically.
            </p>
            <form onSubmit={handleTransfer} className="space-y-3">
              <div className="space-y-1">
                <label htmlFor="new-owner-uuid" className="text-xs font-medium hx-text-primary">
                  Target Active User UUID
                </label>
                <input
                  id="new-owner-uuid"
                  type="text"
                  required
                  value={newOwnerId}
                  onChange={(e) => setNewOwnerId(e.target.value)}
                  placeholder="xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx"
                  className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs font-mono hx-text-primary"
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="transfer-reason" className="text-xs font-medium hx-text-primary">
                  Audit Reason
                </label>
                <input
                  id="transfer-reason"
                  type="text"
                  value={transferReason}
                  onChange={(e) => setTransferReason(e.target.value)}
                  placeholder="Customer support ownership reassignment"
                  className="w-full rounded-lg border hx-border hx-elevated px-3 py-2 text-xs hx-text-primary"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setTransferTargetBot(null)}
                  className="px-4 py-2 rounded-lg border hx-border text-xs hx-text-secondary cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={transferring}
                  className="px-4 py-2 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
                >
                  {transferring ? 'Transferring...' : 'Confirm Transfer'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

import type { BotStatus, UserAccountStatus } from '@haxtanx/shared';
import type { WsConnectionStatus } from '../lib/ws';

function badgeStyle(tone: 'emerald' | 'amber' | 'rose' | 'zinc'): string {
  switch (tone) {
    case 'emerald':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400';
    case 'amber':
      return 'border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-400';
    case 'rose':
      return 'border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-400';
    default:
      return 'border-zinc-500/30 bg-zinc-500/10 text-zinc-600 dark:text-zinc-400';
  }
}

export function BotStatusBadge({ status }: { status: BotStatus }) {
  const tone =
    status === 'active'
      ? 'emerald'
      : status === 'provisioning'
        ? 'amber'
        : status === 'suspended'
          ? 'rose'
          : 'zinc';
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md border text-xs font-mono capitalize ${badgeStyle(
        tone
      )}`}
    >
      {status}
    </span>
  );
}

export function UserStatusBadge({ status }: { status: UserAccountStatus }) {
  const tone = status === 'active' ? 'emerald' : status === 'suspended' ? 'amber' : 'rose';
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-md border text-xs font-mono capitalize ${badgeStyle(
        tone
      )}`}
    >
      {status}
    </span>
  );
}

export function WsStatusBadge({ status }: { status: WsConnectionStatus }) {
  const tone =
    status === 'connected'
      ? 'emerald'
      : status === 'connecting' || status === 'degraded'
        ? 'amber'
        : status === 'revoked' || status === 'error'
          ? 'rose'
          : 'zinc';
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md border text-xs font-mono capitalize ${badgeStyle(
        tone
      )}`}
    >
      WS: {status}
    </span>
  );
}

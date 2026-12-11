import type { PaymentStatus, SubscriptionStatus } from '@haxtanx/shared';

type BadgeTone = 'emerald' | 'amber' | 'rose' | 'zinc';

function getToneClasses(tone: BadgeTone): string {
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

export function PaymentStatusBadge({ status }: { status: PaymentStatus }) {
  let tone: BadgeTone = 'zinc';
  let label = status.replace('_', ' ');

  if (status === 'succeeded') {
    tone = 'emerald';
    label = 'Succeeded';
  } else if (status === 'pending_review' || status === 'created') {
    tone = 'amber';
    label = status === 'pending_review' ? 'Pending UTR Review' : 'Awaiting Payment';
  } else if (status === 'failed' || status === 'rejected' || status === 'expired') {
    tone = 'rose';
    label = status.charAt(0).toUpperCase() + status.slice(1);
  } else if (status === 'refunded') {
    tone = 'zinc';
    label = 'Refunded';
  }

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md border text-xs font-mono font-medium ${getToneClasses(
        tone
      )}`}
    >
      {label}
    </span>
  );
}

export function SubscriptionStatusBadge({ status }: { status: SubscriptionStatus }) {
  const tone: BadgeTone =
    status === 'active' ? 'emerald' : status === 'expired' ? 'amber' : 'zinc';
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-md border text-xs font-mono font-medium capitalize ${getToneClasses(
        tone
      )}`}
    >
      {status}
    </span>
  );
}

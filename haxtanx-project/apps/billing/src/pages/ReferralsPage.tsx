import { useCallback, useEffect, useState } from 'react';
import { buildCrossAppUrl, type ReferralSummary } from '@haxtanx/shared';
import { AuthGateCard } from '../components/AuthGateCard';
import { AlertIcon, CopyIcon, RefreshIcon } from '../components/Icons';
import { ApiRequestError, fetchReferralSummary, PANEL_APP_URL } from '../lib/api';
import { useAuth } from '../lib/auth';

export function ReferralsPage() {
  const { status } = useAuth();
  const [summary, setSummary] = useState<ReferralSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [deferredMessage, setDeferredMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);

  const loadReferrals = useCallback(async () => {
    setLoading(true);
    setDeferredMessage(null);
    setErrorMessage(null);
    try {
      const data = await fetchReferralSummary();
      setSummary(data);
    } catch (err) {
      if (err instanceof ApiRequestError) {
        if (err.isDeferredBackend) {
          setDeferredMessage(
            'Referral tracking endpoint (/api/v2/referrals/summary) requires Stage 2 Billing & Referral API provisioning.'
          );
        } else {
          setErrorMessage(`${err.code}: ${err.message}`);
        }
      } else {
        setErrorMessage('Failed to load referral summary.');
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (status === 'authenticated') {
      void loadReferrals();
    }
  }, [status, loadReferrals]);

  if (status === 'loading') {
    return (
      <div className="mx-auto max-w-6xl px-4 py-20 text-center text-sm hx-text-secondary">
        Loading referral profile...
      </div>
    );
  }

  if (status === 'unauthenticated') {
    return (
      <AuthGateCard
        title="Sign in to access your +24h referral code"
        description="Earn an automatic +24 hour subscription extension whenever a referred customer completes their first ₹64+ purchase."
      />
    );
  }

  const inviteUrl = summary
    ? buildCrossAppUrl(PANEL_APP_URL, '/register', { ref: summary.referralCode })
    : null;

  const handleCopy = async () => {
    if (!inviteUrl) return;
    try {
      await navigator.clipboard.writeText(inviteUrl);
      setCopiedLink(true);
      setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      // Clipboard blocked
    }
  };

  return (
    <div className="mx-auto max-w-6xl px-4 sm:px-6 lg:px-8 py-12 sm:py-16 space-y-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-mono uppercase tracking-[0.14em] text-emerald-600 dark:text-emerald-400">
            Growth & Time Extensions
          </p>
          <h1 className="font-display text-3xl font-extrabold tracking-tight hx-text-primary mt-1">
            Referral Program (+24h Rewards)
          </h1>
        </div>
        <button
          type="button"
          onClick={() => void loadReferrals()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border hx-border hx-surface text-xs font-semibold hx-text-primary cursor-pointer"
        >
          <RefreshIcon className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </header>

      {deferredMessage && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-5 flex items-start gap-3">
          <AlertIcon className="h-5 w-5 text-amber-500 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="text-sm font-semibold hx-text-primary">Stage 2 Referrals API Pending</p>
            <p className="text-xs hx-text-secondary leading-relaxed">{deferredMessage}</p>
          </div>
        </div>
      )}

      {errorMessage && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-5 text-xs text-rose-400">
          {errorMessage}
        </div>
      )}

      {summary && (
        <>
          <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-xl border hx-border hx-surface p-5">
              <p className="text-xs font-mono uppercase hx-text-muted">Total Invited</p>
              <p className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary mt-2">
                {summary.totalReferred}
              </p>
            </div>
            <div className="rounded-xl border hx-border hx-surface p-5">
              <p className="text-xs font-mono uppercase hx-text-muted">Qualified Purchases</p>
              <p className="font-mono text-3xl font-extrabold hx-tabular text-emerald-500 mt-2">
                {summary.qualifiedCount}
              </p>
            </div>
            <div className="rounded-xl border hx-border hx-surface p-5">
              <p className="text-xs font-mono uppercase hx-text-muted">Bonus Time Credited</p>
              <p className="font-mono text-3xl font-extrabold hx-tabular hx-text-primary mt-2">
                +{summary.totalBonusHoursGranted}h
              </p>
            </div>
          </section>

          <section className="rounded-xl border hx-border hx-surface p-6 space-y-3">
            <h2 className="font-display text-base font-bold hx-text-primary">
              Your Invite Link
            </h2>
            <p className="text-xs hx-text-secondary">
              Invites link straight to Bot Panel account creation with code{' '}
              <span className="font-mono font-semibold hx-text-primary">{summary.referralCode}</span>.
            </p>
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
              <input
                type="text"
                readOnly
                value={inviteUrl ?? ''}
                aria-label="Referral invite URL"
                className="flex-1 rounded-lg border hx-border hx-elevated px-3.5 py-2.5 text-xs font-mono hx-text-primary"
              />
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 dark:bg-emerald-500 text-white dark:text-zinc-950 text-xs font-semibold cursor-pointer"
              >
                <CopyIcon className="h-3.5 w-3.5" />
                {copiedLink ? 'Copied Link' : 'Copy Invite Link'}
              </button>
            </div>
          </section>

          <section className="rounded-xl border hx-border hx-surface overflow-hidden">
            <div className="p-5 border-b hx-border">
              <h2 className="font-display text-base font-bold hx-text-primary">
                Reward History
              </h2>
            </div>
            {summary.entries.length === 0 ? (
              <div className="p-10 text-center text-xs hx-text-secondary">
                No referred signups recorded yet.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b hx-border hx-elevated text-xs font-mono uppercase hx-text-muted">
                      <th className="py-3 px-4">Invited Account</th>
                      <th className="py-3 px-4">Status</th>
                      <th className="py-3 px-4">Reward</th>
                      <th className="py-3 px-4">Joined</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y hx-border">
                    {summary.entries.map((entry) => (
                      <tr key={entry.id}>
                        <td className="py-3.5 px-4 font-mono text-xs hx-text-primary">
                          {entry.referredUserDisplay}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs capitalize hx-text-secondary">
                          {entry.status.replace('_', ' ')}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs text-emerald-500">
                          +{entry.rewardHours}h
                        </td>
                        <td className="py-3.5 px-4 font-mono text-xs hx-text-muted">
                          {new Date(entry.createdAt).toLocaleDateString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}

import { useState } from 'react';
import type { HealthCheckResponse } from '@haxtanx/shared';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:4000';
const WS_BASE_URL = import.meta.env.VITE_WS_BASE_URL || 'ws://localhost:4000';

export function App() {
  const [health, setHealth] = useState<HealthCheckResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  const checkApiHealth = async () => {
    setChecking(true);
    setError(null);
    try {
      const response = await fetch(`${API_BASE_URL}/health`);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const data = (await response.json()) as HealthCheckResponse;
      setHealth(data);
    } catch (err) {
      setHealth(null);
      setError(err instanceof Error ? err.message : 'Unable to reach API');
    } finally {
      setChecking(false);
    }
  };

  return (
    <main className="min-h-screen bg-zinc-950 text-zinc-100 flex items-center justify-center p-6">
      <section className="w-full max-w-xl border border-zinc-800 bg-zinc-900/70 rounded-xl p-8 space-y-6">
        <header className="space-y-2 border-b border-zinc-800 pb-5">
          <p className="text-xs font-mono uppercase tracking-widest text-sky-400">
            Haxtanx V2 · Phase 1 Foundation
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-white">Bot Panel</h1>
          <p className="text-sm text-zinc-400">
            Independent frontend workspace prepared for Vercel deployment. WhatsApp pairing,
            session controls, and live telemetry streams will be implemented in later phases.
          </p>
        </header>

        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs font-mono">
          <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3.5">
            <dt className="text-zinc-500 uppercase">API Endpoint</dt>
            <dd className="text-zinc-200 mt-1 truncate">{API_BASE_URL}</dd>
          </div>
          <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3.5">
            <dt className="text-zinc-500 uppercase">WebSocket Base</dt>
            <dd className="text-zinc-200 mt-1 truncate">{WS_BASE_URL}</dd>
          </div>
        </dl>

        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={checkApiHealth}
            disabled={checking}
            className="px-4 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 disabled:opacity-60 text-zinc-950 text-xs font-semibold cursor-pointer transition-colors"
          >
            {checking ? 'Checking API...' : 'Verify Backend Health'}
          </button>

          {health && (
            <span className="text-xs font-mono text-emerald-400">
              API {health.status} ({health.environment})
            </span>
          )}
          {error && <span className="text-xs font-mono text-rose-400">Unreachable: {error}</span>}
        </div>
      </section>
    </main>
  );
}

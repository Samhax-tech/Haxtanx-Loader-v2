import { useCallback, useEffect, useRef, useState } from 'react';
import { issueWsTicket, WS_BASE_URL } from './api';

export type WsConnectionStatus =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'degraded'
  | 'revoked'
  | 'error';

export interface WsStreamEvent {
  id: string;
  channel: 'bot' | 'admin:bots' | 'system';
  botId?: string;
  eventType: string;
  data: Record<string, unknown>;
  timestamp: string;
}

export interface WsSubscriptionRequest {
  channel: 'bot' | 'admin:bots';
  botId?: string;
}

export function useBotWebSocket(options: {
  enabled: boolean;
  subscriptions: WsSubscriptionRequest[];
}) {
  const { enabled, subscriptions } = options;
  const [status, setStatus] = useState<WsConnectionStatus>('idle');
  const [statusReason, setStatusReason] = useState<string | null>(null);
  const [events, setEvents] = useState<WsStreamEvent[]>([]);
  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const pingTimerRef = useRef<number | null>(null);
  const stoppedRef = useRef(false);
  const subsRef = useRef(subscriptions);
  subsRef.current = subscriptions;

  const pushEvent = useCallback((evt: Omit<WsStreamEvent, 'id'>) => {
    setEvents((prev) => [
      { ...evt, id: `${Date.now()}_${Math.random().toString(36).slice(2, 8)}` },
      ...prev.slice(0, 79)
    ]);
  }, []);

  const clearTimers = () => {
    if (reconnectTimerRef.current !== null) {
      window.clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
    if (pingTimerRef.current !== null) {
      window.clearInterval(pingTimerRef.current);
      pingTimerRef.current = null;
    }
  };

  useEffect(() => {
    if (!enabled) {
      clearTimers();
      wsRef.current?.close();
      wsRef.current = null;
      setStatus('idle');
      return;
    }

    stoppedRef.current = false;
    let attempt = 0;

    const connect = async () => {
      if (stoppedRef.current) return;
      setStatus('connecting');
      setStatusReason(null);

      try {
        const ticketRes = await issueWsTicket();
        if (stoppedRef.current) return;

        // Pass single-use ticket strictly via Sec-WebSocket-Protocol, never in URL query strings.
        const ws = new WebSocket(`${WS_BASE_URL}/ws/v2`, [
          'haxtanx.v2',
          `ticket.${ticketRes.ticket}`
        ]);
        wsRef.current = ws;

        ws.onopen = () => {
          attempt = 0;
          pingTimerRef.current = window.setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'ping' }));
            }
          }, 25000);
        };

        ws.onmessage = (message) => {
          try {
            const frame = JSON.parse(String(message.data)) as Record<string, unknown>;
            if (frame.type === 'connected') {
              setStatus('connected');
              setStatusReason(null);
              for (const sub of subsRef.current) {
                ws.send(
                  JSON.stringify(
                    sub.channel === 'bot'
                      ? { type: 'subscribe', channel: 'bot', botId: sub.botId }
                      : { type: 'subscribe', channel: 'admin:bots' }
                  )
                );
              }
            } else if (frame.type === 'event') {
              pushEvent({
                channel: frame.channel === 'admin:bots' ? 'admin:bots' : 'bot',
                botId: typeof frame.botId === 'string' ? frame.botId : undefined,
                eventType:
                  typeof frame.eventType === 'string' ? frame.eventType : 'bot.event',
                data:
                  frame.data && typeof frame.data === 'object'
                    ? (frame.data as Record<string, unknown>)
                    : {},
                timestamp:
                  typeof frame.timestamp === 'string'
                    ? frame.timestamp
                    : new Date().toISOString()
              });
            } else if (frame.type === 'subscription_revoked') {
              pushEvent({
                channel: 'system',
                botId: typeof frame.botId === 'string' ? frame.botId : undefined,
                eventType: 'subscription.revoked',
                data: { reason: frame.reason ?? 'revoked' },
                timestamp: new Date().toISOString()
              });
            } else if (frame.type === 'error') {
              const code = typeof frame.code === 'string' ? frame.code : 'WS_ERROR';
              if (code === 'REVOCATION_CONTROL_PLANE_DEGRADED') {
                setStatus('degraded');
              }
              pushEvent({
                channel: 'system',
                eventType: `ws.error.${code}`,
                data: { message: frame.message ?? 'WebSocket error' },
                timestamp: new Date().toISOString()
              });
            }
          } catch {
            // Ignore malformed JSON frames safely
          }
        };

        ws.onclose = (event) => {
          clearTimers();
          if (stoppedRef.current) return;

          if (event.code === 4401 || event.code === 4403) {
            setStatus('revoked');
            setStatusReason(event.reason || 'WebSocket session revoked or unauthorized');
            return;
          }

          if (event.code === 4503 || event.code === 1013) {
            setStatus('degraded');
            setStatusReason('Control plane temporarily unavailable; retrying safely');
          } else {
            setStatus('error');
            setStatusReason(event.reason || 'Disconnected from live WebSocket stream');
          }

          attempt += 1;
          const delayMs = Math.min(20000, 1500 * Math.pow(1.6, attempt));
          reconnectTimerRef.current = window.setTimeout(() => {
            void connect();
          }, delayMs);
        };

        ws.onerror = () => {
          // Handled cleanly in onclose
        };
      } catch (err) {
        if (stoppedRef.current) return;
        setStatus('degraded');
        setStatusReason(
          err instanceof Error ? err.message : 'Unable to issue WebSocket ticket'
        );
        attempt += 1;
        const delayMs = Math.min(20000, 2000 * Math.pow(1.5, attempt));
        reconnectTimerRef.current = window.setTimeout(() => {
          void connect();
        }, delayMs);
      }
    };

    void connect();

    return () => {
      stoppedRef.current = true;
      clearTimers();
      wsRef.current?.close();
      wsRef.current = null;
    };
  }, [enabled, JSON.stringify(subscriptions), pushEvent]);

  const clearEvents = useCallback(() => {
    setEvents([]);
  }, []);

  return {
    status,
    statusReason,
    events,
    clearEvents
  };
}

/**
 * Live activity over SSE (D-005): fetch-based so the Authorization header is sent;
 * the token never goes in the URL. Reconnects with Last-Event-ID. While the stream
 * is down the UI shows "live paused" and key queries poll every 10 s instead.
 */
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { fetchEventSource, EventStreamContentType } from '@microsoft/fetch-event-source';
import { useQueryClient } from '@tanstack/react-query';
import { loadToken } from './token';
import { StreamEvent } from './schemas';

export type LiveStatus = 'connecting' | 'live' | 'paused' | 'off';

interface LiveCtx {
  status: LiveStatus;
  events: StreamEvent[];
  lastError: string | null;
}

const Ctx = createContext<LiveCtx>({ status: 'off', events: [], lastError: null });

class FatalStreamError extends Error {}

export const POLL_FALLBACK_MS = 10_000;
const MAX_EVENTS = 60;

export function LiveProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const qc = useQueryClient();
  const [status, setStatus] = useState<LiveStatus>('off');
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [lastError, setLastError] = useState<string | null>(null);
  const invalidateTimer = useRef<number | null>(null);

  useEffect(() => {
    if (!enabled) {
      setStatus('off');
      return;
    }
    const ctrl = new AbortController();
    setStatus('connecting');

    const scheduleInvalidate = (kind: string) => {
      if (invalidateTimer.current) return;
      invalidateTimer.current = window.setTimeout(() => {
        invalidateTimer.current = null;
        void qc.invalidateQueries({ queryKey: ['overview'] });
        void qc.invalidateQueries({ queryKey: ['audit'] });
        if (kind === 'approval' || kind === 'decision') void qc.invalidateQueries({ queryKey: ['approvals'] });
      }, 750);
    };

    void fetchEventSource('/v1/events/stream', {
      signal: ctrl.signal,
      openWhenHidden: true,
      headers: { Authorization: `Bearer ${loadToken() ?? ''}`, Accept: 'text/event-stream' },
      async onopen(res) {
        const ct = res.headers.get('content-type') ?? '';
        if (res.ok && ct.startsWith(EventStreamContentType)) {
          setStatus('live');
          setLastError(null);
          return;
        }
        if (res.status === 401 || res.status === 403) {
          setLastError(`Stream refused (HTTP ${res.status}).`);
          throw new FatalStreamError();
        }
        throw new Error(`Stream unavailable (HTTP ${res.status}).`);
      },
      onmessage(msg) {
        if (!msg.data) return;
        let raw: unknown;
        try {
          raw = JSON.parse(msg.data);
        } catch {
          return;
        }
        const parsed = StreamEvent.safeParse(raw);
        if (!parsed.success) return;
        const ev: StreamEvent = { ...parsed.data, kind: msg.event || 'message', seq: msg.id || null };
        setEvents((prev) => [ev, ...prev].slice(0, MAX_EVENTS));
        scheduleInvalidate(ev.kind);
      },
      onclose() {
        // Server closed the stream: let the library retry (Last-Event-ID is resent).
        setStatus('paused');
        throw new Error('closed');
      },
      onerror(err) {
        setStatus('paused');
        if (err instanceof FatalStreamError) throw err; // stop retrying; polling continues
        setLastError(err instanceof Error ? err.message : 'Stream error');
        return 5000; // retry in 5 s
      },
    }).catch(() => {
      if (!ctrl.signal.aborted) setStatus('paused');
    });

    return () => {
      ctrl.abort();
      if (invalidateTimer.current) window.clearTimeout(invalidateTimer.current);
      invalidateTimer.current = null;
    };
  }, [enabled, qc]);

  return <Ctx.Provider value={{ status, events, lastError }}>{children}</Ctx.Provider>;
}

export function useLive(): LiveCtx {
  return useContext(Ctx);
}

/** 10 s polling only while the live stream is not delivering. */
export function useLivePollInterval(): number | false {
  const { status } = useContext(Ctx);
  return status === 'live' ? false : POLL_FALLBACK_MS;
}

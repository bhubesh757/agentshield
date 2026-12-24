import { useEffect, useState } from 'react';
import { Timer } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

const TONES: Record<string, 'allow' | 'deny' | 'approval' | 'info' | 'neutral' | 'accent'> = {
  pending: 'approval',
  approved: 'allow',
  rejected: 'deny',
  expired: 'neutral',
  consumed: 'info',
  active: 'allow',
  draft: 'info',
  retired: 'neutral',
  completed: 'allow',
  complete: 'allow',
  done: 'allow',
  succeeded: 'allow',
  passed: 'allow',
  failed: 'deny',
  error: 'deny',
  running: 'accent',
  queued: 'neutral',
  accepted: 'allow',
  unreviewed: 'neutral',
  disabled: 'deny',
  suspended: 'deny',
  pending_review: 'approval',
  quarantined: 'deny',
};

export function StatusBadge({ status, className }: { status: string | null | undefined; className?: string }) {
  if (!status) return <span className="text-subtle">—</span>;
  return (
    <Badge tone={TONES[status.toLowerCase()] ?? 'neutral'} className={className}>
      {status.replace(/_/g, ' ')}
    </Badge>
  );
}

/** Ticks once per second. */
export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(t);
  }, [intervalMs]);
  return now;
}

/**
 * Remaining ms until `expiresAt`, measured on the SERVER clock:
 * offset = server_now - client time at the moment the response was received.
 */
export function serverRemaining(expiresAt: string, serverNow: string | null | undefined, receivedAt: number, now: number): number {
  const exp = Date.parse(expiresAt);
  const sn = serverNow ? Date.parse(serverNow) : NaN;
  const offset = Number.isNaN(sn) ? 0 : sn - receivedAt;
  return exp - (now + offset);
}

export function formatDuration(ms: number): string {
  if (ms <= 0) return '0:00';
  const s = Math.floor(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${String(sec).padStart(2, '0')}` : `${m}:${String(sec).padStart(2, '0')}`;
}

export function Countdown({ remainingMs, className }: { remainingMs: number; className?: string }) {
  const expired = remainingMs <= 0;
  const urgent = !expired && remainingMs < 60_000;
  return (
    <span
      className={cn('mono inline-flex items-center gap-1 font-semibold tabular-nums', expired ? 'text-subtle line-through' : urgent ? 'text-deny' : 'text-approval', className)}
      aria-live={urgent ? 'polite' : 'off'}
    >
      <Timer className="size-3.5" aria-hidden />
      {expired ? 'expired' : formatDuration(remainingMs)}
    </span>
  );
}

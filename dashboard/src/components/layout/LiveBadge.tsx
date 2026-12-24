import { PauseCircle, Radio } from 'lucide-react';
import { useLive } from '@/api/stream';
import { Tooltip } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';

export function LiveBadge() {
  const { status, lastError } = useLive();
  if (status === 'off') return null;
  const live = status === 'live';
  const text = live ? 'Live' : status === 'connecting' ? 'Connecting' : 'Live paused';
  const tip = live
    ? 'Receiving events over the live stream.'
    : `Live stream unavailable${lastError ? ` (${lastError})` : ''}. Polling every 10 s instead; data may lag.`;
  return (
    <Tooltip content={tip} side="bottom">
      <span
        role="status"
        data-testid="live-badge"
        data-status={status}
        className={cn(
          'inline-flex h-6 items-center gap-1.5 rounded px-2 text-2xs font-semibold uppercase tracking-wide ring-1 ring-inset',
          live ? 'text-allow ring-allow/35' : 'bg-approval/10 text-approval ring-approval/40',
        )}
      >
        {live ? <Radio className="size-3 animate-pulse-dot" aria-hidden /> : <PauseCircle className="size-3" aria-hidden />}
        {text}
      </span>
    </Tooltip>
  );
}

import { Link } from 'react-router-dom';
import { Activity } from 'lucide-react';
import { useLive } from '@/api/stream';
import { DecisionBadge } from './decision';
import { EmptyState } from './states';
import { RedactedText } from './redacted';
import { formatRelative } from '@/lib/utils';
import { useNow } from './status';

export function LiveFeed({ limit = 14 }: { limit?: number }) {
  const { events, status } = useLive();
  const now = useNow(5000);
  if (events.length === 0)
    return (
      <EmptyState title={status === 'live' ? 'Waiting for activity' : 'No live events'} icon={<Activity className="size-4" />}>
        {status === 'live'
          ? 'Connected. New tool-call decisions, approvals and audit events appear here as they happen.'
          : 'The live stream is not connected, so new events are not pushed. Counts above still refresh every 10 s.'}
      </EmptyState>
    );
  return (
    <ol className="divide-y divide-border/70" aria-live="polite" aria-label="Live events">
      {events.slice(0, limit).map((e, i) => (
        <li key={`${e.seq ?? ''}-${e.id ?? i}`} className="flex animate-fade-in items-start gap-3 px-4 py-2.5">
          <div className="w-[92px] shrink-0 pt-px">{e.decision ? <DecisionBadge decision={e.decision} /> : <span className="label-caps">{e.kind}</span>}</div>
          <div className="min-w-0 flex-1">
            <p className="truncate text-[13px] text-fg">
              <RedactedText text={e.summary ?? e.event_type ?? 'event'} />
            </p>
            <p className="mt-0.5 truncate text-2xs text-subtle">
              <span className="mono">{e.event_type}</span>
              {e.tool_name && <> · <span className="mono">{e.tool_name}</span></>}
              {e.id && (
                <>
                  {' · '}
                  <Link className="mono hover:text-accent hover:underline" to={`/audit?event=${encodeURIComponent(String(e.id))}`}>
                    {String(e.id).slice(0, 8)}
                  </Link>
                </>
              )}
            </p>
          </div>
          <time className="shrink-0 text-2xs text-subtle" dateTime={e.ts ?? undefined}>
            {formatRelative(e.ts, now)}
          </time>
        </li>
      ))}
    </ol>
  );
}

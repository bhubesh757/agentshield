import type { ReactNode } from 'react';
import { AlertTriangle, Inbox, ServerCrash, ShieldAlert } from 'lucide-react';
import { ApiError, errorMessage } from '@/api/client';
import { Button } from '@/components/ui/button';
import { Skeleton } from '@/components/ui/misc';
import { cn } from '@/lib/utils';

export function EmptyState({ title, children, icon, className }: { title: string; children?: ReactNode; icon?: ReactNode; className?: string }) {
  return (
    <div className={cn('flex flex-col items-center justify-center gap-2 px-6 py-10 text-center', className)}>
      <div className="flex size-9 items-center justify-center rounded-full border border-border bg-raised text-subtle">{icon ?? <Inbox className="size-4" />}</div>
      <p className="text-[13px] font-medium text-fg">{title}</p>
      {children && <div className="max-w-md text-xs text-muted">{children}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry, className, compact }: { error: unknown; onRetry?: () => void; className?: string; compact?: boolean }) {
  const e = error instanceof ApiError ? error : null;
  const unreachable = !!e?.unreachable;
  const forbidden = e?.status === 403;
  const Icon = unreachable ? ServerCrash : forbidden ? ShieldAlert : AlertTriangle;
  const title = unreachable ? 'API unreachable' : forbidden ? 'Not permitted' : e?.code === 'CONTRACT_MISMATCH' ? 'Unexpected API response' : e?.status === 404 ? 'Not found or not available yet' : 'Request failed';
  return (
    <div role="alert" className={cn('flex flex-col items-center justify-center gap-2 px-6 text-center', compact ? 'py-5' : 'py-10', className)}>
      <div className={cn('flex size-9 items-center justify-center rounded-full border', unreachable || !forbidden ? 'border-deny/40 bg-deny/10 text-deny' : 'border-approval/40 bg-approval/10 text-approval')}>
        <Icon className="size-4" aria-hidden />
      </div>
      <p className="text-[13px] font-semibold text-fg">{title}</p>
      <p className="max-w-md text-xs text-muted">{errorMessage(error)}</p>
      {e?.contractIssues && (
        <ul className="mono max-w-lg list-inside list-disc text-left text-2xs text-subtle">
          {e.contractIssues.map((i) => (
            <li key={i}>{i}</li>
          ))}
        </ul>
      )}
      {e && (e.code || e.correlationId) && !unreachable && (
        <p className="mono text-2xs text-subtle">
          {e.code}
          {e.correlationId ? ` · correlation ${e.correlationId}` : ''}
        </p>
      )}
      {onRetry && (
        <Button size="sm" variant="outline" onClick={onRetry} className="mt-1">
          Retry
        </Button>
      )}
    </div>
  );
}

export function LoadingRows({ rows = 6, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn('space-y-2 p-4', className)} aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className="h-7 w-full" />
      ))}
    </div>
  );
}

/** Standard loading / error / empty switch for a query. */
export function QueryState<T>({ q, empty, emptyTitle, emptyBody, children, rows }: {
  q: { isPending: boolean; isError: boolean; error: unknown; data: T | undefined; refetch: () => unknown };
  empty?: (d: T) => boolean;
  emptyTitle?: string;
  emptyBody?: ReactNode;
  rows?: number;
  children: (d: T) => ReactNode;
}) {
  if (q.isPending) return <LoadingRows rows={rows} />;
  if (q.isError || q.data === undefined) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  if (empty?.(q.data)) return <EmptyState title={emptyTitle ?? 'Nothing here yet'}>{emptyBody}</EmptyState>;
  return <>{children(q.data)}</>;
}

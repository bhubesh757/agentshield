import { CopyButton } from '@/components/ui/misc';
import { cn, middleTruncate } from '@/lib/utils';

/** Hash/ID shown middle-truncated with the full value in title and a copy button. */
export function HashText({ value, head = 14, tail = 8, className, full }: { value: string | null | undefined; head?: number; tail?: number; className?: string; full?: boolean }) {
  if (!value) return <span className="text-subtle">—</span>;
  return (
    <span className={cn('inline-flex min-w-0 items-center gap-0.5', className)}>
      <code className={cn('mono text-muted', full && 'break-all')} title={value}>
        {full ? value : middleTruncate(value, head, tail)}
      </code>
      <CopyButton value={value} label="Copy full value" />
    </span>
  );
}

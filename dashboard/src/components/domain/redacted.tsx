import { Fragment, type ReactNode } from 'react';
import { Lock } from 'lucide-react';
import { cn } from '@/lib/utils';

const MARKER = /\[REDACTED:([A-Za-z0-9_.-]+)\]/g;

export function RedactionChip({ kind }: { kind: string }) {
  return (
    <span
      className="mx-px inline-flex items-center gap-1 rounded bg-deny/10 px-1 align-baseline font-sans text-2xs font-semibold text-deny ring-1 ring-inset ring-deny/30"
      title={`Redacted by the gateway (detector: ${kind}). The raw value never reaches the dashboard.`}
    >
      <Lock className="size-2.5" aria-hidden />
      REDACTED:{kind}
    </span>
  );
}

/** Render text with [REDACTED:x] markers as chips. */
export function RedactedText({ text, className }: { text: string; className?: string }) {
  const parts: ReactNode[] = [];
  let last = 0;
  for (const m of text.matchAll(MARKER)) {
    const i = m.index ?? 0;
    if (i > last) parts.push(text.slice(last, i));
    parts.push(<RedactionChip key={`${i}-${m[1]}`} kind={m[1] ?? 'unknown'} />);
    last = i + m[0].length;
  }
  if (last < text.length) parts.push(text.slice(last));
  return <span className={className}>{parts.map((p, i) => <Fragment key={i}>{p}</Fragment>)}</span>;
}

export function countRedactions(v: unknown): number {
  const s = JSON.stringify(v ?? null);
  return (s.match(MARKER) ?? []).length;
}

/** Read-only JSON tree; strings run through RedactedText. Text only, never HTML. */
export function JsonView({ value, className }: { value: unknown; className?: string }) {
  return (
    <pre className={cn('mono overflow-x-auto whitespace-pre-wrap break-words rounded border border-border bg-bg p-3 leading-relaxed text-fg', className)}>
      <JsonNode value={value} indent={0} />
    </pre>
  );
}

function JsonNode({ value, indent }: { value: unknown; indent: number }): ReactNode {
  const pad = '  '.repeat(indent + 1);
  const end = '  '.repeat(indent);
  if (value === null || value === undefined) return <span className="text-subtle">null</span>;
  if (typeof value === 'string')
    return (
      <span className="text-allow/90 dark:text-[#9ee6b8]">
        &quot;<RedactedText text={value} />&quot;
      </span>
    );
  if (typeof value === 'number') return <span className="text-info">{String(value)}</span>;
  if (typeof value === 'boolean') return <span className="text-approval">{String(value)}</span>;
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    return (
      <>
        {'[\n'}
        {value.map((v, i) => (
          <Fragment key={i}>
            {pad}
            <JsonNode value={v} indent={indent + 1} />
            {i < value.length - 1 ? ',\n' : '\n'}
          </Fragment>
        ))}
        {end}
        {']'}
      </>
    );
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return '{}';
    return (
      <>
        {'{\n'}
        {entries.map(([k, v], i) => (
          <Fragment key={k}>
            {pad}
            <span className="text-muted">&quot;{k}&quot;</span>
            {': '}
            <JsonNode value={v} indent={indent + 1} />
            {i < entries.length - 1 ? ',\n' : '\n'}
          </Fragment>
        ))}
        {end}
        {'}'}
      </>
    );
  }
  return String(value);
}

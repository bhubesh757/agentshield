import { useMemo, useState, type FormEvent } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { FlaskConical, Play } from 'lucide-react';
import { errorMessage } from '@/api/client';
import { isRunning, useEvaluation, useEvaluations, usePolicies, useRunEvaluation } from '@/api/queries';
import type { Evaluation } from '@/api/schemas';
import { cn, formatPercent, formatRelative } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Field, Select } from '@/components/ui/form';
import { PageHeader } from '@/components/ui/misc';
import { Segmented } from '@/components/ui/tabs';
import { Table, Td, Th, Tr } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { EmptyState, ErrorState, LoadingRows, QueryState } from '@/components/domain/states';
import { StatusBadge } from '@/components/domain/status';
import { DecisionBadge } from '@/components/domain/decision';
import { DecisionEnum } from '@/api/schemas';

const DATASETS = [
  { value: 'tool_call_cases', label: 'Tool-call cases (policy correctness)' },
  { value: 'prompt_injection_cases', label: 'Prompt-injection cases' },
];

export default function EvaluationsPage() {
  const { id } = useParams();
  const nav = useNavigate();
  const list = useEvaluations();
  return (
    <>
      <PageHeader title="Evaluations" description="Deterministic test runs of a policy bundle against a labelled dataset. A passing run is required before a bundle can be activated." />
      <div className="grid gap-4 xl:grid-cols-[340px_1fr]">
        <div className="space-y-4">
          <RunForm onStarted={(nid) => nav(`/evaluations/${nid}`)} />
          <Card>
            <CardHeader title="Runs" />
            <QueryState q={list} rows={4} empty={(d) => d.items.length === 0} emptyTitle="No evaluation runs yet">
              {(d) => (
                <ul className="divide-y divide-border/70">
                  {d.items.map((e) => (
                    <li key={e.id}>
                      <button type="button" onClick={() => nav(`/evaluations/${e.id}`)} aria-current={id === e.id ? 'true' : undefined} className={cn('flex w-full items-center justify-between gap-2 px-4 py-2.5 text-left hover:bg-raised/60', id === e.id && 'bg-raised shadow-[inset_2px_0_0_rgb(var(--accent))]')}>
                        <div className="min-w-0">
                          <p className="mono truncate text-[12.5px]">{e.dataset ?? 'dataset'}</p>
                          <p className="text-2xs text-subtle">{formatRelative(e.created_at)}</p>
                        </div>
                        <div className="flex flex-col items-end gap-1">
                          <StatusBadge status={e.status} />
                          {e.summary?.total ? <span className="text-2xs tabular-nums text-subtle">{e.summary.passed ?? 0}/{e.summary.total}</span> : null}
                        </div>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </QueryState>
          </Card>
        </div>
        <div className="min-w-0">{id ? <RunView id={id} /> : <Card><EmptyState title="Select or start a run" className="py-24" icon={<FlaskConical className="size-4" />} /></Card>}</div>
      </div>
    </>
  );
}

function RunForm({ onStarted }: { onStarted: (id: string) => void }) {
  const policies = usePolicies();
  const run = useRunEvaluation();
  const [bundle, setBundle] = useState('');
  const [dataset, setDataset] = useState(DATASETS[0]!.value);
  const items = [...(policies.data?.items ?? [])].sort((a, b) => Number(b.version) - Number(a.version));
  const effective = bundle || items[0]?.id || '';
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!effective) return;
    run.mutate({ policy_bundle_id: effective, dataset }, { onSuccess: (r) => onStarted(r.id) });
  };
  return (
    <Card>
      <CardHeader title="Run an evaluation" />
      <form onSubmit={submit} className="space-y-3 p-4">
        <Field label="Policy bundle" htmlFor="ev-bundle">
          <Select id="ev-bundle" value={effective} onChange={(e) => setBundle(e.target.value)} disabled={!items.length}>
            {!items.length && <option value="">{policies.isPending ? 'Loading…' : 'No bundles'}</option>}
            {items.map((b) => (
              <option key={b.id} value={b.id}>v{b.version} ({b.status})</option>
            ))}
          </Select>
        </Field>
        <Field label="Dataset" htmlFor="ev-ds">
          <Select id="ev-ds" value={dataset} onChange={(e) => setDataset(e.target.value)}>
            {DATASETS.map((d) => (
              <option key={d.value} value={d.value}>{d.label}</option>
            ))}
          </Select>
        </Field>
        {run.isError && <p role="alert" className="text-xs text-deny">{errorMessage(run.error)}</p>}
        {policies.isError && <p role="alert" className="text-xs text-deny">Could not load bundles: {errorMessage(policies.error)}</p>}
        <Button type="submit" variant="primary" className="w-full" loading={run.isPending} disabled={!effective}>
          <Play /> Run
        </Button>
      </form>
    </Card>
  );
}

function RunView({ id }: { id: string }) {
  const q = useEvaluation(id);
  const [filter, setFilter] = useState<'all' | 'failed'>('failed');
  if (q.isPending) return <Card><LoadingRows rows={10} /></Card>;
  if (q.isError) return <Card><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Card>;
  const e = q.data;
  const s = e.summary;
  const cases = (e.cases ?? []).filter((c) => filter === 'all' || !c.passed);
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title={<span className="flex items-center gap-2"><span className="mono">{e.dataset ?? 'evaluation'}</span><StatusBadge status={e.status} /></span>} description={<span className="mono">{e.id}</span>} />
        {isRunning(e.status) ? (
          <EmptyState title="Running…" className="py-10">Results appear when the run finishes.</EmptyState>
        ) : (
          <div className="grid grid-cols-2 gap-px bg-border md:grid-cols-5">
            {[
              ['Total', s?.total],
              ['Passed', s?.passed],
              ['Failed', s?.failed],
              ['False-positive rate', s?.fp_rate, true],
              ['False-negative rate', s?.fn_rate, true],
            ].map(([label, v, pct]) => (
              <div key={String(label)} className="bg-panel px-4 py-3">
                <div className="text-xs text-muted">{String(label)}</div>
                <div className={cn('mt-1 text-xl font-semibold tabular-nums', label === 'Failed' && typeof v === 'number' && v > 0 && 'text-deny', label === 'False-negative rate' && typeof v === 'number' && v > 0 && 'text-deny')}>
                  {typeof v === 'number' ? (pct ? formatPercent(v) : v) : '—'}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>
      {!isRunning(e.status) && <Confusion e={e} />}
      {!isRunning(e.status) && (
        <Card>
          <CardHeader title="Cases" actions={<Segmented label="Case filter" value={filter} onChange={setFilter} options={[{ value: 'failed', label: 'Failed only' }, { value: 'all', label: 'All' }]} />} />
          {cases.length === 0 ? (
            <EmptyState title={filter === 'failed' ? 'No failed cases' : 'No cases returned'} />
          ) : (
            <div className="max-h-[520px] overflow-y-auto">
              <Table>
                <thead className="sticky top-0">
                  <tr>
                    <Th>Case</Th>
                    <Th>Expected</Th>
                    <Th>Actual</Th>
                    <Th>Result</Th>
                  </tr>
                </thead>
                <tbody>
                  {cases.map((c) => (
                    <Tr key={c.case_id}>
                      <Td className="mono">{c.case_id}</Td>
                      <Td><Outcome v={c.expected} /></Td>
                      <Td><Outcome v={c.actual} /></Td>
                      <Td>{c.passed ? <Badge tone="allow">pass</Badge> : <Badge tone="deny">fail</Badge>}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}

function Outcome({ v }: { v: unknown }) {
  const d = DecisionEnum.safeParse(v);
  if (d.success) return <DecisionBadge decision={d.data} />;
  if (v && typeof v === 'object' && 'decision' in v) {
    const dd = DecisionEnum.safeParse((v as { decision: unknown }).decision);
    if (dd.success) return <DecisionBadge decision={dd.data} />;
  }
  return <code className="mono text-xs text-muted">{typeof v === 'string' ? v : JSON.stringify(v)}</code>;
}

/** Normalise `confusion` (shape left to backend): nested map, list of cells, or {labels, matrix}. */
function toMatrix(c: unknown): { labels: string[]; get: (exp: string, act: string) => number } | null {
  if (!c || typeof c !== 'object') return null;
  const cells = new Map<string, number>();
  const labels = new Set<string>();
  const add = (e: string, a: string, n: number) => {
    labels.add(e);
    labels.add(a);
    cells.set(`${e}|${a}`, (cells.get(`${e}|${a}`) ?? 0) + n);
  };
  if (Array.isArray(c)) {
    for (const x of c) {
      if (x && typeof x === 'object' && 'expected' in x && 'actual' in x) {
        const o = x as { expected: unknown; actual: unknown; count?: unknown };
        add(String(o.expected), String(o.actual), typeof o.count === 'number' ? o.count : 1);
      }
    }
  } else if ('labels' in c && 'matrix' in c && Array.isArray((c as { labels: unknown }).labels)) {
    const o = c as { labels: string[]; matrix: number[][] };
    o.labels.forEach((e, i) => o.labels.forEach((a, j) => add(e, a, o.matrix[i]?.[j] ?? 0)));
  } else {
    for (const [e, row] of Object.entries(c as Record<string, unknown>)) {
      if (row && typeof row === 'object') for (const [a, n] of Object.entries(row as Record<string, unknown>)) if (typeof n === 'number') add(e, a, n);
    }
  }
  if (!labels.size) return null;
  const order = ['ALLOW', 'REQUIRE_APPROVAL', 'DENY'];
  const sorted = [...labels].sort((a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99) || a.localeCompare(b));
  return { labels: sorted, get: (e, a) => cells.get(`${e}|${a}`) ?? 0 };
}

function Confusion({ e }: { e: Evaluation }) {
  const m = useMemo(() => toMatrix(e.confusion), [e.confusion]);
  if (!m) return <Card><CardHeader title="Confusion matrix" /><EmptyState title="No confusion matrix returned" /></Card>;
  const max = Math.max(1, ...m.labels.flatMap((r) => m.labels.map((c) => m.get(r, c))));
  return (
    <Card>
      <CardHeader title="Confusion matrix" description="Rows: expected decision · Columns: actual decision. Off-diagonal cells are errors." />
      <div className="overflow-x-auto p-4">
        <table className="border-separate border-spacing-1 text-xs" aria-label="Confusion matrix">
          <thead>
            <tr>
              <th className="p-1 text-left text-2xs font-normal text-subtle">expected ↓ / actual →</th>
              {m.labels.map((l) => (
                <th key={l} scope="col" className="p-1 font-normal">{(['ALLOW', 'DENY', 'REQUIRE_APPROVAL'] as string[]).includes(l) ? <DecisionBadge decision={l as 'ALLOW'} /> : <span className="mono">{l}</span>}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {m.labels.map((r) => (
              <tr key={r}>
                <th scope="row" className="p-1 text-left font-normal">{(['ALLOW', 'DENY', 'REQUIRE_APPROVAL'] as string[]).includes(r) ? <DecisionBadge decision={r as 'ALLOW'} /> : <span className="mono">{r}</span>}</th>
                {m.labels.map((c) => {
                  const n = m.get(r, c);
                  const diag = r === c;
                  const intensity = n / max;
                  return (
                    <td
                      key={c}
                      className={cn('h-14 w-24 rounded text-center text-base font-semibold tabular-nums ring-1 ring-inset', diag ? 'text-allow ring-allow/30' : n > 0 ? 'text-deny ring-deny/40' : 'text-subtle ring-border')}
                      style={{ background: n > 0 ? `rgb(var(${diag ? '--allow' : '--deny'}) / ${0.06 + intensity * 0.22})` : undefined }}
                      aria-label={`expected ${r}, actual ${c}: ${n}${!diag && n > 0 ? ' (error)' : ''}`}
                    >
                      {n}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

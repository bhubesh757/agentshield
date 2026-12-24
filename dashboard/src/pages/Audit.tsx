import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable } from '@tanstack/react-table';
import { useVirtualizer } from '@tanstack/react-virtual';
import { Filter, Link2, RefreshCw, ShieldCheck, ShieldX } from 'lucide-react';
import { errorMessage } from '@/api/client';
import { useAuditEvent, useAuditEvents, useAuditVerify } from '@/api/queries';
import type { AuditEvent } from '@/api/schemas';
import { useAuth } from '@/lib/auth';
import { cn, formatDateTime, isoToLocalInput, localInputToIso, shortId } from '@/lib/utils';
import { Card } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Sheet } from '@/components/ui/dialog';
import { Field, Input, Select } from '@/components/ui/form';
import { Kv, PageHeader } from '@/components/ui/misc';
import { Badge } from '@/components/ui/badge';
import { DecisionBadge, RiskChip } from '@/components/domain/decision';
import { HashText } from '@/components/domain/hash';
import { JsonView } from '@/components/domain/redacted';
import { EmptyState, ErrorState, LoadingRows } from '@/components/domain/states';

const FILTER_KEYS = ['event_type', 'agent_id', 'tool_name', 'decision', 'policy_id', 'correlation_id', 'since', 'until'] as const;
const EVENT_TYPES = ['tool_call.decision', 'tool_call.executed', 'approval.created', 'approval.decided', 'approval.consumed', 'security.cross_tenant', 'policy.draft_created', 'policy.activated', 'policy.dry_run', 'registry.changed', 'investigation.completed', 'evaluation.completed'];

const col = createColumnHelper<AuditEvent>();
const columns = [
  col.accessor('seq', { header: 'Seq', size: 64, cell: (c) => <span className="mono text-subtle">{c.getValue() ?? '—'}</span> }),
  col.accessor('ts', { header: 'Time', size: 168, cell: (c) => <span className="whitespace-nowrap tabular-nums text-muted">{formatDateTime(c.getValue())}</span> }),
  col.accessor('event_type', { header: 'Event', size: 190, cell: (c) => <span className="mono">{c.getValue()}</span> }),
  col.accessor('decision', { header: 'Decision', size: 108, cell: (c) => (c.getValue() ? <DecisionBadge decision={c.getValue()} /> : <span className="text-subtle">—</span>) }),
  col.accessor('risk_tier', { header: 'Risk', size: 72, cell: (c) => <RiskChip tier={c.getValue()} /> }),
  col.accessor('tool_name', { header: 'Tool', size: 160, cell: (c) => <span className="mono truncate">{c.getValue() ?? '—'}</span> }),
  col.accessor((r) => r.agent_id ?? r.actor_id, { id: 'actor', header: 'Agent / actor', size: 150, cell: (c) => <span className="mono truncate text-muted">{shortId(c.getValue())}</span> }),
  col.accessor('policy_ids', { header: 'Policy', size: 110, cell: (c) => <span className="mono truncate">{(c.getValue() ?? []).join(', ') || '—'}</span> }),
  col.accessor('correlation_id', { header: 'Correlation', size: 120, cell: (c) => <span className="mono truncate text-subtle">{shortId(c.getValue())}</span> }),
];

export default function AuditPage() {
  const { me } = useAuth();
  const [params, setParams] = useSearchParams();
  const filters = useMemo(() => {
    const f: Record<string, string> = {};
    for (const k of FILTER_KEYS) {
      const v = params.get(k);
      if (v) f[k] = v;
    }
    return f;
  }, [params]);
  const selected = params.get('event');
  const q = useAuditEvents(filters);
  const rows = useMemo(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data]);
  const table = useReactTable({ data: rows, columns, getCoreRowModel: getCoreRowModel() });
  const scrollRef = useRef<HTMLDivElement>(null);
  const virt = useVirtualizer({ count: rows.length, getScrollElement: () => scrollRef.current, estimateSize: () => 36, overscan: 12 });

  const setSelected = (id: string | null) => {
    const p = new URLSearchParams(params);
    if (id) p.set('event', id);
    else p.delete('event');
    setParams(p, { replace: true });
  };

  const total = columns.reduce((a, c) => a + (c.size ?? 120), 0);
  const items = virt.getVirtualItems();
  const last = items[items.length - 1];
  const lastIndex = last?.index ?? -1;
  const { hasNextPage, isFetchingNextPage, fetchNextPage } = q;
  useEffect(() => {
    if (lastIndex >= 0 && lastIndex >= rows.length - 15 && hasNextPage && !isFetchingNextPage) void fetchNextPage();
  }, [lastIndex, rows.length, hasNextPage, isFetchingNextPage, fetchNextPage]);

  return (
    <>
      <PageHeader
        title="Audit Explorer"
        description="Append-only, tenant-scoped record of every decision, approval and change. Arguments are redacted before storage."
        actions={
          <>
            {me?.role === 'admin' && <VerifyChain />}
            <Button variant="outline" size="sm" onClick={() => void q.refetch()} loading={q.isRefetching && !q.isFetchingNextPage}>
              <RefreshCw /> Refresh
            </Button>
          </>
        }
      />
      <Filters
        key={JSON.stringify(filters)}
        initial={filters}
        onApply={(f) => {
          const p = new URLSearchParams();
          for (const [k, v] of Object.entries(f)) if (v) p.set(k, v);
          setParams(p);
        }}
      />
      <Card className="mt-4 overflow-hidden">
        {q.isPending ? (
          <LoadingRows rows={10} />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState title={Object.keys(filters).length ? 'No events match these filters' : 'No audit events yet'}>
            {Object.keys(filters).length ? 'Clear or widen the filters.' : 'Events appear once agents call tools through the gateway.'}
          </EmptyState>
        ) : (
          <div ref={scrollRef} className="max-h-[calc(100vh-300px)] min-h-[320px] overflow-auto" role="region" aria-label="Audit events" tabIndex={0}>
            <div style={{ minWidth: total }}>
              <div className="sticky top-0 z-10 flex border-b border-border bg-panel" role="row">
                {table.getHeaderGroups()[0]!.headers.map((h) => (
                  <div key={h.id} role="columnheader" className="flex h-8 shrink-0 items-center px-3 text-2xs font-semibold uppercase tracking-[0.06em] text-subtle" style={{ width: h.column.getSize() }}>
                    {flexRender(h.column.columnDef.header, h.getContext())}
                  </div>
                ))}
              </div>
              <div style={{ height: virt.getTotalSize(), position: 'relative' }}>
                {items.map((vi) => {
                  const row = table.getRowModel().rows[vi.index]!;
                  const ev = row.original;
                  return (
                    <div
                      key={row.id}
                      role="row"
                      tabIndex={0}
                      onClick={() => setSelected(ev.id)}
                      onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), setSelected(ev.id))}
                      className={cn('absolute left-0 flex w-full cursor-pointer items-center border-b border-border/60 text-[12.5px] hover:bg-raised/60 focus-visible:bg-raised', selected === ev.id && 'bg-raised', ev.event_type.startsWith('security.') && 'bg-deny/5')}
                      style={{ height: vi.size, transform: `translateY(${vi.start}px)` }}
                    >
                      {row.getVisibleCells().map((c) => (
                        <div key={c.id} className="flex shrink-0 items-center overflow-hidden px-3" style={{ width: c.column.getSize() }}>
                          {flexRender(c.column.columnDef.cell, c.getContext())}
                        </div>
                      ))}
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        )}
        {rows.length > 0 && (
          <div className="flex items-center justify-between border-t border-border px-4 py-2 text-2xs text-subtle">
            <span>
              {rows.length} event{rows.length === 1 ? '' : 's'} loaded{q.hasNextPage ? ' · scroll for more' : ' · end of results'}
            </span>
            {q.isFetchingNextPage && <span>Loading more…</span>}
            {q.isFetchNextPageError && <span className="text-deny">Could not load more: {errorMessage(q.error)}</span>}
          </div>
        )}
      </Card>
      <EventDrawer id={selected} onClose={() => setSelected(null)} onFilterCorrelation={(cid) => setParams(new URLSearchParams({ correlation_id: cid }))} />
    </>
  );
}

function Filters({ initial, onApply }: { initial: Record<string, string>; onApply: (f: Record<string, string>) => void }) {
  const [f, setF] = useState<Record<string, string>>(initial);
  const set = (k: string, v: string) => setF((p) => ({ ...p, [k]: v }));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onApply({ ...f, since: localInputToIso(f.since_local ?? '') ?? f.since ?? '', until: localInputToIso(f.until_local ?? '') ?? f.until ?? '', since_local: '', until_local: '' });
  };
  return (
    <form onSubmit={submit} className="grid grid-cols-2 gap-3 rounded-md border border-border bg-panel p-3 md:grid-cols-4 xl:grid-cols-[repeat(8,minmax(0,1fr))_auto]" aria-label="Audit filters">
      <Field label="Event type" htmlFor="f-type">
        <Select id="f-type" value={f.event_type ?? ''} onChange={(e) => set('event_type', e.target.value)}>
          <option value="">Any</option>
          {EVENT_TYPES.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </Select>
      </Field>
      <Field label="Decision" htmlFor="f-dec">
        <Select id="f-dec" value={f.decision ?? ''} onChange={(e) => set('decision', e.target.value)}>
          <option value="">Any</option>
          <option value="ALLOW">ALLOW</option>
          <option value="DENY">DENY</option>
          <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
        </Select>
      </Field>
      <Field label="Agent ID" htmlFor="f-agent">
        <Input id="f-agent" value={f.agent_id ?? ''} onChange={(e) => set('agent_id', e.target.value)} placeholder="uuid" />
      </Field>
      <Field label="Tool" htmlFor="f-tool">
        <Input id="f-tool" value={f.tool_name ?? ''} onChange={(e) => set('tool_name', e.target.value)} placeholder="deployment.apply" />
      </Field>
      <Field label="Policy" htmlFor="f-pol">
        <Input id="f-pol" value={f.policy_id ?? ''} onChange={(e) => set('policy_id', e.target.value)} placeholder="POL-002" />
      </Field>
      <Field label="Correlation ID" htmlFor="f-corr">
        <Input id="f-corr" value={f.correlation_id ?? ''} onChange={(e) => set('correlation_id', e.target.value)} />
      </Field>
      <Field label="Since" htmlFor="f-since">
        <Input id="f-since" type="datetime-local" value={f.since_local ?? isoToLocalInput(f.since)} onChange={(e) => set('since_local', e.target.value)} />
      </Field>
      <Field label="Until" htmlFor="f-until">
        <Input id="f-until" type="datetime-local" value={f.until_local ?? isoToLocalInput(f.until)} onChange={(e) => set('until_local', e.target.value)} />
      </Field>
      <div className="col-span-2 flex items-end gap-2 md:col-span-4 xl:col-span-1">
        <Button type="submit" variant="primary" size="md">
          <Filter /> Apply
        </Button>
        <Button
          type="button"
          variant="ghost"
          onClick={() => {
            setF({});
            onApply({});
          }}
        >
          Clear
        </Button>
      </div>
    </form>
  );
}

function VerifyChain() {
  const v = useAuditVerify();
  return (
    <div className="flex items-center gap-2">
      {v.data && (
        <Badge tone={v.data.ok ? 'allow' : 'deny'} role="status">
          {v.data.ok ? <ShieldCheck /> : <ShieldX />}
          {v.data.ok ? `Chain intact · ${v.data.checked} checked` : `Chain broken at seq ${v.data.first_bad_seq ?? '?'}`}
        </Badge>
      )}
      {v.isError && <span className="text-xs text-deny">{errorMessage(v.error)}</span>}
      <Button variant="outline" size="sm" onClick={() => v.mutate()} loading={v.isPending}>
        <ShieldCheck /> Verify hash chain
      </Button>
    </div>
  );
}

function EventDrawer({ id, onClose, onFilterCorrelation }: { id: string | null; onClose: () => void; onFilterCorrelation: (cid: string) => void }) {
  const q = useAuditEvent(id);
  const e = q.data;
  return (
    <Sheet open={!!id} onOpenChange={(o) => !o && onClose()} title={e ? e.event_type : 'Audit event'} subtitle={id ?? undefined} width="w-[min(100vw,720px)]">
      {q.isPending ? (
        <LoadingRows rows={8} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : e ? (
        <div className="space-y-5 p-5">
          <dl className="divide-y divide-border/60">
            <Kv label="Sequence" mono>{e.seq ?? '—'}</Kv>
            <Kv label="Time">{formatDateTime(e.ts)}</Kv>
            <Kv label="Actor">
              <span className="mono">{e.actor_type ?? '—'}</span> · <span className="mono">{e.actor_id ?? '—'}</span>
            </Kv>
            {e.agent_id && <Kv label="Agent" mono>{e.agent_id}</Kv>}
            {e.tool_name && <Kv label="Tool" mono>{e.tool_name}</Kv>}
            {e.decision && <Kv label="Decision"><DecisionBadge decision={e.decision} size="md" /></Kv>}
            {e.risk_tier && <Kv label="Risk"><RiskChip tier={e.risk_tier} /></Kv>}
            {!!e.policy_ids?.length && <Kv label="Policies" mono>{e.policy_ids.join(', ')}</Kv>}
            {!!e.finding_codes?.length && (
              <Kv label="Findings">
                <span className="flex flex-wrap gap-1">
                  {e.finding_codes.map((f) => (
                    <Badge key={f} tone={f.includes('SECRET') || f.includes('TENANT') ? 'deny' : 'approval'}>{f}</Badge>
                  ))}
                </span>
              </Kv>
            )}
            {e.action_hash && <Kv label="Action hash"><HashText value={e.action_hash} /></Kv>}
            {e.correlation_id && (
              <Kv label="Correlation">
                <span className="inline-flex items-center gap-2">
                  <HashText value={e.correlation_id} />
                  <Button size="sm" variant="ghost" onClick={() => onFilterCorrelation(e.correlation_id!)}>
                    <Link2 /> Show chain
                  </Button>
                </span>
              </Kv>
            )}
            <Kv label="Prev hash"><HashText value={e.prev_hash} /></Kv>
            <Kv label="Hash"><HashText value={e.hash} /></Kv>
          </dl>
          <div>
            <h3 className="mb-2 text-xs font-semibold">Payload (redacted at the gateway)</h3>
            <JsonView value={e.payload ?? null} />
          </div>
        </div>
      ) : null}
    </Sheet>
  );
}

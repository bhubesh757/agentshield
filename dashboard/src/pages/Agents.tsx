import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Bot, Network, Search } from 'lucide-react';
import { useAgent, useAgents } from '@/api/queries';
import { formatDateTime } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Sheet } from '@/components/ui/dialog';
import { Input } from '@/components/ui/form';
import { Kv, PageHeader } from '@/components/ui/misc';
import { Table, Td, Th, Tr } from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, QueryState } from '@/components/domain/states';
import { StatusBadge } from '@/components/domain/status';
import { RecentCalls } from '@/components/domain/RecentCalls';
import { JsonView } from '@/components/domain/redacted';

const TRUST_TONE: Record<string, 'neutral' | 'info' | 'approval' | 'deny'> = { low: 'neutral', standard: 'info', elevated: 'approval', untrusted: 'deny' };

export default function AgentsPage() {
  const q = useAgents();
  const [params, setParams] = useSearchParams();
  const selected = params.get('agent');
  const [filter, setFilter] = useState('');
  const items = useMemo(() => (q.data?.items ?? []).filter((a) => !filter || `${a.name} ${a.owner ?? ''}`.toLowerCase().includes(filter.toLowerCase())), [q.data, filter]);

  return (
    <>
      <PageHeader
        title="Agents"
        description="Registered agent identities. Each one gets its own token and can only call the tools it is granted, subject to policy."
        actions={
          <Button asChild variant="outline" size="sm">
            <Link to="/graph">
              <Network /> Permission graph
            </Link>
          </Button>
        }
      />
      <Card>
        <CardHeader
          title={`${q.data?.items.length ?? '–'} agents`}
          actions={
            <div className="relative">
              <Search className="pointer-events-none absolute left-2 top-2 size-3.5 text-subtle" aria-hidden />
              <Input aria-label="Filter agents" placeholder="Filter by name or owner" className="w-56 pl-7" value={filter} onChange={(e) => setFilter(e.target.value)} />
            </div>
          }
        />
        <QueryState q={q} empty={(d) => d.items.length === 0} emptyTitle="No agents registered" emptyBody="Agents are created by an admin (POST /v1/agents) or by the seed script.">
          {() =>
            items.length === 0 ? (
              <EmptyState title="No agents match the filter" />
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Name</Th>
                    <Th>Owner</Th>
                    <Th>Trust</Th>
                    <Th>Status</Th>
                    <Th>Allowed tools</Th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((a) => (
                    <Tr key={a.id} tabIndex={0} onClick={() => setParams({ agent: a.id })} onKeyDown={(e) => e.key === 'Enter' && setParams({ agent: a.id })}>
                      <Td>
                        <span className="inline-flex items-center gap-2">
                          <Bot className="size-3.5 text-subtle" aria-hidden />
                          <span className="mono font-medium">{a.name}</span>
                        </span>
                      </Td>
                      <Td className="text-muted">{a.owner ?? '—'}</Td>
                      <Td>{a.trust_level ? <Badge tone={TRUST_TONE[a.trust_level] ?? 'neutral'}>{a.trust_level}</Badge> : '—'}</Td>
                      <Td><StatusBadge status={a.status} /></Td>
                      <Td>
                        <span className="flex flex-wrap gap-1">
                          {(a.allowed_tools ?? []).slice(0, 4).map((t) => (
                            <code key={t} className="mono rounded bg-raised px-1 text-2xs text-muted">{t}</code>
                          ))}
                          {(a.allowed_tools?.length ?? 0) > 4 && <span className="text-2xs text-subtle">+{(a.allowed_tools?.length ?? 0) - 4}</span>}
                          {!a.allowed_tools?.length && <span className="text-subtle">none</span>}
                        </span>
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </QueryState>
      </Card>
      <AgentDrawer id={selected} onClose={() => setParams({})} />
    </>
  );
}

function AgentDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const q = useAgent(id);
  const a = q.data;
  return (
    <Sheet open={!!id} onOpenChange={(o) => !o && onClose()} title={a?.name ?? 'Agent'} subtitle={id ?? undefined} width="w-[min(100vw,760px)]">
      {q.isPending ? (
        <LoadingRows rows={8} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : a ? (
        <div className="space-y-5 p-5">
          <dl className="divide-y divide-border/60">
            <Kv label="Identity" mono>{a.id}</Kv>
            <Kv label="Owner">{a.owner ?? '—'}</Kv>
            <Kv label="Trust level">{a.trust_level ?? '—'}</Kv>
            <Kv label="Status"><StatusBadge status={a.status} /></Kv>
            <Kv label="Registered">{formatDateTime(a.created_at)}</Kv>
            <Kv label="Allowed tools">
              <span className="flex flex-wrap gap-1">
                {(a.allowed_tools ?? []).map((t) => (
                  <code key={t} className="mono rounded bg-raised px-1.5 py-px text-2xs">{t}</code>
                ))}
                {!a.allowed_tools?.length && <span className="text-subtle">none</span>}
              </span>
            </Kv>
          </dl>
          <p className="text-2xs text-subtle">An allowlist entry is necessary but not sufficient: policy still decides every call, and an explicit DENY always wins.</p>
          {a.stats && Object.keys(a.stats).length > 0 && (
            <div>
              <h3 className="mb-2 text-xs font-semibold">Stats</h3>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                {Object.entries(a.stats).map(([k, v]) =>
                  typeof v === 'number' || typeof v === 'string' ? (
                    <div key={k} className="rounded border border-border bg-bg px-3 py-2">
                      <div className="text-2xs text-subtle">{k.replace(/_/g, ' ')}</div>
                      <div className="mt-0.5 text-base font-semibold tabular-nums">{String(v)}</div>
                    </div>
                  ) : null,
                )}
              </div>
              {Object.values(a.stats).some((v) => typeof v === 'object' && v !== null) && <JsonView value={a.stats} className="mt-2" />}
            </div>
          )}
          <div>
            <h3 className="mb-2 text-xs font-semibold">Recent calls</h3>
            <div className="rounded border border-border">
              <RecentCalls calls={a.recent_calls} />
            </div>
          </div>
        </div>
      ) : null}
    </Sheet>
  );
}

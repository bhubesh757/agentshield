import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CircleCheck, Hourglass, OctagonX, ShieldAlert, Activity, Inbox } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from 'recharts';
import { useApprovals, useOverview } from '@/api/queries';
import type { Overview } from '@/api/schemas';
import { useAuth } from '@/lib/auth';
import { useTokenColors } from '@/lib/theme';
import { cn, formatNumber, formatPercent } from '@/lib/utils';
import { Card, CardBody, CardHeader } from '@/components/ui/card';
import { PageHeader, Skeleton } from '@/components/ui/misc';
import { Segmented } from '@/components/ui/tabs';
import { EmptyState, ErrorState, LoadingRows } from '@/components/domain/states';
import { LiveFeed } from '@/components/domain/LiveFeed';
import { RiskChip } from '@/components/domain/decision';
import { Countdown, serverRemaining, useNow } from '@/components/domain/status';

const WINDOWS = [
  { value: '1h', label: '1h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
] as const;
type Win = (typeof WINDOWS)[number]['value'];

export function OverviewPage() {
  const [win, setWin] = useState<Win>('24h');
  const q = useOverview(win);
  return (
    <>
      <PageHeader
        title="Overview"
        description="Every tool call your agents made through the gateway, and what policy decided."
        actions={<Segmented label="Time window" value={win} onChange={setWin} options={[...WINDOWS]} />}
      />
      {q.isError && !q.data ? (
        <Card className="mb-4">
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        </Card>
      ) : (
        <Kpis data={q.data} loading={q.isPending} />
      )}
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader title="Decision mix over time" description={`Calls per bucket, last ${win}`} />
          <CardBody className="h-[280px] pt-2">
            {q.isPending ? <Skeleton className="h-full w-full" /> : q.data ? <MixChart series={q.data.series} /> : <ErrorState error={q.error} compact className="h-full" />}
          </CardBody>
        </Card>
        <PendingApprovals />
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader title="Top agents" description="By call volume in window" actions={<Link to="/agents" className="text-xs text-accent hover:underline">All agents</Link>} />
          {q.isPending ? <LoadingRows rows={4} /> : !q.data ? <ErrorState error={q.error} compact /> : q.data.top_agents.length > 0 ? <TopAgents data={q.data} /> : <EmptyState title="No agent activity in this window" />}
        </Card>
        <Card className="xl:col-span-2">
          <CardHeader title="Live activity" description="Pushed from the gateway as events are written" />
          <LiveFeed />
        </Card>
      </div>
    </>
  );
}

function Kpis({ data, loading }: { data: Overview | undefined; loading: boolean }) {
  const tiles = [
    { label: 'Tool calls', value: data?.calls, icon: Activity, tone: 'text-fg', sub: null as string | null },
    { label: 'Allowed', value: data?.allowed, icon: CircleCheck, tone: 'text-allow', sub: data && data.calls ? formatPercent(data.allowed / data.calls) : null },
    { label: 'Denied', value: data?.denied, icon: OctagonX, tone: 'text-deny', sub: data && data.calls ? formatPercent(data.denied / data.calls) : null },
    { label: 'Approval required', value: data?.approval_required, icon: Hourglass, tone: 'text-approval', sub: data && data.calls ? formatPercent(data.approval_required / data.calls) : null },
    { label: 'High-risk (R3–R4)', value: data?.high_risk, icon: ShieldAlert, tone: 'text-r3', sub: null },
    { label: 'Pending approvals', value: data?.pending_approvals, icon: Inbox, tone: 'text-approval', sub: 'awaiting a human', link: '/approvals' },
  ];
  return (
    <div className="grid grid-cols-2 gap-px overflow-hidden rounded-md border border-border bg-border md:grid-cols-3 xl:grid-cols-6">
      {tiles.map((t) => (
        <div key={t.label} className="bg-panel px-4 py-3.5">
          <div className="flex items-center gap-1.5 text-xs text-muted">
            <t.icon className={cn('size-3.5', t.tone)} aria-hidden />
            {t.label}
          </div>
          {loading ? (
            <Skeleton className="mt-2 h-7 w-16" />
          ) : (
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums tracking-tight">{formatNumber(t.value)}</span>
              {t.sub && <span className="text-2xs text-subtle">{t.sub}</span>}
            </div>
          )}
          {'link' in t && t.link && !loading && (
            <Link to={t.link} className="mt-1 inline-flex items-center gap-1 text-2xs text-accent hover:underline">
              Open queue <ArrowRight className="size-3" />
            </Link>
          )}
        </div>
      ))}
    </div>
  );
}

function MixChart({ series }: { series: Overview['series'] }) {
  const c = useTokenColors();
  const rows = useMemo(
    () =>
      series.map((s) => ({
        bucket: s.bucket,
        label: fmtBucket(s.bucket),
        Allow: s.ALLOW ?? 0,
        Approval: s.REQUIRE_APPROVAL ?? 0,
        Deny: s.DENY ?? 0,
      })),
    [series],
  );
  const total = rows.reduce((a, r) => a + r.Allow + r.Approval + r.Deny, 0);
  if (rows.length === 0 || total === 0) return <EmptyState title="No tool calls in this window" className="h-full">Decisions appear here once agents call tools through the gateway.</EmptyState>;
  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 0, left: -18 }} barCategoryGap="18%">
        <CartesianGrid stroke={c.border} vertical={false} />
        <XAxis dataKey="label" tick={{ fill: c.subtle, fontSize: 11 }} tickLine={false} axisLine={{ stroke: c.border }} minTickGap={16} />
        <YAxis allowDecimals={false} tick={{ fill: c.subtle, fontSize: 11 }} tickLine={false} axisLine={false} />
        <RTooltip
          cursor={{ fill: c.raised }}
          contentStyle={{ background: c.panel, border: `1px solid ${c['border-strong']}`, borderRadius: 6, fontSize: 12, color: c.fg }}
          labelStyle={{ color: c.muted }}
        />
        <Legend iconType="square" iconSize={9} wrapperStyle={{ fontSize: 11, color: c.muted }} />
        <Bar dataKey="Allow" name="ALLOW" stackId="d" fill={c.allow} isAnimationActive={false} />
        <Bar dataKey="Approval" name="REQUIRE_APPROVAL" stackId="d" fill={c.approval} isAnimationActive={false} />
        <Bar dataKey="Deny" name="DENY" stackId="d" fill={c.deny} radius={[2, 2, 0, 0]} isAnimationActive={false} />
      </BarChart>
    </ResponsiveContainer>
  );
}

function fmtBucket(b: string): string {
  const d = new Date(b);
  if (Number.isNaN(d.getTime())) return b;
  return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false });
}

function TopAgents({ data }: { data: Overview }) {
  const max = Math.max(...data.top_agents.map((a) => a.calls), 1);
  return (
    <ol className="space-y-2.5 p-4">
      {data.top_agents.slice(0, 8).map((a) => (
        <li key={a.agent_id}>
          <div className="mb-1 flex items-center justify-between text-xs">
            <Link to={`/agents?agent=${encodeURIComponent(a.agent_id)}`} className="mono truncate text-fg hover:text-accent">
              {a.name ?? a.agent_id}
            </Link>
            <span className="tabular-nums text-muted">{formatNumber(a.calls)}</span>
          </div>
          <div className="h-1.5 rounded-full bg-raised" aria-hidden>
            <div className="h-full rounded-full bg-info/70" style={{ width: `${(a.calls / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ol>
  );
}

function PendingApprovals() {
  const { me } = useAuth();
  const q = useApprovals('pending');
  const now = useNow();
  const receivedAt = q.dataUpdatedAt;
  return (
    <Card>
      <CardHeader title="Pending approvals" description="Oldest expiry first" actions={<Link to="/approvals" className="text-xs text-accent hover:underline">Open queue</Link>} />
      {q.isPending ? (
        <LoadingRows rows={4} />
      ) : q.isError ? (
        <ErrorState error={q.error} compact onRetry={() => void q.refetch()} />
      ) : q.data.items.length === 0 ? (
        <EmptyState title="No pending approvals" icon={<Inbox className="size-4" />}>
          Actions that need a human decision will appear here.
        </EmptyState>
      ) : (
        <ul className="divide-y divide-border/70">
          {[...q.data.items]
            .sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at))
            .slice(0, 6)
            .map((a) => (
              <li key={a.id}>
                <Link to={`/approvals/${a.id}`} className="flex items-center gap-3 px-4 py-2.5 hover:bg-raised/60">
                  <RiskChip tier={a.risk_tier} />
                  <div className="min-w-0 flex-1">
                    <p className="mono truncate text-[12.5px]">{a.tool_name ?? 'tool'}</p>
                    <p className="truncate text-2xs text-subtle">
                      {a.agent?.name ?? a.agent?.id ?? 'agent'} · {a.environment ?? '—'} · {a.policy_rule_id ?? '—'}
                    </p>
                  </div>
                  <Countdown remainingMs={serverRemaining(a.expires_at, a.server_now ?? q.data.server_now, receivedAt, now)} className="text-xs" />
                </Link>
              </li>
            ))}
        </ul>
      )}
      {me?.role !== 'approver' && q.data && q.data.items.length > 0 && <p className="border-t border-border px-4 py-2 text-2xs text-subtle">Only approvers can decide. You can view details.</p>}
    </Card>
  );
}

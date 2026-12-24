import { useMemo, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import { AlertTriangle, Plus, RefreshCw, Server, ShieldOff, Wrench } from 'lucide-react';
import { ApiError, errorMessage } from '@/api/client';
import { clearStepUpToken, getStepUpToken, setStepUpToken } from '@/api/token';
import { useDiscover, useMcpServers, usePatchTool, useRegisterServer, useStepUp, useTool, useTools } from '@/api/queries';
import type { DiscoverResult, McpServer, RiskTier, Tool } from '@/api/schemas';
import { hasRole, useAuth } from '@/lib/auth';
import { formatRelative } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent, Sheet } from '@/components/ui/dialog';
import { Field, Input } from '@/components/ui/form';
import { Kv, PageHeader } from '@/components/ui/misc';
import { Segmented } from '@/components/ui/tabs';
import { Table, Td, Th, Tr } from '@/components/ui/table';
import { RiskChip } from '@/components/domain/decision';
import { HashText } from '@/components/domain/hash';
import { JsonView } from '@/components/domain/redacted';
import { EmptyState, ErrorState, LoadingRows, QueryState } from '@/components/domain/states';
import { StatusBadge } from '@/components/domain/status';
import { RecentCalls } from '@/components/domain/RecentCalls';

const TIERS: ('all' | RiskTier)[] = ['all', 'R0', 'R1', 'R2', 'R3', 'R4'];

export default function ToolsPage() {
  const { me } = useAuth();
  const tools = useTools();
  const servers = useMcpServers(hasRole(me, 'admin', 'analyst'));
  const [params, setParams] = useSearchParams();
  const [tier, setTier] = useState<'all' | RiskTier>('all');
  const selected = params.get('tool');
  const serverName = useMemo(() => new Map((servers.data?.items ?? []).map((s) => [s.id, s.name])), [servers.data]);
  const rows = useMemo(() => (tools.data?.items ?? []).filter((t) => tier === 'all' || t.risk_tier === tier), [tools.data, tier]);

  return (
    <>
      <PageHeader title="MCP Tools" description="Tools discovered from MCP servers. New or changed tools stay disabled until an owner reviews them; a schema change on an approved tool disables it (rug-pull defence)." />
      {hasRole(me, 'admin', 'analyst') && <Servers q={servers} canDiscover={me?.role === 'admin'} />}
      <Card className="mt-4">
        <CardHeader
          title="Tool catalog"
          description={tools.data ? `${tools.data.items.length} tools` : undefined}
          actions={<Segmented label="Risk tier filter" value={tier} onChange={setTier} options={TIERS.map((t) => ({ value: t, label: t === 'all' ? 'All' : t }))} />}
        />
        <QueryState q={tools} empty={(d) => d.items.length === 0} emptyTitle="No tools registered" emptyBody="Run discovery on an MCP server to import its tools.">
          {() =>
            rows.length === 0 ? (
              <EmptyState title={`No ${tier} tools`} />
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Tool</Th>
                    <Th>Risk</Th>
                    <Th>Server</Th>
                    <Th>Version</Th>
                    <Th>Data class</Th>
                    <Th>Review</Th>
                    <Th>Enabled</Th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((t) => (
                    <Tr key={t.id} tabIndex={0} onClick={() => setParams({ tool: t.id })} onKeyDown={(e) => e.key === 'Enter' && setParams({ tool: t.id })}>
                      <Td>
                        <span className="inline-flex items-center gap-2">
                          <Wrench className="size-3.5 text-subtle" aria-hidden />
                          <span className="mono font-medium">{t.name}</span>
                          {t.input_schema === null && <Badge tone="deny">no schema</Badge>}
                        </span>
                      </Td>
                      <Td><RiskChip tier={t.risk_tier} /></Td>
                      <Td className="mono text-muted">{t.server_name ?? (t.server_id ? serverName.get(t.server_id) ?? t.server_id.slice(0, 8) : '—')}</Td>
                      <Td className="mono text-muted">{t.version ?? '—'}</Td>
                      <Td className="text-muted">{t.data_classification ?? '—'}</Td>
                      <Td><StatusBadge status={t.review_status ?? (t.needs_review ? 'pending_review' : null)} /></Td>
                      <Td>{t.enabled === false ? <Badge tone="deny"><ShieldOff /> disabled</Badge> : t.enabled ? <Badge tone="allow">enabled</Badge> : '—'}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            )
          }
        </QueryState>
      </Card>
      <ToolDrawer id={selected} onClose={() => setParams({})} canEdit={me?.role === 'admin'} />
    </>
  );
}

function Servers({ q, canDiscover }: { q: ReturnType<typeof useMcpServers>; canDiscover: boolean }) {
  const [registering, setRegistering] = useState(false);
  return (
    <Card>
      <CardHeader
        title="MCP servers"
        description="Discovery runs initialize + tools/list and diffs the result against the registry."
        actions={
          canDiscover ? (
            <Button size="sm" variant="outline" onClick={() => setRegistering(true)}>
              <Plus /> Register server
            </Button>
          ) : undefined
        }
      />
      <RegisterServerDialog open={registering} onClose={() => setRegistering(false)} />
      <QueryState q={q} rows={2} empty={(d) => d.items.length === 0} emptyTitle="No MCP servers registered">
        {(d) => (
          <ul className="grid gap-px bg-border md:grid-cols-2 xl:grid-cols-3">
            {d.items.map((s) => (
              <ServerTile key={s.id} s={s} canDiscover={canDiscover} />
            ))}
          </ul>
        )}
      </QueryState>
    </Card>
  );
}

/** Admin + step-up (D-024). Only URLs under an operator-allowed upstream are accepted; others get 400 UPSTREAM_NOT_ALLOWED and are never contacted. */
function RegisterServerDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [ref, setRef] = useState('');
  const [password, setPassword] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const [stepUpFailed, setStepUpFailed] = useState(false);
  const stepUp = useStepUp();
  const reg = useRegisterServer();
  const haveStepUp = open && !!getStepUpToken();
  const busy = stepUp.isPending || reg.isPending;

  const reset = () => {
    setName(''); setUrl(''); setRef(''); setPassword(''); setErr(null); setStepUpFailed(false); reg.reset();
  };
  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr(null);
    setStepUpFailed(false);
    let tok = getStepUpToken();
    try {
      if (!tok) {
        try {
          const r = await stepUp.mutateAsync(password);
          setStepUpToken(r.access_token);
          tok = r.access_token;
        } catch (x) {
          setStepUpFailed(true);
          throw x;
        }
      }
      await reg.mutateAsync({ name: name.trim(), url: url.trim(), upstream_ref: ref.trim() || undefined, stepUpToken: tok });
      setPassword('');
    } catch (x) {
      if (x instanceof ApiError && (x.code === 'STEP_UP_REQUIRED' || x.status === 401)) clearStepUpToken();
      setErr(x);
    }
  }
  return (
    <Dialog open={open} onOpenChange={(o) => { if (!o) { reset(); onClose(); } }}>
      {open && (
        <DialogContent
          title="Register an MCP server"
          description="The URL must sit under an upstream the operator allows (MCP_UPSTREAMS). Registration needs a fresh password check."
        >
          {reg.data ? (
            <div className="space-y-3 text-sm" role="status">
              <p>
                Registered <span className="mono">{reg.data.name}</span>
                {reg.data.upstream_ref ? <> on upstream <span className="mono">{reg.data.upstream_ref}</span></> : null}. Run Discover on it to import its tools.
              </p>
              <div className="flex justify-end">
                <Button size="sm" variant="outline" onClick={() => { reset(); onClose(); }}>Close</Button>
              </div>
            </div>
          ) : (
            <form onSubmit={submit} className="space-y-3">
              <Field label="Name" htmlFor="srv-name" hint="Letters, digits, . _ - (max 100).">
                <Input id="srv-name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} pattern="[A-Za-z0-9_.\-]{1,100}" autoComplete="off" />
              </Field>
              <Field label="URL" htmlFor="srv-url">
                <Input id="srv-url" value={url} onChange={(e) => setUrl(e.target.value)} required maxLength={500} placeholder="http://127.0.0.1:9101/infra" className="mono" autoComplete="off" />
              </Field>
              <Field label="Upstream ref (optional)" htmlFor="srv-ref" hint="Leave empty to use the upstream whose prefix covers the URL.">
                <Input id="srv-ref" value={ref} onChange={(e) => setRef(e.target.value)} maxLength={100} placeholder="mock" className="mono" autoComplete="off" />
              </Field>
              {!haveStepUp && (
                <Field label="Re-enter your password (step-up)" htmlFor="srv-pw">
                  <Input id="srv-pw" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required autoComplete="current-password" />
                </Field>
              )}
              {err != null && (
                <p role="alert" className="text-xs text-deny">
                  {stepUpFailed && err instanceof ApiError && err.status === 401 ? 'Password incorrect. Step-up failed.' : errorMessage(err)}
                  {err instanceof ApiError && <span className="mono block text-2xs">HTTP {err.status} · {err.code}</span>}
                </p>
              )}
              <div className="flex justify-end gap-2">
                <Button type="button" variant="ghost" onClick={() => { reset(); onClose(); }}>Cancel</Button>
                <Button type="submit" variant="primary" loading={busy} disabled={!name.trim() || !url.trim() || (!haveStepUp && !password)}>
                  Register
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      )}
    </Dialog>
  );
}

function ServerTile({ s, canDiscover }: { s: McpServer; canDiscover: boolean }) {
  const d = useDiscover();
  return (
    <li className="bg-panel p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="flex items-center gap-2 text-[13px] font-medium">
            <Server className="size-3.5 text-subtle" aria-hidden /> <span className="mono truncate">{s.name}</span>
          </p>
          <p className="mono mt-0.5 truncate text-2xs text-subtle">{s.url ?? '—'}</p>
          <p className="mt-1 text-2xs text-subtle">
            <StatusBadge status={s.status} /> · last discovery {formatRelative(s.last_discovered_at)}
          </p>
        </div>
        {canDiscover && (
          <Button size="sm" variant="outline" onClick={() => d.mutate(s.id)} loading={d.isPending}>
            <RefreshCw /> Discover
          </Button>
        )}
      </div>
      {d.isError && (
        <p role="alert" className="mt-2 text-xs text-deny">
          {errorMessage(d.error)}
          {d.error instanceof ApiError && <span className="mono block text-2xs">HTTP {d.error.status} · {d.error.code}</span>}
        </p>
      )}
      {d.data && <DiscoverSummary r={d.data} />}
    </li>
  );
}

function label(x: unknown): string {
  if (typeof x === 'string') return x;
  if (x && typeof x === 'object') {
    const o = x as Record<string, unknown>;
    return String(o.name ?? o.tool ?? o.code ?? JSON.stringify(o));
  }
  return String(x);
}

function DiscoverSummary({ r }: { r: DiscoverResult }) {
  const groups: [string, unknown[] | null | undefined, 'allow' | 'approval' | 'deny' | 'neutral'][] = [
    ['added', r.added, 'allow'],
    ['changed', r.changed, 'approval'],
    ['removed', r.removed, 'neutral'],
    ['findings', r.findings, 'deny'],
  ];
  return (
    <div className="mt-3 space-y-1.5 rounded border border-border bg-bg p-2.5 text-xs" role="status">
      {groups.map(([name, list, tone]) => (
        <div key={name} className="flex flex-wrap items-center gap-1">
          <span className="w-16 text-subtle">{name}</span>
          {list && list.length > 0 ? list.map((x, i) => <Badge key={i} tone={tone} className="normal-case">{label(x)}</Badge>) : <span className="text-subtle">none</span>}
        </div>
      ))}
    </div>
  );
}

function ToolDrawer({ id, onClose, canEdit }: { id: string | null; onClose: () => void; canEdit: boolean }) {
  const q = useTool(id);
  const patch = usePatchTool(id ?? '');
  const t = q.data;
  return (
    <Sheet open={!!id} onOpenChange={(o) => !o && onClose()} title={t?.name ?? 'Tool'} subtitle={id ?? undefined} width="w-[min(100vw,780px)]">
      {q.isPending ? (
        <LoadingRows rows={8} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : t ? (
        <div className="space-y-5 p-5">
          {!!t.findings?.length && (
            <div className="rounded border border-deny/35 bg-deny/5 p-3">
              <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold text-deny">
                <AlertTriangle className="size-3.5" /> Registry findings
              </h3>
              <ul className="space-y-1">
                {t.findings.map((f, i) => (
                  <li key={i} className="flex items-start gap-2 text-xs">
                    <Badge tone={f.severity === 'low' ? 'approval' : 'deny'}>{f.code}</Badge>
                    <span className="text-muted">{f.message ?? findingHelp(f.code)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <dl className="divide-y divide-border/60">
            <Kv label="Risk tier"><RiskChip tier={t.risk_tier} /></Kv>
            <Kv label="Server" mono>{t.server_name ?? t.server_id ?? '—'}</Kv>
            <Kv label="Owner">{t.owner ?? '—'}</Kv>
            <Kv label="Version" mono>{t.version ?? '—'}</Kv>
            <Kv label="Data class">{t.data_classification ?? '—'}</Kv>
            <Kv label="Review"><StatusBadge status={t.review_status} /></Kv>
            <Kv label="Enabled">{t.enabled === false ? 'No' : t.enabled ? 'Yes' : '—'}</Kv>
            <Kv label="Schema hash"><HashText value={t.schema_sha256} /></Kv>
            {t.description && <Kv label="Description">{t.description}</Kv>}
          </dl>
          {canEdit && <ToolAdmin t={t} patch={patch} />}
          <div>
            <h3 className="mb-2 text-xs font-semibold">Input schema</h3>
            {t.input_schema ? <JsonView value={t.input_schema} className="max-h-80 overflow-y-auto" /> : <EmptyState title="No input schema" className="rounded border border-deny/30 py-6">Without a schema, arguments cannot be validated. The tool stays quarantined (SCHEMA_MISSING).</EmptyState>}
          </div>
          <div>
            <h3 className="mb-2 text-xs font-semibold">Recent calls</h3>
            <div className="rounded border border-border">
              <RecentCalls calls={t.recent_calls} showTool={false} showAgent />
            </div>
          </div>
        </div>
      ) : null}
    </Sheet>
  );
}

function ToolAdmin({ t, patch }: { t: Tool; patch: ReturnType<typeof usePatchTool> }) {
  const blocked = t.input_schema === null || t.input_schema === undefined;
  return (
    <div className="flex flex-wrap items-center gap-2 rounded border border-border bg-raised/40 p-3">
      <span className="mr-auto text-xs text-muted">Admin actions are audited as registry.changed.</span>
      {t.enabled ? (
        <Button size="sm" variant="deny" loading={patch.isPending} onClick={() => patch.mutate({ enabled: false })}>
          Disable tool
        </Button>
      ) : (
        <Button size="sm" variant="allow" disabled={blocked} title={blocked ? 'A tool without an input schema cannot be enabled' : undefined} loading={patch.isPending} onClick={() => patch.mutate({ enabled: true, review_status: 'approved' })}>
          Mark reviewed & enable
        </Button>
      )}
      {patch.isError && <p className="w-full text-xs text-deny">{errorMessage(patch.error)}</p>}
    </div>
  );
}

function findingHelp(code: string): string {
  switch (code) {
    case 'SCHEMA_MISSING':
      return 'The server published no inputSchema. Arguments cannot be validated.';
    case 'SCHEMA_TOO_BROAD':
      return 'The schema allows arbitrary properties or free-form input.';
    case 'TOOL_SCHEMA_CHANGED':
      return 'The schema hash changed since approval. The tool was disabled pending review.';
    default:
      return '';
  }
}

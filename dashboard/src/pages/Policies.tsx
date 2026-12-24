import { useEffect, useMemo, useState } from 'react';
import { CircleCheck, FilePlus2, Play, Power, TriangleAlert, OctagonX, Info } from 'lucide-react';
import { ApiError, errorMessage } from '@/api/client';
import { useActivate, useCreateDraft, useDryRun, usePolicies, usePolicy } from '@/api/queries';
import type { PolicyBundle, PolicyBundleDetail } from '@/api/schemas';
import { useAuth } from '@/lib/auth';
import { normalizeLint, type LintItem } from '@/lib/lint';
import { cn, formatDateTime, shortId } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Kv, PageHeader } from '@/components/ui/misc';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Select, Textarea } from '@/components/ui/form';
import { Table, Td, Th, Tr } from '@/components/ui/table';
import { YamlEditor } from '@/components/domain/YamlEditor';
import { DecisionBadge, RiskChip } from '@/components/domain/decision';
import { HashText } from '@/components/domain/hash';
import { EmptyState, ErrorState, LoadingRows, QueryState } from '@/components/domain/states';
import { StatusBadge } from '@/components/domain/status';

export default function PoliciesPage() {
  const list = usePolicies();
  const [selected, setSelected] = useState<string | null>(null);
  const [draftSeed, setDraftSeed] = useState<string | null>(null);
  const items = useMemo(() => [...(list.data?.items ?? [])].sort((a, b) => Number(b.version) - Number(a.version)), [list.data]);
  const active = items.find((b) => b.status === 'active');

  useEffect(() => {
    if (!selected && draftSeed === null && items.length) setSelected((active ?? items[0])!.id);
  }, [items, active, selected, draftSeed]);

  return (
    <>
      <PageHeader
        title="Policies"
        description="Policy bundles are versioned YAML. Drafts are linted on save, can be dry-run without side effects, and must be activated by a different admin after a passing evaluation."
        actions={
          <Button variant="primary" size="sm" onClick={() => { setDraftSeed(''); setSelected(null); }}>
            <FilePlus2 /> New draft
          </Button>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[320px_1fr]">
        <Card className="self-start">
          <CardHeader title="Bundles" description={active ? `Active: v${active.version}` : 'No active bundle'} />
          <QueryState q={list} rows={4} empty={(d) => d.items.length === 0} emptyTitle="No policy bundles" emptyBody="The seed installs the first bundle. You can also create a draft.">
            {() => (
              <ul className="divide-y divide-border/70">
                {items.map((b) => (
                  <li key={b.id}>
                    <button
                      type="button"
                      onClick={() => { setSelected(b.id); setDraftSeed(null); }}
                      aria-current={selected === b.id ? 'true' : undefined}
                      className={cn('flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left hover:bg-raised/60', selected === b.id && 'bg-raised shadow-[inset_2px_0_0_rgb(var(--accent))]')}
                    >
                      <div>
                        <p className="mono text-[13px] font-medium">v{b.version}</p>
                        <p className="text-2xs text-subtle">{formatDateTime(b.created_at)}</p>
                      </div>
                      <StatusBadge status={b.status} />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </QueryState>
        </Card>
        <div className="min-w-0">
          {draftSeed !== null ? (
            <DraftEditor seed={draftSeed} onCreated={(id) => { setDraftSeed(null); setSelected(id); }} />
          ) : selected ? (
            <BundleView id={selected} active={active} onDraftFrom={(src) => { setDraftSeed(src); setSelected(null); }} />
          ) : (
            <Card><EmptyState title="Select a bundle" className="py-24" /></Card>
          )}
        </div>
      </div>
    </>
  );
}

function BundleView({ id, active, onDraftFrom }: { id: string; active: PolicyBundle | undefined; onDraftFrom: (src: string) => void }) {
  const [diffTo, setDiffTo] = useState<string | undefined>(undefined);
  const q = usePolicy(id, diffTo);
  const { me } = useAuth();
  if (q.isPending) return <Card><LoadingRows rows={12} /></Card>;
  if (q.isError) return <Card><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Card>;
  const b = q.data;
  const lint = normalizeLint(b.lint_report);
  return (
    <Card>
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="mono text-base font-semibold">Bundle v{b.version}</h2>
            <StatusBadge status={b.status} />
            <LintPill ok={lint.ok} items={lint.items} />
          </div>
          <div className="mt-1 flex flex-wrap gap-x-4 text-2xs text-subtle">
            <span>author <span className="mono">{shortId(b.author_id)}</span></span>
            {b.reviewer_id && <span>activated by <span className="mono">{shortId(b.reviewer_id)}</span></span>}
            {b.activated_at && <span>active since {formatDateTime(b.activated_at)}</span>}
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => onDraftFrom(b.yaml_source ?? '')} disabled={!b.yaml_source}>
            <FilePlus2 /> New draft from this
          </Button>
          {me?.role === 'admin' && b.status === 'draft' && <ActivateButton bundle={b} myId={me.id} />}
        </div>
      </div>
      <Tabs defaultValue="source">
        <TabsList className="px-3">
          <TabsTrigger value="source">Source</TabsTrigger>
          <TabsTrigger value="lint">Lint ({lint.items.length})</TabsTrigger>
          <TabsTrigger value="dryrun">Dry-run</TabsTrigger>
          <TabsTrigger value="diff">Diff</TabsTrigger>
          <TabsTrigger value="meta">Details</TabsTrigger>
        </TabsList>
        <TabsContent value="source" className="h-[560px] p-4">
          {b.yaml_source ? <YamlEditor value={b.yaml_source} readOnly lint={lint.items} label={`Policy bundle v${b.version} YAML (read-only)`} /> : <EmptyState title="No source returned" />}
        </TabsContent>
        <TabsContent value="lint" className="p-4">
          <LintList items={lint.items} ok={lint.ok} />
        </TabsContent>
        <TabsContent value="dryrun" className="p-4">
          <DryRun bundleId={b.id} />
        </TabsContent>
        <TabsContent value="diff" className="p-4">
          <DiffPanel b={b} active={active} diffTo={diffTo} setDiffTo={setDiffTo} loading={q.isFetching} />
        </TabsContent>
        <TabsContent value="meta" className="p-5">
          <dl className="divide-y divide-border/60">
            <Kv label="Bundle ID" mono>{b.id}</Kv>
            <Kv label="SHA-256"><HashText value={b.sha256} /></Kv>
            <Kv label="Author" mono>{b.author_id ?? '—'}</Kv>
            <Kv label="Activated by" mono>{b.reviewer_id ?? '—'}</Kv>
            <Kv label="Created">{formatDateTime(b.created_at)}</Kv>
            <Kv label="Activated">{formatDateTime(b.activated_at)}</Kv>
          </dl>
        </TabsContent>
      </Tabs>
    </Card>
  );
}

function ActivateButton({ bundle, myId }: { bundle: PolicyBundleDetail; myId: string }) {
  const act = useActivate(bundle.id);
  const sameAuthor = !!bundle.author_id && bundle.author_id === myId;
  const [confirm, setConfirm] = useState(false);
  return (
    <div className="flex flex-col items-end gap-1">
      {!confirm ? (
        <Button size="sm" variant="primary" onClick={() => setConfirm(true)} disabled={sameAuthor} title={sameAuthor ? 'You authored this bundle; a different admin must activate it.' : undefined}>
          <Power /> Activate
        </Button>
      ) : (
        <div className="flex items-center gap-2">
          <span className="text-xs text-muted">Replace the active bundle?</span>
          <Button size="sm" variant="ghost" onClick={() => setConfirm(false)}>Cancel</Button>
          <Button size="sm" variant="primary" loading={act.isPending} onClick={() => act.mutate(undefined, { onSettled: () => setConfirm(false) })}>
            Confirm
          </Button>
        </div>
      )}
      {sameAuthor && <span className="text-2xs text-subtle">Author cannot activate (SAME_AS_AUTHOR)</span>}
      {act.isError && (
        <p role="alert" className="max-w-sm text-right text-xs text-deny">
          {errorMessage(act.error)}
          {act.error instanceof ApiError && <span className="mono block text-2xs">HTTP {act.error.status} · {act.error.code}</span>}
        </p>
      )}
      {act.isSuccess && <p className="text-xs text-allow" role="status">Activated.</p>}
    </div>
  );
}

function LintPill({ ok, items }: { ok: boolean | null; items: LintItem[] }) {
  if (ok === null) return <Badge>lint n/a</Badge>;
  const errs = items.filter((i) => i.severity === 'error').length;
  const warns = items.filter((i) => i.severity === 'warning').length;
  return ok ? <Badge tone="allow"><CircleCheck /> lint passed{warns ? ` · ${warns} warn` : ''}</Badge> : <Badge tone="deny"><OctagonX /> {errs} lint error{errs === 1 ? '' : 's'}</Badge>;
}

function LintList({ items, ok }: { items: LintItem[]; ok: boolean | null }) {
  if (!items.length) return <EmptyState title={ok === false ? 'Lint failed without details' : ok === null ? 'No lint report' : 'No lint findings'} icon={<CircleCheck className="size-4" />} />;
  return (
    <ul className="divide-y divide-border/70 rounded border border-border">
      {items.map((l, i) => {
        const Icon = l.severity === 'error' ? OctagonX : l.severity === 'warning' ? TriangleAlert : Info;
        return (
          <li key={i} className="flex items-start gap-3 px-3 py-2 text-xs">
            <Icon className={cn('mt-px size-3.5 shrink-0', l.severity === 'error' ? 'text-deny' : l.severity === 'warning' ? 'text-approval' : 'text-info')} aria-label={l.severity} />
            <div className="min-w-0">
              <p className="text-fg">
                {l.code && <span className="mono mr-2 font-semibold">{l.code}</span>}
                {l.message}
              </p>
              <p className="text-2xs text-subtle">
                {l.severity}
                {l.rule_id && ` · rule ${l.rule_id}`}
                {l.line && ` · line ${l.line}`}
              </p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function DraftEditor({ seed, onCreated }: { seed: string; onCreated: (id: string) => void }) {
  const [src, setSrc] = useState(seed);
  const create = useCreateDraft();
  const lint = normalizeLint(create.data?.lint_report);
  return (
    <Card>
      <CardHeader
        title="New policy draft"
        description="Saving lints the YAML on the server. A draft never affects live decisions until activated."
        actions={
          <>
            {create.data && (
              <Button size="sm" variant="outline" onClick={() => onCreated(create.data.id)}>
                Open saved draft v{create.data.version}
              </Button>
            )}
            <Button size="sm" variant="primary" loading={create.isPending} disabled={!src.trim()} onClick={() => create.mutate(src)}>
              Save & lint
            </Button>
          </>
        }
      />
      <div className="grid gap-4 p-4 xl:grid-cols-[1fr_340px]">
        <div className="h-[560px]">
          <YamlEditor value={src} onChange={setSrc} lint={lint.items} label="Policy draft YAML" />
        </div>
        <div className="space-y-3">
          {create.isError && (
            <div role="alert" className="rounded border border-deny/40 bg-deny/10 p-3 text-xs text-deny">
              <p className="font-semibold">{create.error instanceof ApiError && create.error.status === 400 ? 'YAML could not be parsed' : 'Save failed'}</p>
              <p className="mt-1">{errorMessage(create.error)}</p>
            </div>
          )}
          {create.data ? (
            <>
              <div className="flex items-center gap-2 text-xs">
                Saved as <span className="mono">v{create.data.version}</span> <StatusBadge status={create.data.status} /> <LintPill ok={lint.ok} items={lint.items} />
              </div>
              <LintList items={lint.items} ok={lint.ok} />
            </>
          ) : (
            !create.isError && <p className="text-xs text-subtle">Lint results appear here after saving.</p>
          )}
        </div>
      </div>
    </Card>
  );
}

const DRY_RUN_TEMPLATE = `[
  {
    "agent_name": "deployment_agent",
    "tool_name": "deployment.apply",
    "environment": "production",
    "arguments": { "service": "billing-api", "version": "2.4.1", "environment": "production", "change_ticket": "CHG-1042" }
  }
]`;

function DryRun({ bundleId }: { bundleId: string }) {
  const [text, setText] = useState(DRY_RUN_TEMPLATE);
  const [parseErr, setParseErr] = useState<string | null>(null);
  const run = useDryRun(bundleId);
  const submit = () => {
    setParseErr(null);
    let calls: unknown;
    try {
      calls = JSON.parse(text);
    } catch (e) {
      setParseErr(e instanceof Error ? e.message : 'Invalid JSON');
      return;
    }
    if (!Array.isArray(calls)) {
      setParseErr('Expected a JSON array of call envelopes.');
      return;
    }
    run.mutate(calls);
  };
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <div>
        <label htmlFor="dryrun" className="mb-1 block text-xs font-medium text-muted">
          Call envelopes (JSON array). Evaluated against this bundle with no side effects.
        </label>
        <Textarea id="dryrun" value={text} onChange={(e) => setText(e.target.value)} className="mono h-[300px] text-[12px]" spellCheck={false} />
        {parseErr && <p className="mt-1 text-xs text-deny">{parseErr}</p>}
        <Button className="mt-2" variant="primary" size="sm" onClick={submit} loading={run.isPending}>
          <Play /> Run dry-run
        </Button>
      </div>
      <div className="min-w-0">
        {run.isError ? (
          <ErrorState error={run.error} compact />
        ) : run.data ? (
          run.data.results.length === 0 ? (
            <EmptyState title="No results" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>#</Th>
                  <Th>Decision</Th>
                  <Th>Risk</Th>
                  <Th>Rules</Th>
                  <Th>Reason</Th>
                </tr>
              </thead>
              <tbody>
                {run.data.results.map((r, i) => (
                  <Tr key={i}>
                    <Td className="text-subtle">{i + 1}</Td>
                    <Td><DecisionBadge decision={r.decision} /></Td>
                    <Td><RiskChip tier={r.risk_tier} /></Td>
                    <Td className="mono text-xs">{(r.policy_ids ?? r.matched_rules?.map((m) => m.id) ?? []).join(', ') || 'default'}</Td>
                    <Td className="text-xs text-muted">{r.reason ?? '—'}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          )
        ) : (
          <EmptyState title="Run a dry-run to see decisions" icon={<Play className="size-4" />} />
        )}
      </div>
    </div>
  );
}

function DiffPanel({ b, active, diffTo, setDiffTo, loading }: { b: PolicyBundleDetail; active: PolicyBundle | undefined; diffTo: string | undefined; setDiffTo: (v: string | undefined) => void; loading: boolean }) {
  const list = usePolicies();
  const others = (list.data?.items ?? []).filter((x) => x.id !== b.id);
  const diff = b.diff;
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <label htmlFor="diff-to" className="text-xs text-muted">Compare with</label>
        <Select id="diff-to" className="w-60" value={diffTo ?? ''} onChange={(e) => setDiffTo(e.target.value || undefined)}>
          <option value="">Choose a bundle…</option>
          {others.map((o) => (
            <option key={o.id} value={o.id}>
              v{o.version} ({o.status}){active?.id === o.id ? ' — active' : ''}
            </option>
          ))}
        </Select>
      </div>
      {!diffTo ? (
        <EmptyState title="Pick a bundle to diff against" />
      ) : loading && diff === undefined ? (
        <LoadingRows rows={6} />
      ) : typeof diff === 'string' ? (
        <pre className="mono max-h-[520px] overflow-auto rounded border border-border bg-bg p-3 leading-relaxed">
          {diff.split('\n').map((l, i) => (
            <div key={i} className={cn(l.startsWith('+') && !l.startsWith('+++') && 'bg-allow/10 text-allow', l.startsWith('-') && !l.startsWith('---') && 'bg-deny/10 text-deny', l.startsWith('@@') && 'text-info')}>
              {l || ' '}
            </div>
          ))}
        </pre>
      ) : diff ? (
        <pre className="mono overflow-auto rounded border border-border bg-bg p-3">{JSON.stringify(diff, null, 2)}</pre>
      ) : (
        <EmptyState title="The API returned no diff" />
      )}
    </div>
  );
}

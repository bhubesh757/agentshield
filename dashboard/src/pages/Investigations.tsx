import { useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { CheckCircle2, FileSearch, Lightbulb, Plus, ShieldCheck, ShieldQuestion, ThumbsDown, ThumbsUp } from 'lucide-react';
import { errorMessage } from '@/api/client';
import { isRunning, useAgents, useCreateInvestigation, useInvestigation, useInvestigations, useReviewInvestigation } from '@/api/queries';
import type { Claim, Investigation } from '@/api/schemas';
import { cn, formatDateTime, formatRelative, localInputToIso } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Dialog, DialogContent } from '@/components/ui/dialog';
import { Field, Input, Select, Textarea } from '@/components/ui/form';
import { PageHeader } from '@/components/ui/misc';
import { EmptyState, ErrorState, LoadingRows, QueryState } from '@/components/domain/states';
import { StatusBadge } from '@/components/domain/status';
import { RedactedText } from '@/components/domain/redacted';

export default function InvestigationsPage() {
  const { id } = useParams();
  const nav = useNavigate();
  const list = useInvestigations();
  const [creating, setCreating] = useState(false);
  return (
    <>
      <PageHeader
        title="Investigations"
        description="Ask a question about past activity. The analyst team builds a timeline from audit events; every claim must cite event IDs, and hypotheses are kept apart from facts."
        actions={
          <Button variant="primary" size="sm" onClick={() => setCreating(true)}>
            <Plus /> New investigation
          </Button>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[340px_1fr]">
        <Card className="self-start">
          <CardHeader title="Investigations" />
          <QueryState q={list} rows={4} empty={(d) => d.items.length === 0} emptyTitle="No investigations yet" emptyBody="Start one with a question and a scope.">
            {(d) => (
              <ul className="divide-y divide-border/70">
                {d.items.map((i) => (
                  <li key={i.id}>
                    <button type="button" onClick={() => nav(`/investigations/${i.id}`)} aria-current={id === i.id ? 'true' : undefined} className={cn('w-full px-4 py-2.5 text-left hover:bg-raised/60', id === i.id && 'bg-raised shadow-[inset_2px_0_0_rgb(var(--accent))]')}>
                      <p className="line-clamp-2 text-[13px] text-fg">{i.question ?? '(no question)'}</p>
                      <p className="mt-1 flex items-center gap-2 text-2xs text-subtle">
                        <StatusBadge status={i.status} />
                        {i.review_status && <StatusBadge status={i.review_status} />}
                        {formatRelative(i.created_at)}
                      </p>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </QueryState>
        </Card>
        <div className="min-w-0">{id ? <Report id={id} /> : <Card><EmptyState title="Select an investigation" className="py-24" icon={<FileSearch className="size-4" />} /></Card>}</div>
      </div>
      <CreateDialog open={creating} onClose={() => setCreating(false)} onCreated={(nid) => { setCreating(false); nav(`/investigations/${nid}`); }} />
    </>
  );
}

function CreateDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (id: string) => void }) {
  const agents = useAgents();
  const create = useCreateInvestigation();
  const [question, setQuestion] = useState('');
  const [agent, setAgent] = useState('');
  const [corr, setCorr] = useState('');
  const [since, setSince] = useState('');
  const [until, setUntil] = useState('');
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const scope: Record<string, string> = {};
    if (agent) scope.agent_id = agent;
    if (corr.trim()) scope.correlation_id = corr.trim();
    const s = localInputToIso(since);
    const u = localInputToIso(until);
    if (s) scope.since = s;
    if (u) scope.until = u;
    create.mutate({ question: question.trim(), scope }, { onSuccess: (r) => onCreated(r.id) });
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent title="New investigation" description="Scope limits which audit events the analysts may read. Narrower scope, faster and more precise report.">
        <form onSubmit={submit} className="space-y-3">
          <Field label="Question" htmlFor="inv-q">
            <Textarea id="inv-q" required minLength={5} maxLength={1000} value={question} onChange={(e) => setQuestion(e.target.value)} placeholder="Why did docs_helper_agent try to read a production secret?" />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Agent" htmlFor="inv-agent">
              <Select id="inv-agent" value={agent} onChange={(e) => setAgent(e.target.value)}>
                <option value="">Any agent</option>
                {(agents.data?.items ?? []).map((a) => (
                  <option key={a.id} value={a.id}>{a.name}</option>
                ))}
              </Select>
            </Field>
            <Field label="Correlation ID" htmlFor="inv-corr">
              <Input id="inv-corr" value={corr} onChange={(e) => setCorr(e.target.value)} />
            </Field>
            <Field label="Since" htmlFor="inv-since">
              <Input id="inv-since" type="datetime-local" value={since} onChange={(e) => setSince(e.target.value)} />
            </Field>
            <Field label="Until" htmlFor="inv-until">
              <Input id="inv-until" type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} />
            </Field>
          </div>
          {create.isError && <p role="alert" className="text-xs text-deny">{errorMessage(create.error)}</p>}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
            <Button type="submit" variant="primary" loading={create.isPending} disabled={question.trim().length < 5}>
              Start
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Report({ id }: { id: string }) {
  const q = useInvestigation(id);
  if (q.isPending) return <Card><LoadingRows rows={10} /></Card>;
  if (q.isError) return <Card><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Card>;
  const inv = q.data;
  const r = inv.report;
  return (
    <div className="space-y-4">
      <Card>
        <div className="border-b border-border px-5 py-4">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={inv.status} />
            {r && (r.grounded ? <Badge tone="allow"><ShieldCheck /> grounded</Badge> : <Badge tone="deny"><ShieldQuestion /> not grounded</Badge>)}
            {r?.provider_used && <Badge tone="info">provider: {r.provider_used}</Badge>}
            {inv.review_status && <StatusBadge status={inv.review_status} />}
          </div>
          <h2 className="mt-2 text-[15px] font-semibold">{inv.question}</h2>
          <p className="mt-1 text-2xs text-subtle">
            created {formatDateTime(inv.created_at)}
            {inv.scope?.agent_id && <> · agent <span className="mono">{inv.scope.agent_id}</span></>}
            {inv.scope?.correlation_id && <> · correlation <span className="mono">{inv.scope.correlation_id}</span></>}
            {(inv.scope?.since || inv.scope?.until) && <> · {formatDateTime(inv.scope?.since)} → {formatDateTime(inv.scope?.until)}</>}
          </p>
        </div>
        {isRunning(inv.status) ? (
          <EmptyState title="Analysing…" className="py-12">The report appears here when the run finishes. This page refreshes on its own.</EmptyState>
        ) : !r ? (
          <EmptyState title="No report">{inv.status === 'failed' ? 'The run failed. Check the API logs.' : 'This investigation has no report.'}</EmptyState>
        ) : (
          <>
            {r.summary && <p className="border-b border-border px-5 py-3 text-[13px] text-muted"><RedactedText text={r.summary} /></p>}
            {r.provider_used && r.provider_used !== 'none' && (
              <p className="border-b border-border bg-info/5 px-5 py-2 text-2xs text-info">Narrative written by a language model ({r.provider_used}). It is advisory; check each claim against its cited events.</p>
            )}
            <div className="grid gap-0 lg:grid-cols-2">
              <ClaimList title="Facts" icon={<CheckCircle2 className="size-3.5 text-allow" />} claims={r.facts} note="Established by deterministic rules from cited events." />
              <ClaimList title="Hypotheses" icon={<Lightbulb className="size-3.5 text-approval" />} claims={r.hypotheses} note="Possible explanations. Not verified." hypothesis />
            </div>
          </>
        )}
      </Card>
      {r && <Timeline items={r.timeline} />}
      {r && !isRunning(inv.status) && <Review inv={inv} />}
    </div>
  );
}

function EventLink({ id }: { id: string }) {
  return (
    <Link to={`/audit?event=${encodeURIComponent(id)}`} className="mono rounded bg-raised px-1 text-2xs text-accent hover:underline" title={`Open audit event ${id}`}>
      {id.length > 10 ? id.slice(0, 8) : id}
    </Link>
  );
}

function ClaimList({ title, icon, claims, note, hypothesis }: { title: string; icon: React.ReactNode; claims: Claim[] | null | undefined; note: string; hypothesis?: boolean }) {
  return (
    <section className={cn('p-5', hypothesis ? 'border-t border-border lg:border-l lg:border-t-0' : '')} aria-label={title}>
      <h3 className="flex items-center gap-1.5 text-xs font-semibold">{icon}{title}</h3>
      <p className="mb-3 text-2xs text-subtle">{note}</p>
      {!claims?.length ? (
        <p className="text-xs text-subtle">None.</p>
      ) : (
        <ul className="space-y-2.5">
          {claims.map((c, i) => (
            <li key={i} className={cn('rounded border px-3 py-2', hypothesis ? 'border-dashed border-approval/40' : 'border-border')}>
              <p className="text-[13px]"><RedactedText text={c.text} /></p>
              <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-2xs text-subtle">
                {c.source && <span>source: {c.source}</span>}
                {typeof c.confidence === 'number' && <span>· confidence {(c.confidence * 100).toFixed(0)}%</span>}
                {c.evidence_refs?.length ? <span>· evidence</span> : <Badge tone="deny">no evidence</Badge>}
                {c.evidence_refs?.map((e) => <EventLink key={e} id={e} />)}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Timeline({ items }: { items: { ts?: string | null; event_id?: string | null; summary?: string | null }[] | null | undefined }) {
  return (
    <Card>
      <CardHeader title="Timeline" description="Ordered audit events in scope" />
      {!items?.length ? (
        <EmptyState title="No events in scope" />
      ) : (
        <ol className="relative ml-6 border-l border-border py-3">
          {items.map((t, i) => (
            <li key={i} className="relative py-2 pl-5 pr-4">
              <span className="absolute -left-[4.5px] top-[14px] size-2 rounded-full bg-border-strong ring-2 ring-panel" aria-hidden />
              <div className="flex flex-wrap items-baseline gap-2">
                <time className="mono text-2xs text-subtle">{formatDateTime(t.ts)}</time>
                {t.event_id && <EventLink id={t.event_id} />}
              </div>
              <p className="text-[13px]"><RedactedText text={t.summary ?? ''} /></p>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}

function Review({ inv }: { inv: Investigation }) {
  const rev = useReviewInvestigation(inv.id);
  const [note, setNote] = useState('');
  const decided = inv.review_status === 'accepted' || inv.review_status === 'rejected';
  return (
    <Card>
      <CardHeader title="Human review" description="Accepting records that a person checked this report. It does not change any policy or decision." />
      <div className="flex flex-wrap items-end gap-3 p-4">
        <Field label="Review note" htmlFor="rev-note" className="min-w-[260px] flex-1">
          <Input id="rev-note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="What did you check?" disabled={decided} />
        </Field>
        <Button variant="deny" disabled={decided || note.trim().length < 3} loading={rev.isPending && rev.variables?.review_status === 'rejected'} onClick={() => rev.mutate({ review_status: 'rejected', note: note.trim() })}>
          <ThumbsDown /> Reject
        </Button>
        <Button variant="allow" disabled={decided || note.trim().length < 3} loading={rev.isPending && rev.variables?.review_status === 'accepted'} onClick={() => rev.mutate({ review_status: 'accepted', note: note.trim() })}>
          <ThumbsUp /> Accept
        </Button>
      </div>
      {decided && <p className="px-4 pb-3 text-xs text-muted">Reviewed: {inv.review_status}.</p>}
      {rev.isError && <p role="alert" className="px-4 pb-3 text-xs text-deny">{errorMessage(rev.error)}</p>}
    </Card>
  );
}

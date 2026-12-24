import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { Ban, Check, Fingerprint, Inbox, Lock, Sparkles, X } from 'lucide-react';
import { ApiError, errorMessage } from '@/api/client';
import { useApproval, useApprovalDecision, useApprovals, useStepUp } from '@/api/queries';
import type { Approval } from '@/api/schemas';
import { getStepUpToken, setStepUpToken, clearStepUpToken } from '@/api/token';
import { useAuth } from '@/lib/auth';
import { cn, formatDateTime } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent } from '@/components/ui/dialog';
import { Field, Input, Textarea } from '@/components/ui/form';
import { Kv, PageHeader } from '@/components/ui/misc';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { RiskChip } from '@/components/domain/decision';
import { HashText } from '@/components/domain/hash';
import { JsonView, countRedactions } from '@/components/domain/redacted';
import { EmptyState, ErrorState, LoadingRows } from '@/components/domain/states';
import { Countdown, StatusBadge, serverRemaining, useNow } from '@/components/domain/status';

const STATUSES = ['pending', 'approved', 'rejected', 'expired', 'consumed', 'all'] as const;

export default function ApprovalsPage() {
  const { id } = useParams();
  const nav = useNavigate();
  const [status, setStatus] = useState<(typeof STATUSES)[number]>('pending');
  const list = useApprovals(status);
  const now = useNow();

  return (
    <>
      <PageHeader
        title="Approval Queue"
        description="Each request is bound to one exact action by its hash. Approving it authorises that action once, before it expires. There is deliberately no bulk approve."
      />
      <div className="grid gap-4 lg:grid-cols-[minmax(320px,420px)_1fr]">
        <Card className="flex max-h-[calc(100vh-180px)] min-h-[300px] flex-col">
          <Tabs value={status} onValueChange={(v) => setStatus(v as (typeof STATUSES)[number])}>
            <TabsList className="overflow-x-auto px-2">
              {STATUSES.map((s) => (
                <TabsTrigger key={s} value={s} className="capitalize">
                  {s}
                  {s === 'pending' && list.data && status === 'pending' ? <span className="rounded bg-approval/15 px-1 text-2xs text-approval">{list.data.items.length}</span> : null}
                </TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
          <div className="min-h-0 flex-1 overflow-y-auto">
            {list.isPending ? (
              <LoadingRows rows={5} />
            ) : list.isError ? (
              <ErrorState error={list.error} onRetry={() => void list.refetch()} />
            ) : list.data.items.length === 0 ? (
              <EmptyState title={status === 'pending' ? 'Queue is clear' : `No ${status} approvals`} icon={<Inbox className="size-4" />}>
                {status === 'pending' ? 'When a policy requires a human decision, the request appears here.' : null}
              </EmptyState>
            ) : (
              <ul className="divide-y divide-border/70" aria-label="Approval requests">
                {[...list.data.items]
                  .sort((a, b) => (status === 'pending' ? Date.parse(a.expires_at) - Date.parse(b.expires_at) : Date.parse(b.created_at ?? '') - Date.parse(a.created_at ?? '')))
                  .map((a) => {
                    const rem = serverRemaining(a.expires_at, a.server_now ?? list.data.server_now, list.dataUpdatedAt, now);
                    return (
                      <li key={a.id}>
                        <button
                          type="button"
                          onClick={() => nav(`/approvals/${a.id}`)}
                          aria-current={id === a.id ? 'true' : undefined}
                          className={cn('flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-raised/60', id === a.id && 'bg-raised shadow-[inset_2px_0_0_rgb(var(--accent))]')}
                        >
                          <RiskChip tier={a.risk_tier} className="mt-0.5" />
                          <div className="min-w-0 flex-1">
                            <p className="mono truncate text-[12.5px] text-fg">{a.tool_name ?? '—'}</p>
                            <p className="mt-0.5 truncate text-2xs text-subtle">
                              {a.agent?.name ?? a.agent?.id ?? '—'} · {a.environment ?? '—'} · {a.policy_rule_id ?? '—'}
                            </p>
                          </div>
                          <div className="flex flex-col items-end gap-1">
                            <StatusBadge status={a.status} />
                            {a.status === 'pending' && <Countdown remainingMs={rem} className="text-2xs" />}
                          </div>
                        </button>
                      </li>
                    );
                  })}
              </ul>
            )}
          </div>
        </Card>
        <div className="min-w-0">{id ? <ApprovalDetail id={id} /> : <Card><EmptyState title="Select a request" className="py-24">Pick a request on the left to see the exact action, its hash, the matched policy and the time left.</EmptyState></Card>}</div>
      </div>
    </>
  );
}

function ApprovalDetail({ id }: { id: string }) {
  const { me } = useAuth();
  const q = useApproval(id);
  const now = useNow();
  const [mode, setMode] = useState<'approve' | 'reject' | null>(null);

  if (q.isPending) return <Card><LoadingRows rows={10} /></Card>;
  if (q.isError) return <Card><ErrorState error={q.error} onRetry={() => void q.refetch()} /></Card>;
  const a = q.data;
  const rem = serverRemaining(a.expires_at, a.server_now, q.dataUpdatedAt, now);
  const expired = rem <= 0 || a.status === 'expired';
  const isApprover = me?.role === 'approver';
  const selfRequested = !!me && !!a.requested_by_user && (a.requested_by_user === me.id || a.requested_by_user === me.email);
  const actionable = a.status === 'pending' && !expired && isApprover && !selfRequested;
  const why = a.status !== 'pending' ? `This request is ${a.status}.` : expired ? 'This request has expired. The agent must ask again.' : !isApprover ? 'Only users with the approver role can decide.' : selfRequested ? 'You requested this action; another approver must decide.' : null;
  const redactions = countRedactions(a.canonical_action);

  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <RiskChip tier={a.risk_tier} />
              <StatusBadge status={expired && a.status === 'pending' ? 'expired' : a.status} />
              <span className="text-2xs text-subtle">Request {a.id}</span>
            </div>
            <h2 className="mono mt-2 text-base font-semibold">{a.tool_name ?? '—'}</h2>
            <p className="mt-0.5 text-xs text-muted">
              requested by agent <span className="mono text-fg">{a.agent?.name ?? a.agent?.id ?? '—'}</span>
              {a.requested_by_user && (
                <>
                  {' '}on behalf of <span className="mono text-fg">{a.requested_by_user}</span>
                </>
              )}{' '}
              in <span className="mono text-fg">{a.environment ?? '—'}</span>
            </p>
          </div>
          <div className="text-right">
            <div className="label-caps">Time left (server clock)</div>
            <Countdown remainingMs={a.status === 'pending' ? rem : 0} className="mt-1 text-xl" />
            <div className="mt-0.5 text-2xs text-subtle">expires {formatDateTime(a.expires_at)}</div>
          </div>
        </div>

        <div className="grid gap-0 lg:grid-cols-[1fr_minmax(260px,340px)]">
          <section className="min-w-0 border-b border-border p-5 lg:border-b-0 lg:border-r" aria-labelledby="exact-action">
            <div className="mb-2 flex items-center justify-between">
              <h3 id="exact-action" className="text-xs font-semibold">Exact normalized action</h3>
              {redactions > 0 && (
                <span className="inline-flex items-center gap-1 text-2xs text-subtle">
                  <Lock className="size-3" /> {redactions} value{redactions > 1 ? 's' : ''} redacted by the gateway
                </span>
              )}
            </div>
            <p className="mb-2 text-2xs text-subtle">This is what will run if approved. Any change to it produces a different hash and voids this approval.</p>
            <JsonView value={a.canonical_action ?? null} className="max-h-[360px] overflow-y-auto" />
            <div className="mt-3 rounded border border-border bg-bg px-3 py-2">
              <div className="label-caps mb-1 flex items-center gap-1">
                <Fingerprint className="size-3" /> Action hash
              </div>
              <HashText value={a.action_hash} full />
            </div>
          </section>
          <section className="p-5" aria-label="Policy match">
            <dl>
              <Kv label="Policy rule" mono>{a.policy_rule_id ?? '—'}</Kv>
              <Kv label="Policy version" mono>{a.policy_version ?? '—'}</Kv>
              <Kv label="Risk tier"><RiskChip tier={a.risk_tier} /></Kv>
              <Kv label="Reason">{a.reason ?? '—'}</Kv>
              <Kv label="Created">{formatDateTime(a.created_at)}</Kv>
              {a.decided_by && <Kv label="Decided by" mono>{a.decided_by_email ?? a.decided_by}</Kv>}
              {a.decided_at && <Kv label="Decided at">{formatDateTime(a.decided_at)}</Kv>}
              {a.decision_note && <Kv label="Note">{a.decision_note}</Kv>}
              {a.consumed_at && <Kv label="Executed">{formatDateTime(a.consumed_at)}</Kv>}
            </dl>
          </section>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border bg-raised/40 px-5 py-3">
          <p className="text-xs text-muted" data-testid="approval-why">
            {why ?? 'Deciding requires re-entering your password (step-up). Your decision is recorded with your identity and this hash.'}
          </p>
          <div className="flex gap-2">
            <Button variant="deny" disabled={!actionable} onClick={() => setMode('reject')}>
              <X /> Reject
            </Button>
            <Button variant="allow" disabled={!actionable} onClick={() => setMode('approve')}>
              <Check /> Approve once
            </Button>
          </div>
        </div>
      </Card>

      {a.brief !== null && a.brief !== undefined && <AdvisoryBrief brief={a.brief} />}

      <DecisionDialog approval={a} mode={mode} expired={expired} onClose={() => setMode(null)} onConflict={() => void q.refetch()} />
    </div>
  );
}

function AdvisoryBrief({ brief }: { brief: unknown }) {
  const text = typeof brief === 'string' ? brief : brief && typeof brief === 'object' && 'summary' in brief && typeof (brief as { summary: unknown }).summary === 'string' ? (brief as { summary: string }).summary : null;
  return (
    <aside className="rounded-md border border-dashed border-info/40 bg-info/5" aria-label="AI summary, advisory">
      <CardHeader
        title={
          <span className="inline-flex items-center gap-1.5 text-info">
            <Sparkles className="size-3.5" /> AI summary — advisory, not a decision
          </span>
        }
        description="Generated by the analyst team from the same redacted data. It can be wrong. The policy decision and the exact action above are what count."
        className="border-info/20"
      />
      <div className="px-4 py-3">{text ? <p className="whitespace-pre-wrap text-[13px] text-muted">{text}</p> : <JsonView value={brief} className="border-info/20 bg-transparent" />}</div>
    </aside>
  );
}

function DecisionDialog({ approval, mode, expired, onClose, onConflict }: { approval: Approval; mode: 'approve' | 'reject' | null; expired: boolean; onClose: () => void; onConflict: () => void }) {
  const stepUp = useStepUp();
  const decide = useApprovalDecision(approval.id);
  const [password, setPassword] = useState('');
  const [note, setNote] = useState('');
  const [err, setErr] = useState<unknown>(null);
  const [done, setDone] = useState<Approval | null>(null);
  const hasStepUp = !!getStepUpToken();

  useEffect(() => {
    if (mode) {
      setPassword('');
      setNote('');
      setErr(null);
      setDone(null);
    }
  }, [mode]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!mode) return;
    setErr(null);
    try {
      let tok = getStepUpToken();
      if (!tok) {
        const r = await stepUp.mutateAsync(password);
        setStepUpToken(r.access_token);
        tok = r.access_token;
      }
      // Echo the exact hash the approver saw (D-006); the server rejects on mismatch.
      const res = await decide.mutateAsync({ decision: mode, action_hash: approval.action_hash, note: note.trim(), stepUpToken: tok });
      setDone(res);
    } catch (x) {
      if (x instanceof ApiError && (x.code === 'STEP_UP_REQUIRED' || x.status === 401)) clearStepUpToken();
      if (x instanceof ApiError && x.status === 409) onConflict();
      setErr(x);
    }
  }

  const busy = stepUp.isPending || decide.isPending;
  const isApprove = mode === 'approve';
  return (
    <Dialog open={!!mode} onOpenChange={(o) => !o && onClose()}>
      {mode && (
        <DialogContent
          title={isApprove ? 'Approve this exact action once' : 'Reject this action'}
          description={isApprove ? 'The agent may execute this action one time, unchanged, before it expires.' : 'The agent will not be able to execute this action.'}
        >
          {done ? (
            <div className="space-y-3 text-[13px]">
              <p className={cn('flex items-center gap-2 font-medium', done.status === 'approved' ? 'text-allow' : 'text-deny')}>
                {done.status === 'approved' ? <Check className="size-4" /> : <Ban className="size-4" />}
                Recorded: {done.status}
              </p>
              <p className="text-xs text-muted">The decision is in the audit trail with your identity and the action hash.</p>
              <div className="flex justify-end">
                <Button onClick={onClose}>Close</Button>
              </div>
            </div>
          ) : (
            <form onSubmit={submit} className="space-y-3">
              <div className="rounded border border-border bg-bg px-3 py-2 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="mono">{approval.tool_name}</span>
                  <RiskChip tier={approval.risk_tier} />
                </div>
                <div className="mt-1.5">
                  <span className="text-subtle">hash </span>
                  <HashText value={approval.action_hash} head={18} tail={10} />
                </div>
              </div>
              <Field label={isApprove ? 'Reason for approving (recorded)' : 'Reason for rejecting (recorded)'} htmlFor="decision-note">
                <Textarea id="decision-note" required minLength={3} maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} placeholder={isApprove ? 'e.g. CHG-1234 approved in CAB, release window open' : 'e.g. no change ticket for production'} />
              </Field>
              {!hasStepUp && (
                <Field label="Re-enter your password (step-up)" htmlFor="stepup-pw" hint="A short-lived step-up token is issued for 5 minutes and kept in memory only.">
                  <Input id="stepup-pw" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
                </Field>
              )}
              {err !== null && (
                <p role="alert" className="rounded border border-deny/40 bg-deny/10 px-3 py-2 text-xs text-deny">
                  {err instanceof ApiError && err.status === 401 && !getStepUpToken() && stepUp.isError ? 'Password incorrect. Step-up failed.' : errorMessage(err)}
                  {err instanceof ApiError && <span className="mono mt-1 block text-2xs opacity-80">{err.code}</span>}
                </p>
              )}
              {expired && <p className="text-xs text-deny">This request has expired. Deciding is no longer possible.</p>}
              <div className="flex justify-end gap-2 pt-1">
                <Button type="button" variant="ghost" onClick={onClose}>
                  Cancel
                </Button>
                <Button type="submit" variant={isApprove ? 'allow' : 'deny'} loading={busy} disabled={expired || note.trim().length < 3}>
                  {isApprove ? <Check /> : <X />}
                  {isApprove ? 'Approve once' : 'Reject'}
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      )}
    </Dialog>
  );
}


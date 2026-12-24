import { CircleCheck, CircleX, Moon, Sun } from 'lucide-react';
import { useQuery } from '@tanstack/react-query';
import { useHealth, useMe, useSettings } from '@/api/queries';
import { useAuth } from '@/lib/auth';
import { useTheme } from '@/lib/theme';
import { formatDateTime } from '@/lib/utils';
import { Card, CardHeader } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Kv, PageHeader } from '@/components/ui/misc';
import { ErrorState, LoadingRows, QueryState } from '@/components/domain/states';
import { JsonView } from '@/components/domain/redacted';
import { useLive } from '@/api/stream';

function Bool({ v, yes = 'yes', no = 'no' }: { v: unknown; yes?: string; no?: string }) {
  if (v === null || v === undefined) return <span className="text-subtle">—</span>;
  const ok = v === true || v === 'ok' || v === 'up' || v === 'connected';
  return (
    <span className={`inline-flex items-center gap-1 ${ok ? 'text-allow' : 'text-deny'}`}>
      {ok ? <CircleCheck className="size-3.5" /> : <CircleX className="size-3.5" />}
      {typeof v === 'string' ? v : ok ? yes : no}
    </span>
  );
}

export default function SettingsPage() {
  const { me, expiresAt } = useAuth();
  const meQ = useMe();
  const health = useHealth();
  const settings = useSettings(me?.role === 'admin');
  const [theme, toggle] = useTheme();
  const live = useLive();
  const ready = useQuery({
    queryKey: ['ready'],
    queryFn: async () => {
      const r = await fetch('/ready', { headers: { Accept: 'application/json' } });
      return { status: r.status, ok: r.ok };
    },
    refetchInterval: 15_000,
    retry: false,
  });

  return (
    <>
      <PageHeader title="Settings" description="Your identity, tenant configuration and system health." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="You" description="From GET /v1/me" />
          <div className="px-4 py-2">
            <QueryState q={meQ} rows={4}>
              {(m) => (
                <dl className="divide-y divide-border/60">
                  <Kv label="Email">{m.email ?? '—'}</Kv>
                  <Kv label="Role"><span className="uppercase">{m.role}</span></Kv>
                  <Kv label="Tenant">{m.tenant_name ?? '—'} <span className="mono text-subtle">({m.tenant_id})</span></Kv>
                  <Kv label="User ID" mono>{m.id}</Kv>
                  <Kv label="Session expires">{expiresAt ? formatDateTime(new Date(expiresAt).toISOString()) : '—'}</Kv>
                </dl>
              )}
            </QueryState>
          </div>
        </Card>
        <Card>
          <CardHeader title="System health" description="GET /health and /ready (no auth)" />
          <div className="px-4 py-2">
            {health.isPending ? (
              <LoadingRows rows={4} />
            ) : health.isError ? (
              <ErrorState error={health.error} compact onRetry={() => void health.refetch()} />
            ) : (
              <dl className="divide-y divide-border/60">
                <Kv label="API status"><Bool v={health.data.status} /></Kv>
                <Kv label="Database"><Bool v={health.data.db} /></Kv>
                <Kv label="Policy bundle loaded"><Bool v={health.data.policy_bundle_loaded} /></Kv>
                <Kv label="Ready">{ready.data ? <Bool v={ready.data.ok} yes="ready (200)" no={`not ready (${ready.data.status})`} /> : '—'}</Kv>
                <Kv label="Version" mono>{health.data.version ?? '—'}</Kv>
                <Kv label="Live stream">{live.status}</Kv>
                <Kv label="Last checked">{formatDateTime(new Date(health.dataUpdatedAt).toISOString())}</Kv>
              </dl>
            )}
          </div>
        </Card>
        {me?.role === 'admin' && (
          <Card>
            <CardHeader title="Tenant settings" description="GET /v1/settings (admin)" />
            <div className="px-4 py-2">
              <QueryState q={settings} rows={5}>
                {(s) => (
                  <dl className="divide-y divide-border/60">
                    <Kv label="Tenant">{typeof s.tenant === 'string' ? s.tenant : s.tenant ? <JsonView value={s.tenant} /> : '—'}</Kv>
                    <Kv label="Approval TTL">{s.approval_ttl_seconds ? `${s.approval_ttl_seconds} s (${Math.round(s.approval_ttl_seconds / 60)} min)` : '—'}</Kv>
                    <Kv label="LLM provider" mono>{s.llm_provider ?? '—'}</Kv>
                    <Kv label="Redaction"><Bool v={s.redaction_enabled} yes="enabled" no="DISABLED" /></Kv>
                    <Kv label="Policy mode" mono>{s.policy_mode ?? '—'}</Kv>
                  </dl>
                )}
              </QueryState>
            </div>
          </Card>
        )}
        <Card>
          <CardHeader title="Appearance" />
          <div className="flex items-center justify-between px-4 py-4">
            <div>
              <p className="text-[13px]">Theme</p>
              <p className="text-2xs text-subtle">Dark is the default. Saved for this tab only.</p>
            </div>
            <Button variant="outline" size="sm" onClick={toggle}>
              {theme === 'dark' ? <Sun /> : <Moon />} Switch to {theme === 'dark' ? 'light' : 'dark'}
            </Button>
          </div>
        </Card>
      </div>
    </>
  );
}

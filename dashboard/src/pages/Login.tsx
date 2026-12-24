import { useState, type FormEvent } from 'react';
import { IS_DEMO } from '@/lib/demo';
import { Navigate, useLocation } from 'react-router-dom';
import { ChevronDown, KeyRound, ServerCrash, ShieldCheck } from 'lucide-react';
import { errorMessage, ApiError } from '@/api/client';
import { useHealth } from '@/api/queries';
import { useAuth } from '@/lib/auth';
import { Button } from '@/components/ui/button';
import { Field, Input } from '@/components/ui/form';
import { cn } from '@/lib/utils';

// From docs/api-contract.md "Demo identities (seed, development only)".
const DEMO = [
  { email: 'admin@acme.example', role: 'admin' },
  { email: 'approver@acme.example', role: 'approver' },
  { email: 'approver2@acme.example', role: 'approver' },
  { email: 'analyst@acme.example', role: 'analyst' },
  { email: 'admin@globex.example', role: 'admin (globex)' },
];

export function LoginPage() {
  const { token, me, login, notice } = useAuth();
  const loc = useLocation();
  const health = useHealth();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [showDemo, setShowDemo] = useState(IS_DEMO);

  if (token && me) {
    const from = (loc.state as { from?: string } | null)?.from ?? '/';
    return <Navigate to={from} replace />;
  }

  const unreachable = health.isError && health.error instanceof ApiError && health.error.unreachable;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(email.trim(), password);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  const errText = error instanceof ApiError && error.status === 401 ? 'Email or password is incorrect.' : error instanceof ApiError && error.status === 404 ? 'Dev login is not enabled on this server (APP_ENV is not development).' : error ? errorMessage(error) : null;

  return (
    <div className="relative flex min-h-full items-center justify-center overflow-hidden bg-bg px-4 py-10">
      <div aria-hidden className="pointer-events-none absolute inset-0 opacity-[0.35]" style={{ backgroundImage: 'radial-gradient(rgb(var(--border-strong)) 1px, transparent 1px)', backgroundSize: '22px 22px', maskImage: 'radial-gradient(ellipse at center, black 30%, transparent 75%)' }} />
      <div className="relative w-full max-w-sm">
        <div className="mb-6 flex items-center gap-2.5">
          <div className="flex size-9 items-center justify-center rounded-md border border-accent/30 bg-accent/10">
            <ShieldCheck className="size-5 text-accent" aria-hidden />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight">AgentShield</h1>
            <p className="text-xs text-muted">Security gateway for AI agent tool calls</p>
          </div>
        </div>

        <form onSubmit={submit} className="rounded-md border border-border bg-panel p-5 shadow-xl" aria-describedby={errText ? 'login-error' : undefined}>
          <h2 className="mb-4 text-sm font-semibold">Sign in to the console</h2>
          {notice && <p className="mb-3 rounded border border-approval/40 bg-approval/10 px-3 py-2 text-xs text-approval">{notice}</p>}
          {unreachable && (
            <p role="alert" className="mb-3 flex items-start gap-2 rounded border border-deny/40 bg-deny/10 px-3 py-2 text-xs text-deny">
              <ServerCrash className="mt-px size-3.5 shrink-0" aria-hidden />
              API unreachable. Start the backend (port 8000) and this page will retry automatically.
            </p>
          )}
          <div className="space-y-3">
            <Field label="Email" htmlFor="email">
              <Input id="email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
            </Field>
            <Field label="Password" htmlFor="password">
              <Input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
          </div>
          {errText && (
            <p id="login-error" role="alert" className="mt-3 text-xs text-deny">
              {errText}
            </p>
          )}
          <Button type="submit" variant="primary" className="mt-4 w-full" loading={busy}>
            <KeyRound /> Sign in
          </Button>
          <p className="mt-3 text-2xs text-subtle">Agent identities cannot sign in here. Sessions end when this tab closes or after 15 minutes.</p>
        </form>

        <div className="mt-3 rounded-md border border-border bg-panel/60">
          <button type="button" onClick={() => setShowDemo((s) => !s)} className="flex w-full items-center justify-between px-4 py-2.5 text-xs text-muted hover:text-fg" aria-expanded={showDemo}>
            Demo accounts (development seed only)
            <ChevronDown className={cn('size-3.5 transition-transform', showDemo && 'rotate-180')} aria-hidden />
          </button>
          {showDemo && (
            <div className="border-t border-border px-4 py-3">
              <ul className="space-y-1">
                {DEMO.map((d) => (
                  <li key={d.email}>
                    <button type="button" onClick={() => setEmail(d.email)} className="flex w-full items-center justify-between rounded px-2 py-1 text-left hover:bg-raised">
                      <span className="mono">{d.email}</span>
                      <span className="text-2xs uppercase text-subtle">{d.role}</span>
                    </button>
                  </li>
                ))}
              </ul>
              <p className="mt-2 text-2xs text-subtle">
                {IS_DEMO ? (
                  <>Static read-only demo: pick an account and type any password. Nothing here reaches a real server.</>
                ) : (
                  <>Password: the <code className="mono">DEV_SEED_PASSWORD</code> from your <code className="mono">.env</code>. Only works when the API runs with APP_ENV=development.</>
                )}
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

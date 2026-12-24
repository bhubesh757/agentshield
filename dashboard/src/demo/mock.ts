/**
 * Static demo mode (VITE_DEMO=1, used for GitHub Pages).
 *
 * There is no backend on a static host, so this replaces window.fetch for API
 * paths and replays GET responses recorded from a real local run
 * (scripts/record_demo_fixtures.py). Login accepts the demo accounts with any
 * password; every write is refused with DEMO_READ_ONLY. Security decisions are
 * never made here: this is a recording, not the gateway.
 */
import fixtures from './fixtures.json';

type Fixtures = {
  users: Record<string, { role: string } & Record<string, unknown>>;
  responses: Record<string, Record<string, unknown>>;
  recorded_at: string;
};
const F = fixtures as unknown as Fixtures;

export const DEMO_RECORDED_AT = F.recorded_at;
export const DEMO_USERS = Object.keys(F.users);

const API_PREFIXES = ['/v1/', '/health', '/ready'];

function b64url(s: string): string {
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Unsigned token with the same claims shape the UI decodes. Not a real credential. */
function fakeToken(email: string, stepUp = false): string {
  const u = F.users[email];
  if (!u) throw new Error('unknown demo user');
  const now = Math.floor(Date.now() / 1000);
  const claims = { sub: u.id, tenant_id: u.tenant_id, role: u.role, email, iat: now, exp: now + (stepUp ? 300 : 8 * 3600), step_up: stepUp, demo: true };
  return `${b64url('{"alg":"none","typ":"JWT"}')}.${b64url(JSON.stringify(claims))}.demo`;
}

function claimsOf(auth: string | null): { role?: string; email?: string } | null {
  const part = auth?.replace(/^Bearer\s+/i, '').split('.')[1];
  if (!part) return null;
  try {
    return JSON.parse(atob(part.replace(/-/g, '+').replace(/_/g, '/')));
  } catch {
    return null;
  }
}

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', 'X-Correlation-ID': 'demo' } });
}
function err(status: number, code: string, message: string): Response {
  return json(status, { error: { code, message, correlation_id: 'demo' } });
}

function lookup(role: string, path: string, params: URLSearchParams): unknown {
  const table = F.responses[role] ?? {};
  params.delete('cursor');
  const sorted = [...params.entries()].filter(([, v]) => v !== '').sort(([a], [b]) => a.localeCompare(b));
  const exact = path + (sorted.length ? `?${new URLSearchParams(sorted).toString()}` : '');
  if (exact in table) return table[exact];
  // Filters the recording does not have: fall back to the unfiltered list and filter here.
  const base = Object.keys(table).find((k) => k.split('?')[0] === path && /limit=/.test(k)) ?? (path in table ? path : undefined);
  if (!base) return undefined;
  const data = table[base] as { items?: Record<string, unknown>[] } | undefined;
  if (!data || !Array.isArray(data.items)) return data;
  const filters = sorted.filter(([k]) => k !== 'limit');
  const items = data.items.filter((it) => filters.every(([k, v]) => !(k in it) || String(it[k]) === v));
  return { ...data, items, next_cursor: null };
}

export function installDemoApi(): void {
  const realFetch = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, window.location.origin);
    if (url.origin !== window.location.origin || !API_PREFIXES.some((p) => url.pathname.startsWith(p))) return realFetch(input, init);

    await new Promise((r) => setTimeout(r, 120)); // feel like a network call
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers = new Headers(init?.headers);
    const path = url.pathname;

    if (path === '/v1/auth/login' && method === 'POST') {
      const body = JSON.parse(String(init?.body ?? '{}')) as { email?: string };
      const email = (body.email ?? '').trim().toLowerCase();
      if (!F.users[email]) return err(401, 'INVALID_CREDENTIALS', `Demo accounts: ${DEMO_USERS.join(', ')} (any password).`);
      return json(200, { access_token: fakeToken(email), token_type: 'bearer', expires_in: 8 * 3600, user: F.users[email] });
    }
    if (path === '/v1/events/stream') return err(404, 'DEMO_NO_STREAM', 'Live stream is not available in the static demo.');

    const claims = claimsOf(headers.get('Authorization'));
    if (path === '/v1/auth/step-up' && method === 'POST' && claims?.email) {
      return json(200, { access_token: fakeToken(claims.email, true) });
    }
    if (method !== 'GET') {
      return err(403, 'DEMO_READ_ONLY', 'This is a read-only demo on GitHub Pages. Run AgentShield locally to approve, edit policies or start runs.');
    }
    const role = path === '/health' || path === '/ready' ? 'admin' : claims?.role;
    if (!role) return err(401, 'UNAUTHENTICATED', 'Sign in.');
    const hit = lookup(role, path, new URLSearchParams(url.search));
    if (hit === undefined) return err(404, 'NOT_FOUND', 'Not part of the recorded demo data.');
    if (hit && typeof hit === 'object' && '__status' in hit) {
      const h = hit as { __status: number; body: unknown };
      return json(h.__status, h.body);
    }
    return json(200, hit);
  };
}

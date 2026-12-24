import { z } from 'zod';
import { clearTokens, loadToken } from './token';

/** Normalised error for every failed API call. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly correlationId: string | null;
  /** True when the API could not be reached at all (network error or proxy 502/503/504 without a JSON envelope). */
  readonly unreachable: boolean;
  /** Set when the response did not match the contract (zod failure). */
  readonly contractIssues: string[] | null;
  /** 422 VALIDATION_ERROR field list from the API ({loc, msg}); input values are never echoed by the server. */
  readonly details: { loc: string; msg: string }[] | null;

  constructor(opts: { status: number; code: string; message: string; correlationId?: string | null; unreachable?: boolean; contractIssues?: string[] | null; details?: { loc: string; msg: string }[] | null }) {
    super(opts.message);
    this.name = 'ApiError';
    this.status = opts.status;
    this.code = opts.code;
    this.correlationId = opts.correlationId ?? null;
    this.unreachable = opts.unreachable ?? false;
    this.contractIssues = opts.contractIssues ?? null;
    this.details = opts.details ?? null;
  }
}

const errorEnvelope = z.object({
  error: z.object({
    code: z.string(),
    message: z.string().optional().default(''),
    correlation_id: z.string().nullish(),
    details: z.array(z.object({ loc: z.array(z.union([z.string(), z.number()])).optional().default([]), msg: z.string().optional().default('') })).nullish(),
  }),
});

type Listener = (e: ApiError) => void;
const authListeners = new Set<Listener>();
const reachListeners = new Set<(reachable: boolean) => void>();

/** Called on 401 so the app can route to login. */
export function onUnauthorized(fn: Listener): () => void {
  authListeners.add(fn);
  return () => authListeners.delete(fn);
}
export function onReachability(fn: (reachable: boolean) => void): () => void {
  reachListeners.add(fn);
  return () => reachListeners.delete(fn);
}
function reach(ok: boolean) {
  for (const l of reachListeners) l(ok);
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | boolean | null | undefined>;
  /** Override the bearer token (step-up flow). */
  token?: string | null;
  /** Skip auth header entirely (login, health). */
  anonymous?: boolean;
  /** A 401 here means "wrong password" (step-up), not "session expired": do not sign out. */
  keepSessionOn401?: boolean;
  signal?: AbortSignal;
}

export function buildUrl(path: string, query?: RequestOptions['query']): string {
  const qs = new URLSearchParams();
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      qs.set(k, String(v));
    }
  }
  const s = qs.toString();
  return s ? `${path}?${s}` : path;
}

function newRequestId(): string {
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto ? crypto.randomUUID() : `req-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

/** Perform a request and validate the JSON body with `schema` (the contract boundary). */
export async function api<T>(path: string, schema: z.ZodType<T>, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', 'X-Request-ID': newRequestId() };
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  if (!opts.anonymous) {
    const tok = opts.token ?? loadToken();
    if (tok) headers.Authorization = `Bearer ${tok}`;
  }

  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal,
      credentials: 'omit',
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    reach(false);
    throw new ApiError({ status: 0, code: 'API_UNREACHABLE', message: 'The AgentShield API could not be reached.', unreachable: true });
  }

  const correlationId = res.headers.get('X-Correlation-ID');
  const text = await res.text();
  let json: unknown = undefined;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = undefined;
    }
  }

  if (!res.ok) {
    const env = errorEnvelope.safeParse(json);
    if (!env.success && [500, 502, 503, 504].includes(res.status) && json === undefined) {
      // Proxy answered but upstream is down (Vite returns 500/502, nginx 502/504).
      reach(false);
      throw new ApiError({ status: res.status, code: 'API_UNREACHABLE', message: `The AgentShield API is not responding (HTTP ${res.status} from proxy).`, unreachable: true, correlationId });
    }
    reach(true);
    const e = env.success
      ? new ApiError({
          status: res.status,
          code: env.data.error.code,
          message: env.data.error.message || env.data.error.code,
          correlationId: env.data.error.correlation_id ?? correlationId,
          details: env.data.error.details?.map((d) => ({ loc: d.loc.filter((x) => x !== 'body').join('.'), msg: d.msg })) ?? null,
        })
      : new ApiError({ status: res.status, code: `HTTP_${res.status}`, message: describeStatus(res.status, json), correlationId });
    if (res.status === 401 && !opts.anonymous && !opts.token && !opts.keepSessionOn401) {
      clearTokens();
      for (const l of authListeners) l(e);
    }
    throw e;
  }

  reach(true);
  const parsed = schema.safeParse(json ?? null);
  if (!parsed.success) {
    const issues = parsed.error.issues.slice(0, 6).map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`);
    if (import.meta.env.DEV) console.warn(`[contract] ${path}`, parsed.error.issues, json);
    throw new ApiError({ status: res.status, code: 'CONTRACT_MISMATCH', message: `Response from ${path} did not match the API contract.`, correlationId, contractIssues: issues });
  }
  return parsed.data;
}

function describeStatus(status: number, json: unknown): string {
  // FastAPI default validation errors: {detail: [...]}
  if (json && typeof json === 'object' && 'detail' in json) {
    const d = (json as { detail: unknown }).detail;
    if (typeof d === 'string') return d;
    if (Array.isArray(d)) return d.map((x) => (x && typeof x === 'object' && 'msg' in x ? String((x as { msg: unknown }).msg) : JSON.stringify(x))).join('; ');
  }
  if (status === 404) return 'Not found.';
  if (status === 403) return 'You do not have permission for this action.';
  if (status === 401) return 'Your session has expired. Sign in again.';
  return `Request failed (HTTP ${status}).`;
}

/** Human message for known contract error codes. */
export const ERROR_HELP: Record<string, string> = {
  HASH_MISMATCH: 'The action changed since you opened it. The hash you approved no longer matches. Review the refreshed action.',
  NOT_PENDING: 'This approval was already decided or consumed by someone else.',
  EXPIRED: 'This approval expired before your decision reached the server.',
  APPROVAL_EXPIRED: 'This approval expired.',
  SELF_APPROVAL: 'You requested this action, so you cannot approve it. Another approver must decide.',
  STEP_UP_REQUIRED: 'Re-authentication is required for this action. Enter your password again.',
  UPSTREAM_NOT_ALLOWED: 'That URL is not under an MCP upstream the operator allows (MCP_UPSTREAMS). The server was not contacted. Use a URL under an allowed upstream, or ask the operator to add one.',
  PAYLOAD_TOO_LARGE: 'The request is larger than the API accepts (1 MiB). Shorten it and try again.',
  CROSS_TENANT_ACCESS: 'That resource belongs to another tenant. The attempt was refused and recorded as a security event.',
  CONFLICT: 'Something with that name already exists.',
  SAME_AS_AUTHOR: 'The author of a policy bundle cannot activate it. A different admin must activate.',
  NO_PASSING_EVALUATION: 'This bundle has no passing evaluation run. Run an evaluation against it first.',
  DEMO_READ_ONLY: 'This is a read-only demo on GitHub Pages. Run AgentShield locally to approve, change policies or start runs.',
  API_UNREACHABLE: 'The AgentShield API is unreachable. Check that the backend is running.',
  CONTRACT_MISMATCH: 'The API answered with an unexpected shape.',
};

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.code === 'VALIDATION_ERROR' && e.details?.length) {
      return `Some fields are invalid: ${e.details.slice(0, 5).map((d) => (d.loc ? `${d.loc}: ${d.msg}` : d.msg)).join('; ')}.`;
    }
    const help = ERROR_HELP[e.code];
    return help ? `${help}` : e.message;
  }
  if (e instanceof Error) return e.message;
  return 'Unexpected error.';
}

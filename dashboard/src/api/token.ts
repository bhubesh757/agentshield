/**
 * Access token storage (D-005: JWT bearer, no cookies).
 * Kept in memory and mirrored to sessionStorage so a reload in the same tab keeps
 * the session, while closing the tab ends it. Never localStorage.
 * The step-up token (5 min, step_up=true) is memory-only and never persisted.
 */
const KEY = 'agentshield.session';

export interface JwtClaims {
  sub?: string;
  tenant_id?: string;
  role?: string;
  exp?: number;
  iat?: number;
  step_up?: boolean;
}

let accessToken: string | null = null;
let stepUpToken: string | null = null;
const listeners = new Set<() => void>();

function emit() {
  for (const l of listeners) l();
}

export function onTokenChange(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function loadToken(): string | null {
  if (accessToken) return accessToken;
  try {
    accessToken = sessionStorage.getItem(KEY);
  } catch {
    accessToken = null;
  }
  if (accessToken && isExpired(accessToken)) {
    clearTokens();
    return null;
  }
  return accessToken;
}

export function setToken(token: string): void {
  accessToken = token;
  try {
    sessionStorage.setItem(KEY, token);
  } catch {
    /* in-memory only */
  }
  emit();
}

export function clearTokens(): void {
  accessToken = null;
  stepUpToken = null;
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    /* ignore */
  }
  emit();
}

export function setStepUpToken(token: string): void {
  stepUpToken = token;
}

/** Returns the cached step-up token if it has at least `marginSec` seconds left. */
export function getStepUpToken(marginSec = 20): string | null {
  if (!stepUpToken) return null;
  const c = decodeClaims(stepUpToken);
  if (!c?.exp || c.exp * 1000 - Date.now() < marginSec * 1000) {
    stepUpToken = null;
    return null;
  }
  return stepUpToken;
}

export function clearStepUpToken(): void {
  stepUpToken = null;
}

/** Decode (NOT verify) JWT claims, for UX only (expiry, role hint). The server is authoritative. */
export function decodeClaims(token: string): JwtClaims | null {
  const part = token.split('.')[1];
  if (!part) return null;
  try {
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(part.length / 4) * 4, '=');
    return JSON.parse(atob(b64)) as JwtClaims;
  } catch {
    return null;
  }
}

export function isExpired(token: string): boolean {
  const c = decodeClaims(token);
  return !!c?.exp && c.exp * 1000 <= Date.now();
}

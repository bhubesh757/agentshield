import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { api, ApiError, onUnauthorized } from '@/api/client';
import { LoginResponse, Me, type Role } from '@/api/schemas';
import { clearTokens, decodeClaims, loadToken, onTokenChange, setToken } from '@/api/token';

interface AuthState {
  token: string | null;
  me: Me | null;
  loading: boolean;
  expiresAt: number | null;
  notice: string | null;
  login: (email: string, password: string) => Promise<void>;
  logout: (notice?: string) => void;
}

const AuthCtx = createContext<AuthState | null>(null);

export const DASHBOARD_ROLES: Role[] = ['admin', 'approver', 'analyst'];

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [token, setTok] = useState<string | null>(() => loadToken());
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState<boolean>(() => !!loadToken());
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => onTokenChange(() => setTok(loadToken())), []);

  const logout = useCallback(
    (n?: string) => {
      clearTokens();
      setMe(null);
      qc.clear();
      setNotice(n ?? null);
    },
    [qc],
  );

  useEffect(() => onUnauthorized(() => logout('Your session expired or was revoked. Sign in again.')), [logout]);

  // Resolve /v1/me for a restored session.
  useEffect(() => {
    if (!token) {
      setLoading(false);
      return;
    }
    // login() sets `me` itself; that cancels any restore started by its setToken(), so clear loading here
    // or the shell stays on "Restoring session…" forever (P3 QA bug).
    if (me) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    api('/v1/me', Me)
      .then((m) => {
        if (cancelled) return;
        if (!DASHBOARD_ROLES.includes(m.role)) {
          logout('Agent identities cannot sign in to the dashboard.');
          return;
        }
        setMe(m);
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        // Keep the token when the API is just unreachable; the shell shows that state.
        if (e instanceof ApiError && e.unreachable) {
          const c = decodeClaims(token);
          if (c?.sub && c.role && c.tenant_id && DASHBOARD_ROLES.includes(c.role as Role)) {
            setMe({ id: c.sub, email: c.sub, role: c.role as Role, tenant_id: c.tenant_id, tenant_name: null });
          }
          return;
        }
        logout('Could not restore your session. Sign in again.');
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [token, me, logout]);

  // Auto sign-out at token expiry (no refresh endpoint in contract v1).
  const expiresAt = useMemo(() => {
    const c = token ? decodeClaims(token) : null;
    return c?.exp ? c.exp * 1000 : null;
  }, [token]);
  useEffect(() => {
    if (!expiresAt) return;
    const ms = expiresAt - Date.now();
    if (ms <= 0) return;
    const t = window.setTimeout(() => logout('Your session expired (15 minute token). Sign in again.'), Math.min(ms, 2 ** 31 - 1));
    return () => window.clearTimeout(t);
  }, [expiresAt, logout]);

  const login = useCallback(async (email: string, password: string) => {
    setNotice(null);
    const res = await api('/v1/auth/login', LoginResponse, { method: 'POST', body: { email, password }, anonymous: true });
    const claims = decodeClaims(res.access_token);
    const role = (res.user?.role ?? claims?.role) as Role | undefined;
    if (role && !DASHBOARD_ROLES.includes(role)) {
      throw new ApiError({ status: 403, code: 'AGENT_LOGIN_FORBIDDEN', message: 'Agent identities cannot sign in to the dashboard.' });
    }
    setToken(res.access_token);
    const m = await api('/v1/me', Me);
    if (!DASHBOARD_ROLES.includes(m.role)) {
      clearTokens();
      throw new ApiError({ status: 403, code: 'AGENT_LOGIN_FORBIDDEN', message: 'Agent identities cannot sign in to the dashboard.' });
    }
    setMe(m);
  }, []);

  const value = useMemo<AuthState>(() => ({ token, me, loading, expiresAt, notice, login, logout }), [token, me, loading, expiresAt, notice, login, logout]);
  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(AuthCtx);
  if (!v) throw new Error('useAuth outside AuthProvider');
  return v;
}

export function hasRole(me: Me | null, ...roles: Role[]): boolean {
  return !!me && roles.includes(me.role);
}

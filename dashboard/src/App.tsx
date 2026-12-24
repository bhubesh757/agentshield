import { lazy, Suspense, type ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ApiError } from '@/api/client';
import { LiveProvider } from '@/api/stream';
import { IS_DEMO } from '@/lib/demo';
import type { Role } from '@/api/schemas';
import { AuthProvider, useAuth } from '@/lib/auth';
import { TooltipProvider } from '@/components/ui/tooltip';
import { AppShell } from '@/components/layout/AppShell';
import { LoadingRows } from '@/components/domain/states';
import { NAV } from '@/components/layout/nav';
import { LoginPage } from '@/pages/Login';
import { OverviewPage } from '@/pages/Overview';
import { Forbidden, NotFound } from '@/pages/NotFound';

const ApprovalsPage = lazy(() => import('@/pages/Approvals'));
const AuditPage = lazy(() => import('@/pages/Audit'));
const AgentsPage = lazy(() => import('@/pages/Agents'));
const ToolsPage = lazy(() => import('@/pages/Tools'));
const GraphPage = lazy(() => import('@/pages/Graph'));
const PoliciesPage = lazy(() => import('@/pages/Policies'));
const InvestigationsPage = lazy(() => import('@/pages/Investigations'));
const EvaluationsPage = lazy(() => import('@/pages/Evaluations'));
const SettingsPage = lazy(() => import('@/pages/Settings'));

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      retry: (count, err) => {
        if (err instanceof ApiError && (err.unreachable || (err.status >= 400 && err.status < 500) || err.code === 'CONTRACT_MISMATCH')) return false;
        return count < 2;
      },
      refetchOnWindowFocus: true,
    },
    mutations: { retry: false },
  },
});

function rolesFor(path: string): Role[] {
  return NAV.find((n) => n.to === path)?.roles ?? ['admin', 'approver', 'analyst'];
}

function Guard({ path, children }: { path: string; children: ReactNode }) {
  const { me } = useAuth();
  if (!me) return null;
  if (!rolesFor(path).includes(me.role)) return <Forbidden />;
  return <Suspense fallback={<LoadingRows rows={8} />}>{children}</Suspense>;
}

function Protected() {
  const { token, me, loading } = useAuth();
  const loc = useLocation();
  if (!token || (!loading && !me)) return <Navigate to="/login" replace state={{ from: loc.pathname + loc.search }} />;
  if (loading || !me)
    return (
      <div className="flex h-full items-center justify-center text-xs text-muted" aria-busy="true">
        Restoring session…
      </div>
    );
  return (
    <LiveProvider enabled={!IS_DEMO}>
      <AppShell>
        <Routes>
          <Route path="/" element={<Guard path="/"><OverviewPage /></Guard>} />
          <Route path="/approvals" element={<Guard path="/approvals"><ApprovalsPage /></Guard>} />
          <Route path="/approvals/:id" element={<Guard path="/approvals"><ApprovalsPage /></Guard>} />
          <Route path="/audit" element={<Guard path="/audit"><AuditPage /></Guard>} />
          <Route path="/agents" element={<Guard path="/agents"><AgentsPage /></Guard>} />
          <Route path="/tools" element={<Guard path="/tools"><ToolsPage /></Guard>} />
          <Route path="/graph" element={<Guard path="/graph"><GraphPage /></Guard>} />
          <Route path="/policies" element={<Guard path="/policies"><PoliciesPage /></Guard>} />
          <Route path="/investigations" element={<Guard path="/investigations"><InvestigationsPage /></Guard>} />
          <Route path="/investigations/:id" element={<Guard path="/investigations"><InvestigationsPage /></Guard>} />
          <Route path="/evaluations" element={<Guard path="/evaluations"><EvaluationsPage /></Guard>} />
          <Route path="/evaluations/:id" element={<Guard path="/evaluations"><EvaluationsPage /></Guard>} />
          <Route path="/settings" element={<Guard path="/settings"><SettingsPage /></Guard>} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </AppShell>
    </LiveProvider>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <BrowserRouter basename={import.meta.env.BASE_URL.replace(/\/$/, '')}>
          <AuthProvider>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route path="/*" element={<Protected />} />
            </Routes>
          </AuthProvider>
        </BrowserRouter>
      </TooltipProvider>
    </QueryClientProvider>
  );
}

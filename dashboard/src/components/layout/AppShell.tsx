import { useEffect, useState, type ReactNode } from 'react';
import { IS_DEMO } from '@/lib/demo';
import { NavLink, useLocation } from 'react-router-dom';
import { LogOut, Menu as MenuIcon, Moon, PanelLeftClose, PanelLeftOpen, ServerCrash, ShieldCheck, Sun, X } from 'lucide-react';
import { useHealth } from '@/api/queries';
import { ApiError } from '@/api/client';
import { useAuth } from '@/lib/auth';
import { useTheme } from '@/lib/theme';
import { cn } from '@/lib/utils';
import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from '@/components/ui/menu';
import { Button } from '@/components/ui/button';
import { LiveBadge } from './LiveBadge';
import { NAV } from './nav';
import { formatDuration, useNow } from '@/components/domain/status';

export function AppShell({ children }: { children: ReactNode }) {
  const { me, logout, expiresAt } = useAuth();
  const [theme, toggleTheme] = useTheme();
  const [collapsed, setCollapsed] = useState(() => sessionStorage.getItem('agentshield.nav') === 'collapsed');
  const [mobileOpen, setMobileOpen] = useState(false);
  const loc = useLocation();
  const health = useHealth();
  const now = useNow(1000);

  useEffect(() => setMobileOpen(false), [loc.pathname]);
  useEffect(() => {
    sessionStorage.setItem('agentshield.nav', collapsed ? 'collapsed' : 'open');
  }, [collapsed]);

  const items = NAV.filter((n) => me && n.roles.includes(me.role));
  const groups = [...new Set(items.map((i) => i.group))];
  const unreachable = health.isError && health.error instanceof ApiError && health.error.unreachable;
  const degraded = !unreachable && health.data && health.data.status !== 'ok';
  const left = expiresAt ? expiresAt - now : null;

  const sidebar = (isMobile: boolean) => (
    <nav aria-label="Primary" className="flex h-full flex-col">
      <div className={cn('flex h-12 items-center gap-2 border-b border-border px-3', collapsed && !isMobile && 'justify-center px-0')}>
        <ShieldCheck className="size-5 shrink-0 text-accent" aria-hidden />
        {(!collapsed || isMobile) && (
          <div className="leading-tight">
            <div className="text-[13px] font-semibold tracking-tight">AgentShield</div>
            <div className="text-2xs text-subtle">{me?.tenant_name ?? me?.tenant_id ?? ''}</div>
          </div>
        )}
        {isMobile && (
          <button className="ml-auto rounded p-1 text-subtle hover:text-fg" onClick={() => setMobileOpen(false)} aria-label="Close navigation">
            <X className="size-4" />
          </button>
        )}
      </div>
      <div className="flex-1 overflow-y-auto px-2 py-3">
        {groups.map((g) => (
          <div key={g} className="mb-3">
            {(!collapsed || isMobile) && <div className="label-caps px-2 pb-1">{g}</div>}
            <ul className="space-y-px">
              {items
                .filter((i) => i.group === g)
                .map((i) => (
                  <li key={i.to}>
                    <NavLink
                      to={i.to}
                      end={i.to === '/'}
                      title={collapsed && !isMobile ? i.label : undefined}
                      className={({ isActive }) =>
                        cn(
                          'group flex h-8 items-center gap-2.5 rounded px-2 text-[13px] text-muted hover:bg-raised hover:text-fg',
                          isActive && 'bg-raised font-medium text-fg shadow-[inset_2px_0_0_rgb(var(--accent))]',
                          collapsed && !isMobile && 'justify-center px-0',
                        )
                      }
                    >
                      <i.icon className="size-4 shrink-0" aria-hidden />
                      {(!collapsed || isMobile) && <span className="truncate">{i.label}</span>}
                      {collapsed && !isMobile && <span className="sr-only">{i.label}</span>}
                    </NavLink>
                  </li>
                ))}
            </ul>
          </div>
        ))}
      </div>
      {!isMobile && (
        <div className="border-t border-border p-2">
          <Button variant="ghost" size="sm" className={cn('w-full justify-start', collapsed && 'justify-center')} onClick={() => setCollapsed((c) => !c)} aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}>
            {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
            {!collapsed && 'Collapse'}
          </Button>
        </div>
      )}
    </nav>
  );

  return (
    <div className="flex h-full">
      <a href="#main" className="sr-only z-50 rounded bg-accent px-3 py-2 text-accent-fg focus:not-sr-only focus:fixed focus:left-2 focus:top-2">
        Skip to content
      </a>
      <aside className={cn('hidden shrink-0 border-r border-border bg-panel transition-[width] duration-150 md:block', collapsed ? 'w-14' : 'w-56')}>{sidebar(false)}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 md:hidden">
          <div className="absolute inset-0 bg-black/60" onClick={() => setMobileOpen(false)} aria-hidden />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-border bg-panel">{sidebar(true)}</aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        {IS_DEMO && (
          <div role="note" className="shrink-0 border-b border-approval/40 bg-approval/10 px-3 py-1.5 text-center text-2xs text-approval md:px-5">
            Read-only demo: data recorded from a real local run with synthetic seed data. Approvals, policy changes and new runs are disabled here.
          </div>
        )}
        <header className="flex h-12 shrink-0 items-center gap-3 border-b border-border bg-panel/80 px-3 backdrop-blur md:px-5">
          <Button variant="ghost" size="icon-sm" className="md:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            <MenuIcon />
          </Button>
          <div className="flex-1" />
          <HealthPill unreachable={!!unreachable} degraded={!!degraded} loading={health.isPending} version={health.data?.version ?? null} />
          <LiveBadge />
          <Button variant="ghost" size="icon-sm" onClick={toggleTheme} aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}>
            {theme === 'dark' ? <Sun /> : <Moon />}
          </Button>
          <Menu>
            <MenuTrigger asChild>
              <button className="flex h-8 items-center gap-2 rounded border border-border px-2 text-xs hover:bg-raised" aria-label="Account menu">
                <span className="flex size-5 items-center justify-center rounded-full bg-accent/15 text-2xs font-bold uppercase text-accent">{me?.email?.[0] ?? '?'}</span>
                <span className="hidden max-w-[160px] truncate sm:inline">{me?.email ?? me?.id}</span>
                <span className="rounded bg-raised px-1 text-2xs font-semibold uppercase text-muted">{me?.role}</span>
              </button>
            </MenuTrigger>
            <MenuContent>
              <MenuLabel>
                <div className="font-medium text-fg">{me?.email ?? me?.id}</div>
                <div>
                  {me?.role} · {me?.tenant_name ?? me?.tenant_id}
                </div>
                {left !== null && <div className="mt-1 text-2xs">Session ends in {formatDuration(left)}</div>}
              </MenuLabel>
              <MenuSeparator />
              <MenuItem onSelect={() => logout()}>
                <LogOut /> Sign out
              </MenuItem>
            </MenuContent>
          </Menu>
        </header>
        {unreachable && (
          <div role="alert" className="flex items-center gap-2 border-b border-deny/40 bg-deny/10 px-5 py-2 text-xs text-deny">
            <ServerCrash className="size-4 shrink-0" aria-hidden />
            <span>
              <strong>API unreachable.</strong> The dashboard cannot reach the AgentShield API (/health failed). Numbers are not being updated; nothing below should be read as “all clear”.
            </span>
          </div>
        )}
        <main id="main" className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto w-full max-w-[1600px] px-4 py-5 md:px-6">{children}</div>
        </main>
      </div>
    </div>
  );
}

function HealthPill({ unreachable, degraded, loading, version }: { unreachable: boolean; degraded: boolean; loading: boolean; version: string | null }) {
  const label = loading ? 'Checking API' : unreachable ? 'API unreachable' : degraded ? 'API degraded' : 'API healthy';
  const tone = loading ? 'bg-subtle' : unreachable ? 'bg-deny' : degraded ? 'bg-approval' : 'bg-allow';
  return (
    <NavLink to="/settings" className="hidden items-center gap-1.5 rounded px-2 py-1 text-xs text-muted hover:bg-raised sm:inline-flex" title={version ? `API version ${version}` : undefined}>
      <span className={cn('size-2 rounded-full', tone)} aria-hidden />
      {label}
    </NavLink>
  );
}

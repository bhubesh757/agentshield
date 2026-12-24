import * as M from '@radix-ui/react-dropdown-menu';
import type { ComponentProps, ReactNode } from 'react';
import { cn } from '@/lib/utils';

export const Menu = M.Root;
export const MenuTrigger = M.Trigger;
export function MenuContent({ children, align = 'end' }: { children: ReactNode; align?: 'start' | 'end' }) {
  return (
    <M.Portal>
      <M.Content align={align} sideOffset={6} className="z-50 min-w-[200px] rounded-md border border-border-strong bg-panel p-1 shadow-xl">
        {children}
      </M.Content>
    </M.Portal>
  );
}
export function MenuItem({ className, ...p }: ComponentProps<typeof M.Item>) {
  return <M.Item className={cn('flex cursor-pointer items-center gap-2 rounded px-2 py-1.5 text-xs text-fg outline-none data-[highlighted]:bg-raised [&_svg]:size-3.5', className)} {...p} />;
}
export function MenuLabel({ children }: { children: ReactNode }) {
  return <M.Label className="px-2 py-1.5 text-xs text-muted">{children}</M.Label>;
}
export function MenuSeparator() {
  return <M.Separator className="my-1 h-px bg-border" />;
}

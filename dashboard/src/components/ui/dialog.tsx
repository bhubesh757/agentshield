import type { ReactNode } from 'react';
import * as D from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { cn } from '@/lib/utils';

export const Dialog = D.Root;
export const DialogTrigger = D.Trigger;
export const DialogClose = D.Close;

export function DialogContent({ title, description, children, className }: { title: ReactNode; description?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <D.Portal>
      <D.Overlay className="fixed inset-0 z-50 bg-black/60 backdrop-blur-[1px] data-[state=open]:animate-fade-in" />
      <D.Content
        className={cn(
          'fixed left-1/2 top-1/2 z-50 max-h-[90vh] w-[min(96vw,520px)] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-md border border-border-strong bg-panel shadow-2xl data-[state=open]:animate-fade-in',
          className,
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
          <div>
            <D.Title className="text-sm font-semibold">{title}</D.Title>
            {description ? <D.Description className="mt-1 text-xs text-muted">{description}</D.Description> : <D.Description className="sr-only">{String(title)}</D.Description>}
          </div>
          <D.Close className="rounded p-1 text-subtle hover:bg-raised hover:text-fg" aria-label="Close">
            <X className="size-4" />
          </D.Close>
        </div>
        <div className="px-5 py-4">{children}</div>
      </D.Content>
    </D.Portal>
  );
}

/** Right-side drawer built on Radix Dialog (focus trap, Esc, aria). */
export function Sheet({ open, onOpenChange, title, subtitle, children, width = 'w-[min(100vw,640px)]', actions }: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  width?: string;
  actions?: ReactNode;
}) {
  return (
    <D.Root open={open} onOpenChange={onOpenChange}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <D.Content className={cn('fixed inset-y-0 right-0 z-50 flex flex-col border-l border-border-strong bg-panel shadow-2xl data-[state=open]:animate-fade-in', width)}>
          <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-3.5">
            <div className="min-w-0">
              <D.Title className="truncate text-sm font-semibold">{title}</D.Title>
              <D.Description className={subtitle ? 'mt-0.5 text-xs text-subtle' : 'sr-only'}>{subtitle ?? String(title)}</D.Description>
            </div>
            <div className="flex items-center gap-2">
              {actions}
              <D.Close className="rounded p-1 text-subtle hover:bg-raised hover:text-fg" aria-label="Close panel">
                <X className="size-4" />
              </D.Close>
            </div>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

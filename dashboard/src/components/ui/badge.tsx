import type { HTMLAttributes } from 'react';
import { cva, type VariantProps } from 'class-variance-authority';
import { cn } from '@/lib/utils';

const badge = cva('inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-px text-2xs font-semibold uppercase tracking-wide ring-1 ring-inset [&_svg]:size-3', {
  variants: {
    tone: {
      neutral: 'bg-raised text-muted ring-border-strong',
      allow: 'bg-allow/10 text-allow ring-allow/35',
      deny: 'bg-deny/10 text-deny ring-deny/35',
      approval: 'bg-approval/10 text-approval ring-approval/35',
      info: 'bg-info/10 text-info ring-info/35',
      accent: 'bg-accent/10 text-accent ring-accent/35',
    },
  },
  defaultVariants: { tone: 'neutral' },
});

export interface BadgeProps extends HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badge> {}
export function Badge({ className, tone, ...p }: BadgeProps) {
  return <span className={cn(badge({ tone }), className)} {...p} />;
}

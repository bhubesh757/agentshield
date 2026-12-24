import { CircleCheck, Hourglass, OctagonX } from 'lucide-react';
import type { DecisionValue, RiskTier } from '@/api/schemas';
import { cn } from '@/lib/utils';
import { Tooltip } from '@/components/ui/tooltip';

const DECISION = {
  ALLOW: { label: 'ALLOW', Icon: CircleCheck, cls: 'text-allow bg-allow/10 ring-allow/35' },
  DENY: { label: 'DENY', Icon: OctagonX, cls: 'text-deny bg-deny/10 ring-deny/35' },
  REQUIRE_APPROVAL: { label: 'APPROVAL', Icon: Hourglass, cls: 'text-approval bg-approval/10 ring-approval/35' },
} as const;

/** Decisions are always icon + word + colour (never colour alone). */
export function DecisionBadge({ decision, className, size = 'sm' }: { decision: DecisionValue | null | undefined; className?: string; size?: 'sm' | 'md' }) {
  if (!decision) return <span className="text-subtle">—</span>;
  const d = DECISION[decision];
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 whitespace-nowrap rounded font-semibold tracking-wide ring-1 ring-inset',
        size === 'sm' ? 'px-1.5 py-px text-2xs' : 'px-2 py-0.5 text-xs',
        d.cls,
        className,
      )}
      title={decision === 'REQUIRE_APPROVAL' ? 'REQUIRE_APPROVAL' : undefined}
    >
      <d.Icon className={size === 'sm' ? 'size-3' : 'size-3.5'} aria-hidden strokeWidth={2.4} />
      {d.label}
    </span>
  );
}

const TIER_TEXT: Record<RiskTier, string> = {
  R0: 'R0 · read-only, no sensitive data',
  R1: 'R1 · low risk',
  R2: 'R2 · moderate risk',
  R3: 'R3 · high risk, approval expected',
  R4: 'R4 · prohibited',
};
const TIER_CLS: Record<RiskTier, string> = {
  R0: 'text-r0 ring-r0/40 bg-r0/10',
  R1: 'text-r1 ring-r1/40 bg-r1/10',
  R2: 'text-r2 ring-r2/40 bg-r2/10',
  R3: 'text-r3 ring-r3/45 bg-r3/10',
  R4: 'text-white ring-r4 bg-r4 dark:text-[#1a0606]',
};

/** Labelled risk chip R0..R4 with a 4-step bar glyph; R4 is solid with a PROHIBITED tooltip. */
export function RiskChip({ tier, className }: { tier: RiskTier | null | undefined; className?: string }) {
  if (!tier) return <span className="text-subtle">—</span>;
  const n = Number(tier.slice(1));
  return (
    <Tooltip content={TIER_TEXT[tier]}>
      <span className={cn('inline-flex cursor-default items-center gap-1.5 rounded px-1.5 py-px text-2xs font-bold ring-1 ring-inset', TIER_CLS[tier], className)} aria-label={TIER_TEXT[tier]}>
        <span aria-hidden className="flex h-2.5 items-end gap-[1.5px]">
          {[1, 2, 3, 4].map((i) => (
            <span key={i} className={cn('w-[2.5px] rounded-[1px] bg-current', i > n && 'opacity-25')} style={{ height: `${3 + i * 1.75}px` }} />
          ))}
        </span>
        {tier}
        {tier === 'R4' && <span className="font-semibold tracking-wide">PROHIBITED</span>}
      </span>
    </Tooltip>
  );
}

import type { HTMLAttributes, TdHTMLAttributes, ThHTMLAttributes } from 'react';
import { cn } from '@/lib/utils';

export function Table({ className, ...p }: HTMLAttributes<HTMLTableElement>) {
  return (
    <div className="w-full overflow-x-auto">
      <table className={cn('w-full border-collapse text-left text-[13px]', className)} {...p} />
    </div>
  );
}
export function Th({ className, ...p }: ThHTMLAttributes<HTMLTableCellElement>) {
  return <th scope="col" className={cn('h-8 whitespace-nowrap border-b border-border bg-panel px-3 text-2xs font-semibold uppercase tracking-[0.06em] text-subtle', className)} {...p} />;
}
export function Td({ className, ...p }: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn('h-9 border-b border-border/70 px-3 align-middle', className)} {...p} />;
}
export function Tr({ className, onClick, ...p }: HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={cn(onClick && 'cursor-pointer hover:bg-raised/60 focus-visible:bg-raised', className)} onClick={onClick} {...p} />;
}

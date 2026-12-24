import { forwardRef, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react';
import * as L from '@radix-ui/react-label';
import { cn } from '@/lib/utils';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) => (
  <input ref={ref} className={cn('field', className)} {...p} />
));
Input.displayName = 'Input';

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(({ className, ...p }, ref) => (
  <textarea ref={ref} className={cn('field h-auto min-h-[72px] py-2 leading-relaxed', className)} {...p} />
));
Textarea.displayName = 'Textarea';

/** Native select: fully accessible and keyboard-friendly, styled to match. */
export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(({ className, children, ...p }, ref) => (
  <select ref={ref} className={cn('field cursor-pointer pr-7', className)} {...p}>
    {children}
  </select>
));
Select.displayName = 'Select';

export function Field({ label, htmlFor, hint, children, className }: { label: ReactNode; htmlFor: string; hint?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <div className={cn('flex flex-col gap-1', className)}>
      <L.Root htmlFor={htmlFor} className="text-xs font-medium text-muted">
        {label}
      </L.Root>
      {children}
      {hint && <p className="text-2xs text-subtle">{hint}</p>}
    </div>
  );
}

import { forwardRef, type InputHTMLAttributes } from 'react';
import { cn } from './cn';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ className, ...props }, ref) {
  return (
    <input
      ref={ref}
      className={cn(
        'block min-h-11 w-full rounded-md border border-line bg-panel px-3 py-2 text-base text-ink',
        'placeholder:text-ink-muted aria-invalid:border-danger',
        className,
      )}
      {...props}
    />
  );
});

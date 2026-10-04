import { Slot } from '@radix-ui/react-slot';
import { forwardRef, type ButtonHTMLAttributes } from 'react';
import { cn } from './cn';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger';
export type ButtonSize = 'md' | 'sm';

const VARIANTS: Record<ButtonVariant, string> = {
  primary: 'bg-brand text-brand-fg hover:opacity-90',
  secondary: 'border border-line bg-panel text-ink hover:bg-surface',
  ghost: 'text-ink hover:bg-surface',
  danger: 'bg-danger text-white hover:opacity-90 dark:text-black',
};

const SIZES: Record<ButtonSize, string> = {
  // 44 px targets (WCAG 2.5.8 asks 24; 44 is the comfortable touch size).
  md: 'min-h-11 px-4 py-2',
  sm: 'min-h-10 px-3 py-1.5',
};

/** Button classes, also used for elements that look like buttons (e.g. a disclosure <summary>). */
export function buttonClasses({ variant = 'primary', size = 'md', block = false }: { variant?: ButtonVariant; size?: ButtonSize; block?: boolean } = {}): string {
  return cn(
    'inline-flex cursor-pointer select-none items-center justify-center gap-2 rounded-md text-sm font-semibold transition-opacity',
    'disabled:cursor-not-allowed disabled:opacity-60 aria-disabled:cursor-progress',
    SIZES[size],
    VARIANTS[variant],
    block && 'w-full',
  );
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Render the child element (e.g. a link) with button styling. */
  asChild?: boolean;
  block?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'primary', size = 'md', asChild = false, block = false, className, type, ...props },
  ref,
) {
  const Component = asChild ? Slot : 'button';
  return (
    <Component
      ref={ref}
      {...(!asChild && { type: type ?? 'button' })}
      className={cn(buttonClasses({ variant, size, block }), className)}
      {...props}
    />
  );
});

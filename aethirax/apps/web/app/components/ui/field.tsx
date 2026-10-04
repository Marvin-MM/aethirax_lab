import type { InputHTMLAttributes, ReactNode } from 'react';
import { Input } from './input';
import { Label } from './label';
import { cn } from './cn';

export interface FieldProps extends InputHTMLAttributes<HTMLInputElement> {
  id: string;
  label: ReactNode;
  description?: ReactNode;
  errors?: string[] | undefined;
  /** A control inside the input's end edge (e.g. show password). */
  trailing?: ReactNode;
}

/** Label, input, help text and errors, wired together for assistive technology. */
export function Field({ id, label, description, errors, trailing, className, ...input }: FieldProps) {
  const descriptionId = description ? `${id}-description` : undefined;
  const errorId = errors?.length ? `${id}-error` : undefined;
  const control = (
    <Input
      id={id}
      aria-invalid={errorId ? true : undefined}
      aria-describedby={[descriptionId, errorId].filter(Boolean).join(' ') || undefined}
      className={cn(trailing ? 'pr-12' : undefined, className)}
      {...input}
    />
  );
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      {description ? <p id={descriptionId} className="text-sm text-ink-muted">{description}</p> : null}
      {/* Always the same structure: a control that appears after hydration must not re-mount the input (and lose what was typed). */}
      <div className="relative">
        {control}
        {trailing ? <div className="absolute inset-y-0 right-0 flex items-center pr-1">{trailing}</div> : null}
      </div>
      {errorId ? (
        <p id={errorId} className="text-sm font-medium text-danger">
          {errors!.join(' ')}
        </p>
      ) : null}
    </div>
  );
}

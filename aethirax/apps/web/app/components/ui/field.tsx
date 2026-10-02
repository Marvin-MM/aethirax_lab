import type { InputHTMLAttributes, ReactNode } from 'react';
import { Input } from './input';
import { Label } from './label';

export interface FieldProps extends InputHTMLAttributes<HTMLInputElement> {
  id: string;
  label: ReactNode;
  description?: ReactNode;
  errors?: string[] | undefined;
}

/** Label, input, help text and errors, wired together for assistive technology. */
export function Field({ id, label, description, errors, ...input }: FieldProps) {
  const descriptionId = description ? `${id}-description` : undefined;
  const errorId = errors?.length ? `${id}-error` : undefined;
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      {description ? <p id={descriptionId} className="text-sm text-ink-muted">{description}</p> : null}
      <Input
        id={id}
        aria-invalid={errorId ? true : undefined}
        aria-describedby={[descriptionId, errorId].filter(Boolean).join(' ') || undefined}
        {...input}
      />
      {errorId ? (
        <p id={errorId} className="text-sm font-medium text-danger">
          {errors!.join(' ')}
        </p>
      ) : null}
    </div>
  );
}

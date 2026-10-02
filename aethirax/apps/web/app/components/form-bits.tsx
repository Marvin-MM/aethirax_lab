import { useNavigation } from 'react-router';
import type { ReactNode } from 'react';
import { Button, type ButtonProps } from './ui/button';
import { Input } from './ui/input';
import { Label } from './ui/label';

/** Backend-issued CSRF token (§17.2: the web app renders it, the server verifies it). */
export function CsrfInput({ token }: { token: string }) {
  return <input type="hidden" name="csrf_token" value={token} />;
}

/** Submit button that reports the pending state while JavaScript handles the submission. */
export function SubmitButton({ children, pendingLabel, intent, ...props }: ButtonProps & { pendingLabel?: string; intent?: string }) {
  const navigation = useNavigation();
  const pending = navigation.state === 'submitting' && (!intent || navigation.formData?.get('intent') === intent);
  return (
    <Button type="submit" name={intent ? 'intent' : undefined} value={intent} aria-disabled={pending || undefined} {...props}>
      {pending && pendingLabel ? pendingLabel : children}
    </Button>
  );
}

/** One input for a 6-digit code (§17.6): numeric keyboard, one-time-code autofill, pasteable. */
export function CodeField({ id, name, label, description, errors, autoFocus }: { id: string; name: string; label: ReactNode; description?: ReactNode; errors?: string[] | undefined; autoFocus?: boolean }) {
  const errorId = errors?.length ? `${id}-error` : undefined;
  const descriptionId = description ? `${id}-description` : undefined;
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      {description ? <p id={descriptionId} className="text-sm text-ink-muted">{description}</p> : null}
      <Input
        id={id}
        name={name}
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9 ]*"
        maxLength={8}
        required
        autoFocus={autoFocus}
        className="max-w-48 font-mono text-lg tracking-widest"
        aria-invalid={errorId ? true : undefined}
        aria-describedby={[descriptionId, errorId].filter(Boolean).join(' ') || undefined}
      />
      {errorId ? <p id={errorId} className="text-sm font-medium text-danger">{errors!.join(' ')}</p> : null}
    </div>
  );
}

/**
 * Two-step confirmation for destructive actions (remove a passkey, sign a
 * device out, disconnect an app, …).
 *
 * Built on <details>/<summary>, so it works without JavaScript: the trigger
 * opens a panel that explains the consequence, and only the panel's button
 * submits. With JavaScript it also closes on Cancel, Escape or a click
 * outside, returning focus to the trigger. Focus stays on the trigger when it
 * opens, so a repeated Enter never confirms by accident.
 */
import { useEffect, useId, useRef, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Form, useNavigation } from 'react-router';
import { useDismissableDetails } from '../lib/use-dismissable-details';
import { useHydrated } from '../lib/use-hydrated';
import { CsrfInput, SubmitButton } from './form-bits';
import { Button, buttonClasses, type ButtonVariant } from './ui/button';
import { cn } from './ui/cn';

export interface ConfirmActionProps {
  /** Visible trigger text. */
  label: ReactNode;
  /** Accessible name when the visible text needs context (e.g. "Remove passkey Laptop"). */
  accessibleLabel?: string;
  variant?: ButtonVariant;
  /** What will happen, in one or two sentences. */
  message: ReactNode;
  confirmLabel: ReactNode;
  csrfToken: string;
  intent?: string;
  /** Extra hidden fields submitted with the confirmation. */
  fields?: Record<string, string>;
  /** Form action (defaults to the current route). */
  action?: string;
  /** Which edge the panel lines up with. */
  align?: 'start' | 'end';
}

export function ConfirmAction({ label, accessibleLabel, variant = 'danger', message, confirmLabel, csrfToken, intent, fields = {}, action, align = 'end' }: ConfirmActionProps) {
  const { t } = useTranslation();
  const hydrated = useHydrated();
  const { ref, close, onKeyDown } = useDismissableDetails();
  const messageId = useId();

  // Close once this panel's submission has settled (the page may stay mounted).
  const navigation = useNavigation();
  const submitting = useRef(false);
  useEffect(() => {
    const details = ref.current;
    if (!details) return;
    if (navigation.state === 'submitting' && details.open) submitting.current = true;
    else if (navigation.state === 'idle' && submitting.current) {
      submitting.current = false;
      details.open = false;
    }
  }, [navigation.state, ref]);

  return (
    <details
      ref={ref}
      className="relative"
      onKeyDown={onKeyDown}
    >
      <summary className={cn(buttonClasses({ variant: variant === 'danger' ? 'secondary' : variant, size: 'sm' }), variant === 'danger' && 'text-danger')} aria-label={accessibleLabel}>
        {label}
      </summary>
      <div
        role="group"
        aria-describedby={messageId}
        className={cn(
          'z-20 mt-2 w-72 max-w-[calc(100vw-2rem)] space-y-3 rounded-lg border border-line bg-panel p-4 text-sm shadow-lg sm:absolute',
          align === 'end' ? 'sm:right-0' : 'sm:left-0',
        )}
      >
        <p id={messageId} className="text-ink">{message}</p>
        <div className="flex flex-wrap gap-2">
          <Form method="post" {...(action && { action })}>
            <CsrfInput token={csrfToken} />
            {Object.entries(fields).map(([name, value]) => (
              <input key={name} type="hidden" name={name} value={value} />
            ))}
            <SubmitButton variant={variant === 'danger' ? 'danger' : 'primary'} size="sm" {...(intent && { intent })} pendingLabel={t('common.working')}>
              {confirmLabel}
            </SubmitButton>
          </Form>
          {hydrated ? (
            <Button variant="ghost" size="sm" onClick={() => close()}>
              {t('common.cancel')}
            </Button>
          ) : null}
        </div>
      </div>
    </details>
  );
}

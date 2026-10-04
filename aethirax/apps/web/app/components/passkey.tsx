/**
 * Passkey ceremonies in the browser (§9, `@simplewebauthn/browser`). The
 * options come from the server through this app (same origin); the signed
 * response is submitted with the page's form, so the server verifies it.
 * Without JavaScript (or WebAuthn) these controls do not render.
 */
import { browserSupportsWebAuthn, browserSupportsWebAuthnAutofill, startAuthentication, startRegistration, WebAuthnAbortService } from '@simplewebauthn/browser';
import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { useSubmit } from 'react-router';
import { KeyRound } from 'lucide-react';
import { Button } from './ui/button';
import { cn } from './ui/cn';

async function fetchOptions(url: string, csrfToken: string): Promise<unknown> {
  const body = new FormData();
  body.set('csrf_token', csrfToken);
  const res = await fetch(url, { method: 'POST', body, credentials: 'same-origin' });
  if (!res.ok) throw new Error('options');
  return ((await res.json()) as { options: unknown }).options;
}

const noSubscription = () => () => undefined;

/**
 * WebAuthn support: `null` while unknown (server rendering and hydration),
 * then true or false. While unknown, the passkey buttons render disabled in
 * place, so nothing below them moves when they come alive (no layout shift
 * under a pointer); with scripting off, `.needs-js` hides them (app.css).
 */
export function useWebAuthnSupport(): boolean | null {
  return useSyncExternalStore(noSubscription, () => browserSupportsWebAuthn(), () => null);
}

interface AssertionProps {
  optionsUrl: string;
  csrfToken: string;
  /** Fields submitted with the signed response (intent, remember_me, …). */
  fields?: Record<string, string>;
  label: string;
  /** Also offer passkeys in the browser's autofill (conditional UI). */
  autofill?: boolean;
  variant?: 'primary' | 'secondary';
}

/** Sign in or step up with a passkey: button, plus optional autofill. */
export function PasskeyAssertion({ optionsUrl, csrfToken, fields = {}, label, autofill = false, variant = 'secondary' }: AssertionProps) {
  const { t } = useTranslation();
  const submit = useSubmit();
  const supported = useWebAuthnSupport();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const started = useRef(false);
  // One interaction, one answer: once the user starts the button ceremony the
  // autofill ceremony stands down (a late autofill start would abort it), and
  // only one signed response is in flight at a time (a second would reach an
  // interaction that is already complete). A rejected answer re-enables retry.
  const explicit = useRef(false);
  const submitting = useRef(false);

  const complete = (response: unknown) => {
    if (submitting.current) return;
    submitting.current = true;
    const form = new FormData();
    form.set('csrf_token', csrfToken);
    for (const [k, v] of Object.entries(fields)) form.set(k, v);
    form.set('passkey_response', JSON.stringify(response));
    void submit(form, { method: 'post' }).finally(() => {
      submitting.current = false;
    });
  };

  useEffect(() => {
    if (!autofill || started.current) return;
    started.current = true;
    void (async () => {
      if (!(await browserSupportsWebAuthnAutofill())) return;
      try {
        const optionsJSON = (await fetchOptions(optionsUrl, csrfToken)) as Parameters<typeof startAuthentication>[0]['optionsJSON'];
        if (explicit.current) return;
        const response = await startAuthentication({ optionsJSON, useBrowserAutofill: true });
        if (!explicit.current) complete(response);
      } catch {
        // Autofill was dismissed or replaced by the button ceremony: nothing to report.
      }
    })();
    return () => WebAuthnAbortService.cancelCeremony();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (supported === false) return null;
  return (
    <div className={cn('space-y-2', supported === null && 'needs-js')}>
      <Button
        variant={variant}
        block
        disabled={busy || supported === null}
        onClick={async () => {
          setError(null);
          setBusy(true);
          explicit.current = true;
          try {
            const optionsJSON = (await fetchOptions(optionsUrl, csrfToken)) as Parameters<typeof startAuthentication>[0]['optionsJSON'];
            complete(await startAuthentication({ optionsJSON }));
          } catch {
            setError(t('passkey.failed'));
          } finally {
            setBusy(false);
          }
        }}
      >
        <KeyRound aria-hidden="true" className="size-4" />
        {label}
      </Button>
      {error ? <p role="alert" className="text-sm text-danger">{error}</p> : null}
    </div>
  );
}

/** Adds a passkey to the signed-in account. */
export function PasskeyRegistration({ optionsUrl, csrfToken, label }: { optionsUrl: string; csrfToken: string; label: string }) {
  const { t } = useTranslation();
  const submit = useSubmit();
  const supported = useWebAuthnSupport();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (supported === false) return <p className="text-sm text-ink-muted">{t('passkey.unsupported')}</p>;
  return (
    <div className="space-y-2">
      <p className="no-js-only text-sm text-ink-muted">{t('passkey.needsJs')}</p>
      <Button
        variant="secondary"
        className={supported === null ? 'needs-js' : undefined}
        disabled={busy || supported === null}
        onClick={async () => {
          setError(null);
          setBusy(true);
          try {
            const optionsJSON = (await fetchOptions(optionsUrl, csrfToken)) as Parameters<typeof startRegistration>[0]['optionsJSON'];
            const response = await startRegistration({ optionsJSON });
            const form = new FormData();
            form.set('csrf_token', csrfToken);
            form.set('intent', 'passkey-register');
            form.set('passkey_response', JSON.stringify(response));
            void submit(form, { method: 'post' });
          } catch {
            setError(t('passkey.registerFailed'));
          } finally {
            setBusy(false);
          }
        }}
      >
        <KeyRound aria-hidden="true" className="size-4" />
        {label}
      </Button>
      {error ? <p role="alert" className="text-sm text-danger">{error}</p> : null}
    </div>
  );
}

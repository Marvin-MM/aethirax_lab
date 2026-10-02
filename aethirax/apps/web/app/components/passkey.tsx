/**
 * Passkey ceremonies in the browser (§9, `@simplewebauthn/browser`). The
 * options come from the server through this app (same origin); the signed
 * response is submitted with the page's form, so the server verifies it.
 * Without JavaScript (or WebAuthn) these controls do not render.
 */
import { browserSupportsWebAuthn, browserSupportsWebAuthnAutofill, startAuthentication, startRegistration, WebAuthnAbortService } from '@simplewebauthn/browser';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSubmit } from 'react-router';
import { KeyRound } from 'lucide-react';
import { Button } from './ui/button';

async function fetchOptions(url: string, csrfToken: string): Promise<unknown> {
  const body = new FormData();
  body.set('csrf_token', csrfToken);
  const res = await fetch(url, { method: 'POST', body, credentials: 'same-origin' });
  if (!res.ok) throw new Error('options');
  return ((await res.json()) as { options: unknown }).options;
}

export function useWebAuthnSupport(): boolean {
  const [supported, setSupported] = useState(false);
  useEffect(() => setSupported(browserSupportsWebAuthn()), []);
  return supported;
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

  const complete = (response: unknown) => {
    const form = new FormData();
    form.set('csrf_token', csrfToken);
    for (const [k, v] of Object.entries(fields)) form.set(k, v);
    form.set('passkey_response', JSON.stringify(response));
    void submit(form, { method: 'post' });
  };

  useEffect(() => {
    if (!autofill || started.current) return;
    started.current = true;
    void (async () => {
      if (!(await browserSupportsWebAuthnAutofill())) return;
      try {
        const optionsJSON = (await fetchOptions(optionsUrl, csrfToken)) as Parameters<typeof startAuthentication>[0]['optionsJSON'];
        complete(await startAuthentication({ optionsJSON, useBrowserAutofill: true }));
      } catch {
        // Autofill was dismissed or replaced by the button ceremony: nothing to report.
      }
    })();
    return () => WebAuthnAbortService.cancelCeremony();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (!supported) return null;
  return (
    <div className="space-y-2">
      <Button
        variant={variant}
        block
        disabled={busy}
        onClick={async () => {
          setError(null);
          setBusy(true);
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
  if (!supported) return <p className="text-sm text-ink-muted">{t('passkey.unsupported')}</p>;
  return (
    <div className="space-y-2">
      <Button
        variant="secondary"
        disabled={busy}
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

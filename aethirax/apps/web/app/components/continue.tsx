import { useEffect, useSyncExternalStore } from 'react';
import { useTranslation } from 'react-i18next';
import { AuthLayout } from './auth-layout';
import { Button } from './ui/button';

const subscribe = () => () => undefined;

/** False while rendering on the server and during hydration; true once React runs in the browser. */
function useHydrated(): boolean {
  return useSyncExternalStore(subscribe, () => true, () => false);
}

/**
 * Leaves this origin after a form POST (the CSP's form-action would block a
 * cross-origin redirect). Exactly one navigation happens:
 * - server-rendered (a form posted without JavaScript): a zero-delay refresh;
 * - rendered in the browser (JavaScript submission): `location.replace`.
 * The link is always there.
 */
export function Continue({ to }: { to: string }) {
  const { t } = useTranslation();
  const hydrated = useHydrated();
  useEffect(() => {
    if (!document.querySelector('meta[http-equiv="refresh"]')) window.location.replace(to);
  }, [to]);
  return (
    <AuthLayout title={t('continue.title')}>
      {hydrated ? null : <meta httpEquiv="refresh" content={`0;url=${to}`} />}
      <p className="text-ink-muted">{t('continue.body')}</p>
      <Button asChild block>
        <a href={to} rel="noreferrer">{t('continue.action')}</a>
      </Button>
    </AuthLayout>
  );
}

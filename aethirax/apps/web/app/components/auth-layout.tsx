import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useBranding } from '../lib/use-branding';

/** Single-column page for every sign-in step, with the client's branding when one is involved. */
export function AuthLayout({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  const { t } = useTranslation();
  const branding = useBranding();
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center px-4 py-10">
      <main id="main" className="w-full max-w-md">
        <div className="rounded-xl border border-line bg-panel p-6 shadow-sm sm:p-8">
          <header className="mb-6 space-y-3">
            {branding ? (
              <div className="flex items-center gap-3">
                {branding.logoUrl ? <img src={branding.logoUrl} alt="" className="size-10 rounded-md object-contain" /> : null}
                <p className="text-sm text-ink-muted">{t('layout.continueTo', { name: branding.name })}</p>
              </div>
            ) : (
              <p className="text-sm font-semibold tracking-wide text-ink-muted">{t('layout.product')}</p>
            )}
            <h1 className="text-2xl font-semibold text-ink">{title}</h1>
            {description ? <div className="text-sm text-ink-muted">{description}</div> : null}
          </header>
          <div className="space-y-6">{children}</div>
        </div>
        <footer className="mt-6 flex justify-center gap-4 text-xs text-ink-muted">
          <span>{t('layout.secured')}</span>
        </footer>
      </main>
    </div>
  );
}

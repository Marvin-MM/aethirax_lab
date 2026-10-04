import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useBranding } from '../lib/use-branding';
import { Logo } from './logo';

/** Single-column page for every sign-in step, with the client's branding when one is involved. */
export function AuthLayout({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  const { t } = useTranslation();
  const branding = useBranding();
  return (
    <div className="flex min-h-dvh flex-col items-center px-4 py-8 sm:justify-center sm:py-12">
      <div className="mb-6 sm:mb-8">
        <Logo className="h-8" />
      </div>
      <main id="main" className="w-full max-w-md">
        <div className="rounded-xl border border-line bg-panel p-5 shadow-sm sm:p-8">
          <header className="mb-6 space-y-2">
            {branding ? (
              <div className="flex items-center gap-3">
                {branding.logoUrl ? <img src={branding.logoUrl} alt="" className="size-10 rounded-md object-contain" /> : null}
                <p className="text-sm text-ink-muted">{t('layout.continueTo', { name: branding.name })}</p>
              </div>
            ) : null}
            <h1 className="text-2xl font-semibold tracking-tight text-ink">{title}</h1>
            {description ? <div className="text-sm text-ink-muted">{description}</div> : null}
          </header>
          <div className="space-y-6">{children}</div>
        </div>
        <footer className="mt-6 flex flex-wrap justify-center gap-x-4 gap-y-1 text-xs text-ink-muted">
          <span>{t('layout.secured')}</span>
        </footer>
      </main>
    </div>
  );
}

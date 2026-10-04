import './lib/zod-messages';
import { useTranslation } from 'react-i18next';
import {
  isRouteErrorResponse,
  Links,
  Meta,
  Outlet,
  Scripts,
  useRouteLoaderData,
  type LinksFunction,
} from 'react-router';
import type { Route } from './+types/root';
import stylesheet from './app.css?url';
import { config, publicConfig } from './lib/config.server';
import { negotiateLocale } from './lib/i18n';
import { useNonce } from './lib/nonce';
import { brandStyle } from './lib/branding';
import { useBranding } from './lib/use-branding';
import { AuthLayout } from './components/auth-layout';
import { NavigationFocus } from './components/navigation-focus';

export const links: LinksFunction = () => [
  { rel: 'stylesheet', href: stylesheet },
  // Icons: the mark on a dark tile, visible on light and dark tab strips (scripts/brand-assets.py).
  { rel: 'icon', href: '/brand/favicon.ico', sizes: '48x48' },
  { rel: 'icon', href: '/brand/icon-32.png', type: 'image/png', sizes: '32x32' },
  { rel: 'icon', href: '/brand/icon-16.png', type: 'image/png', sizes: '16x16' },
  { rel: 'apple-touch-icon', href: '/brand/apple-touch-icon.png' },
  { rel: 'manifest', href: '/site.webmanifest' },
];

export function loader({ request }: Route.LoaderArgs) {
  const url = new URL(request.url);
  return {
    locale: negotiateLocale(url.searchParams.get('ui_locales'), request.headers.get('accept-language'), config().DEFAULT_LOCALE),
    publicConfig: publicConfig(),
  };
}

export function Layout({ children }: { children: React.ReactNode }) {
  const data = useRouteLoaderData<typeof loader>('root');
  const nonce = useNonce();
  const branding = useBranding();
  const css = branding ? brandStyle(branding) : null;
  return (
    <html lang={data?.locale ?? 'en'} dir="ltr">
      <head>
        <meta charSet="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <meta name="color-scheme" content="light dark" />
        <meta name="theme-color" media="(prefers-color-scheme: light)" content="#f8fafc" />
        <meta name="theme-color" media="(prefers-color-scheme: dark)" content="#0b1120" />
        <meta name="referrer" content="strict-origin-when-cross-origin" />
        {/*
          Browsers hide nonce attributes once parsed (getAttribute returns ""),
          so every element carrying one opts out of React's attribute check,
          as React Router's own <Scripts> do.
          Development only: Vite's client reads its CSP nonce from this tag (HMR styles, error overlay).
        */}
        {import.meta.env.DEV ? <meta property="csp-nonce" nonce={nonce} suppressHydrationWarning /> : null}
        <Meta />
        {/* Same-origin stylesheets need no nonce (style-src 'self'); "" stops <Links> falling back to the server-only context nonce. */}
        <Links nonce="" />
        {css ? <style nonce={nonce} suppressHydrationWarning>{css}</style> : null}
      </head>
      <body className="min-h-dvh bg-surface text-ink antialiased">
        {children}
        <NavigationFocus />
        <Scripts nonce={nonce} />
      </body>
    </html>
  );
}

export default function App() {
  return <Outlet />;
}

export function ErrorBoundary({ error }: Route.ErrorBoundaryProps) {
  const { t } = useTranslation();
  // Never echo request details: status-based copy only.
  const notFound = isRouteErrorResponse(error) && error.status === 404;
  return (
    <AuthLayout title={notFound ? t('errorPage.notFoundTitle') : t('errorPage.title')}>
      <p className="text-ink-muted">{notFound ? t('errorPage.notFoundBody') : t('errorPage.body')}</p>
      <p className="mt-6">
        <a className="link" href="/account">{t('errorPage.home')}</a>
      </p>
    </AuthLayout>
  );
}

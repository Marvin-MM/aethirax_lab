import type { AccountOverview, ClientBranding } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { useEffect } from 'react';
import { data, Form, Link, NavLink, Outlet, useLoaderData, useLocation } from 'react-router';
import { Activity, AppWindow, ArrowLeft, ChevronDown, LayoutDashboard, LogOut, Menu, MonitorSmartphone, ShieldCheck, Trash2, User } from 'lucide-react';
import type { Route } from './+types/layout';
import { CsrfInput } from '../../components/form-bits';
import { Logo } from '../../components/logo';
import { cn } from '../../components/ui/cn';
import { api } from '../../lib/api.server';
import { portalGet } from '../../lib/portal.server';
import { useDismissableDetails } from '../../lib/use-dismissable-details';

/** §11.4 deep link: the app the user came from, when it registered this exact return URL. */
async function returnTarget(args: Route.LoaderArgs): Promise<{ name: string; returnTo: string } | null> {
  const url = new URL(args.request.url);
  const clientId = url.searchParams.get('client_id');
  const returnTo = url.searchParams.get('return_to');
  if (!clientId || !returnTo || !/^[A-Za-z0-9_.:-]{1,128}$/.test(clientId)) return null;
  try {
    const res = await api(args.request, args.context).get<{ client: { branding: ClientBranding } | null; return_to: string | null }>(
      `/clients/${encodeURIComponent(clientId)}/return-target?return_to=${encodeURIComponent(returnTo)}`,
    );
    return res.body.client && res.body.return_to ? { name: res.body.client.branding.display_name, returnTo: res.body.return_to } : null;
  } catch {
    return null;
  }
}

export async function loader(args: Route.LoaderArgs) {
  const [{ body, headers }, back] = await Promise.all([portalGet<AccountOverview>(args, '/overview'), returnTarget(args)]);
  return data({ overview: body, back }, { headers });
}

const NAV = [
  { to: '/account', key: 'overview', icon: LayoutDashboard, end: true },
  { to: '/account/profile', key: 'profile', icon: User },
  { to: '/account/security', key: 'security', icon: ShieldCheck },
  { to: '/account/sessions', key: 'sessions', icon: MonitorSmartphone },
  { to: '/account/apps', key: 'apps', icon: AppWindow },
  { to: '/account/activity', key: 'activity', icon: Activity },
  { to: '/account/delete', key: 'delete', icon: Trash2, danger: true },
] as const;

function NavList({ carry }: { carry: string }) {
  const { t } = useTranslation();
  return (
    <ul className="space-y-1">
      {NAV.map(({ to, key, icon: Icon, ...rest }) => (
        <li key={to} className={'danger' in rest ? 'mt-2 border-t border-line pt-2' : undefined}>
          <NavLink
            to={`${to}${carry}`}
            end={'end' in rest}
            className={({ isActive }) =>
              cn(
                'flex min-h-11 items-center gap-3 rounded-md px-3 text-sm transition-colors',
                isActive ? 'bg-surface font-semibold text-ink md:bg-panel md:shadow-sm' : 'hover:bg-surface md:hover:bg-panel',
                !isActive && ('danger' in rest ? 'text-danger' : 'text-ink-muted hover:text-ink'),
              )
            }
          >
            <Icon aria-hidden="true" className="size-4 shrink-0" />
            {t(`account.nav.${key}`)}
          </NavLink>
        </li>
      ))}
    </ul>
  );
}

function SignOut({ csrfToken }: { csrfToken: string }) {
  const { t } = useTranslation();
  return (
    <Form method="post" action="/account">
      <CsrfInput token={csrfToken} />
      <button type="submit" name="intent" value="sign-out" className="flex min-h-11 w-full items-center gap-3 rounded-md px-3 text-sm text-ink-muted hover:bg-surface hover:text-ink md:hover:bg-panel">
        <LogOut aria-hidden="true" className="size-4" /> {t('account.signOut')}
      </button>
    </Form>
  );
}

/** Small screens: the sections behind a menu in a sticky top bar (a <details>, so it works without JavaScript). */
function MobileMenu({ email, csrfToken, carry }: { email: string; csrfToken: string; carry: string }) {
  const { t } = useTranslation();
  const location = useLocation();
  const { ref, close, onKeyDown } = useDismissableDetails();
  const current = [...NAV].reverse().find((item) => location.pathname === item.to || location.pathname.startsWith(`${item.to}/`)) ?? NAV[0];
  // A client-side navigation keeps the layout mounted: close the menu after it.
  useEffect(() => close({ focusSummary: false }), [location.pathname]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <details ref={ref} onKeyDown={onKeyDown} className="relative">
      <summary className="flex min-h-11 cursor-pointer list-none items-center gap-2 whitespace-nowrap rounded-md border border-line bg-panel px-3 text-sm font-medium text-ink">
        <Menu aria-hidden="true" className="size-4" />
        <span className="sr-only">{t('account.menu')}: </span>
        <span className="max-w-[9.5rem] truncate whitespace-nowrap">{t(`account.nav.${current.key}`)}</span>
        <ChevronDown aria-hidden="true" className="size-4 text-ink-muted" />
      </summary>
      <div className="absolute right-0 z-40 mt-2 w-72 max-w-[calc(100vw-2rem)] space-y-2 rounded-lg border border-line bg-panel p-2 shadow-lg">
        <p className="truncate px-3 pt-1 text-xs text-ink-muted" title={email}>{email}</p>
        <nav aria-label={t('account.navLabel')}>
          <NavList carry={carry} />
        </nav>
        <div className="border-t border-line pt-2">
          <SignOut csrfToken={csrfToken} />
        </div>
      </div>
    </details>
  );
}

export default function AccountLayout() {
  const { t } = useTranslation();
  const { overview, back } = useLoaderData<typeof loader>();
  const location = useLocation();
  // Deep-link parameters follow the user around the portal.
  const keep = new URLSearchParams(location.search);
  const carry = keep.get('client_id') && keep.get('return_to') ? `?client_id=${encodeURIComponent(keep.get('client_id')!)}&return_to=${encodeURIComponent(keep.get('return_to')!)}` : '';
  const backLink = back ? (
    <a className="link inline-flex items-center gap-1 text-sm" href={back.returnTo}>
      <ArrowLeft aria-hidden="true" className="size-4" /> {t('account.backTo', { name: back.name })}
    </a>
  ) : null;
  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-30 border-b border-line bg-panel/95 backdrop-blur md:hidden">
        <div className="flex h-16 items-center justify-between gap-4 px-4">
          <Link to={`/account${carry}`} className="inline-flex items-center gap-2 rounded-md">
            <Logo variant="mark" className="h-7" alt="" />
            <span className="whitespace-nowrap text-sm font-semibold text-ink">{t('account.title')}</span>
          </Link>
          <MobileMenu email={overview.profile.email} csrfToken={overview.csrf_token} carry={carry} />
        </div>
      </header>
      <div className="mx-auto grid max-w-6xl gap-6 px-4 py-6 md:grid-cols-[15rem_minmax(0,1fr)] md:gap-10 md:px-6 md:py-10 lg:gap-14">
        <aside className="hidden md:block">
          {/* Sticky: the navigation stays in view while a long page scrolls. */}
          <div className="sticky top-10 flex max-h-[calc(100dvh-5rem)] flex-col gap-6 overflow-y-auto">
            <Link to={`/account${carry}`} className="self-start rounded-md">
              <Logo className="h-7" alt={t('layout.product')} />
            </Link>
            <div className="min-w-0">
              <p className="text-xs font-medium uppercase tracking-wide text-ink-muted">{t('account.signedInAs')}</p>
              <p className="truncate text-sm text-ink" title={overview.profile.email}>{overview.profile.email}</p>
              {backLink ? <div className="mt-3">{backLink}</div> : null}
            </div>
            <nav aria-label={t('account.navLabel')}>
              <NavList carry={carry} />
            </nav>
            <div className="border-t border-line pt-2">
              <SignOut csrfToken={overview.csrf_token} />
            </div>
          </div>
        </aside>
        <main id="main" className="min-w-0">
          {backLink ? <div className="mb-4 md:hidden">{backLink}</div> : null}
          <Outlet />
        </main>
      </div>
    </div>
  );
}

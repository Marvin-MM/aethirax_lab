import type { AccountOverview, ClientBranding } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, NavLink, Outlet, useLoaderData, useLocation } from 'react-router';
import { Activity, AppWindow, LogOut, MonitorSmartphone, ShieldCheck, Trash2, User, LayoutDashboard, ArrowLeft } from 'lucide-react';
import type { Route } from './+types/layout';
import { CsrfInput } from '../../components/form-bits';
import { cn } from '../../components/ui/cn';
import { api } from '../../lib/api.server';
import { portalGet } from '../../lib/portal.server';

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
  { to: '/account/delete', key: 'delete', icon: Trash2 },
] as const;

export default function AccountLayout() {
  const { t } = useTranslation();
  const { overview, back } = useLoaderData<typeof loader>();
  const location = useLocation();
  // Deep-link parameters follow the user around the portal.
  const keep = new URLSearchParams(location.search);
  const carry = keep.get('client_id') && keep.get('return_to') ? `?client_id=${encodeURIComponent(keep.get('client_id')!)}&return_to=${encodeURIComponent(keep.get('return_to')!)}` : '';
  return (
    <div className="mx-auto flex min-h-dvh max-w-5xl flex-col gap-6 px-4 py-8 md:flex-row">
      <aside className="md:w-56 md:shrink-0">
        <p className="text-sm font-semibold tracking-wide text-ink-muted">{t('layout.product')}</p>
        <p className="mt-1 truncate text-sm text-ink">{overview.profile.email}</p>
        {back ? (
          <a className="link mt-3 inline-flex items-center gap-1 text-sm" href={back.returnTo}>
            <ArrowLeft aria-hidden="true" className="size-4" /> {t('account.backTo', { name: back.name })}
          </a>
        ) : null}
        <nav aria-label={t('account.navLabel')} className="mt-6">
          <ul className="space-y-1">
            {NAV.map(({ to, key, icon: Icon, ...rest }) => (
              <li key={to}>
                <NavLink
                  to={`${to}${carry}`}
                  end={'end' in rest}
                  className={({ isActive }) => cn('flex min-h-11 items-center gap-2 rounded-md px-3 text-sm', isActive ? 'bg-panel font-semibold text-ink shadow-sm' : 'text-ink-muted hover:text-ink')}
                >
                  <Icon aria-hidden="true" className="size-4" />
                  {t(`account.nav.${key}`)}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
        <Form method="post" action="/account" className="mt-6">
          <CsrfInput token={overview.csrf_token} />
          <button type="submit" name="intent" value="sign-out" className="flex min-h-11 items-center gap-2 rounded-md px-3 text-sm text-ink-muted hover:text-ink">
            <LogOut aria-hidden="true" className="size-4" /> {t('account.signOut')}
          </button>
        </Form>
      </aside>
      <main id="main" className="min-w-0 flex-1">
        <Outlet />
      </main>
    </div>
  );
}

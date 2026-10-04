import type { AccountOverview } from '@aethirax/contracts';
import { Activity, AppWindow, CircleAlert, CircleCheck, MonitorSmartphone, User } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { data, Link, redirect, useRouteLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/index';
import { Alert } from '../../components/ui/alert';
import { useFormatter } from '../../lib/format';
import { portalMutate } from '../../lib/portal.server';
import type { loader as layoutLoader } from './layout';
import { PortalPage, Section } from '../../components/portal-page';

export const meta: Route.MetaFunction = () => [{ title: 'Your account' }];

/** Sign out (the layout's form posts here). */
export async function action(args: Route.ActionArgs) {
  const parsed = z.object({ csrf_token: z.string(), intent: z.literal('sign-out') }).safeParse(Object.fromEntries(await args.request.formData()));
  if (!parsed.success) return data({}, { status: 400 });
  const result = await portalMutate(args, 'POST', '/sign-out', { csrf_token: parsed.data.csrf_token });
  if (!result.ok) return result.response;
  throw redirect('/logged-out', { status: 303, headers: result.headers });
}

function StatusRow({ ok, label, value, to, action }: { ok: boolean; label: string; value: string; to: string; action: string }) {
  const Icon = ok ? CircleCheck : CircleAlert;
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-3 first:pt-0 last:pb-0">
      <div className="flex min-w-0 items-center gap-3">
        <Icon aria-hidden="true" className={ok ? 'size-5 shrink-0 text-success' : 'size-5 shrink-0 text-ink-muted'} />
        <div className="min-w-0 text-sm">
          <p className="font-medium text-ink">{label}</p>
          <p className="text-ink-muted">{value}</p>
        </div>
      </div>
      <Link className="link text-sm" to={to}>{action}</Link>
    </li>
  );
}

const SHORTCUTS = [
  { to: '/account/profile', key: 'profile', icon: User },
  { to: '/account/sessions', key: 'sessions', icon: MonitorSmartphone },
  { to: '/account/apps', key: 'apps', icon: AppWindow },
  { to: '/account/activity', key: 'activity', icon: Activity },
] as const;

export default function AccountIndex() {
  const { t } = useTranslation();
  const format = useFormatter();
  const layout = useRouteLoaderData<typeof layoutLoader>('routes/account/layout');
  const overview = layout?.overview as AccountOverview | undefined;
  if (!overview) return null;
  const s = overview.security;
  const secondFactor = s.totp_enabled || s.passkeys > 0;
  return (
    <PortalPage title={t('account.overview.title', { name: overview.profile.first_name })} description={t('account.overview.memberSince', { date: format.date(overview.profile.created_at) })}>
      {overview.recovery_pending ? <Alert tone="error" title={t('account.overview.recoveryPendingTitle')}>{t('account.overview.recoveryPending')}</Alert> : null}
      {!secondFactor ? <Alert tone="info" title={t('account.overview.addFactorTitle')}>{t('account.overview.addFactor')}</Alert> : null}
      <Section title={t('account.overview.securityTitle')} description={t('account.overview.securityHelp')}>
        <ul className="divide-y divide-line">
          <StatusRow ok={s.password_set} label={t('account.overview.password')} value={s.password_set ? t('common.set') : t('common.notSet')} to="/account/security#password" action={s.password_set ? t('account.overview.change') : t('account.overview.setUp')} />
          <StatusRow ok={s.passkeys > 0} label={t('account.overview.passkeys')} value={t('account.overview.passkeyCount', { count: s.passkeys })} to="/account/security#passkeys" action={s.passkeys > 0 ? t('account.overview.manage') : t('account.overview.add')} />
          <StatusRow ok={s.totp_enabled} label={t('account.overview.totp')} value={s.totp_enabled ? t('common.on') : t('common.off')} to="/account/security#totp" action={s.totp_enabled ? t('account.overview.manage') : t('account.overview.setUp')} />
          <StatusRow ok={s.recovery_email_set} label={t('account.overview.recoveryEmail')} value={s.recovery_email_set ? t('common.set') : t('common.notSet')} to="/account/security#recovery-email" action={s.recovery_email_set ? t('account.overview.manage') : t('account.overview.add')} />
        </ul>
      </Section>
      <nav aria-label={t('account.overview.shortcuts')}>
        <ul className="grid gap-3 sm:grid-cols-2">
          {SHORTCUTS.map(({ to, key, icon: Icon }) => (
            <li key={to}>
              <Link to={to} className="group flex h-full items-start gap-3 rounded-xl border border-line bg-panel p-4 transition-colors hover:border-ink-muted">
                <Icon aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-ink-muted group-hover:text-ink" />
                <span className="space-y-0.5">
                  <span className="block text-sm font-semibold text-ink">{t(`account.nav.${key}`)}</span>
                  <span className="block text-sm text-ink-muted">{t(`account.overview.shortcut.${key}`)}</span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </nav>
    </PortalPage>
  );
}

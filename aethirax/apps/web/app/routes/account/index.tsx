import type { AccountOverview } from '@aethirax/contracts';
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
      <Section title={t('account.overview.securityTitle')}>
        <dl className="grid gap-3 text-sm sm:grid-cols-2">
          <div><dt className="text-ink-muted">{t('account.overview.password')}</dt><dd className="font-medium">{s.password_set ? t('common.set') : t('common.notSet')}</dd></div>
          <div><dt className="text-ink-muted">{t('account.overview.passkeys')}</dt><dd className="font-medium">{s.passkeys}</dd></div>
          <div><dt className="text-ink-muted">{t('account.overview.totp')}</dt><dd className="font-medium">{s.totp_enabled ? t('common.on') : t('common.off')}</dd></div>
          <div><dt className="text-ink-muted">{t('account.overview.recoveryEmail')}</dt><dd className="font-medium">{s.recovery_email_set ? t('common.set') : t('common.notSet')}</dd></div>
        </dl>
        <Link className="link text-sm" to="/account/security">{t('account.overview.manageSecurity')}</Link>
      </Section>
    </PortalPage>
  );
}

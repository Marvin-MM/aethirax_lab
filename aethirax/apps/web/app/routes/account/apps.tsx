import { parseWithZod } from '@conform-to/zod/v4';
import type { AppView } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { AppWindow } from 'lucide-react';
import { data, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/apps';
import { ConfirmAction } from '../../components/confirm-action';
import { PortalPage, Section } from '../../components/portal-page';
import { Alert } from '../../components/ui/alert';
import { ErrorSummary } from '../../components/ui/error-summary';
import { formErrorList } from '../../lib/form-errors';
import { useFormatter } from '../../lib/format';
import type { ActionData } from '../../lib/interaction-types';
import { portalGet, portalMutate } from '../../lib/portal.server';
import { scopeLabelKey } from '../../lib/scopes';

export const meta: Route.MetaFunction = () => [{ title: 'Connected apps' }];

export async function loader(args: Route.LoaderArgs) {
  const { body, headers } = await portalGet<{ csrf_token: string; apps: AppView[] }>(args, '/apps');
  return data(body, { headers });
}

const schema = z.object({ csrf_token: z.string(), client_id: z.string().regex(/^[A-Za-z0-9_.:-]{1,128}$/) });

export async function action(args: Route.ActionArgs) {
  const submission = parseWithZod(await args.request.formData(), { schema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply() }, { status: 400 });
  const r = await portalMutate(args, 'DELETE', `/apps/${encodeURIComponent(submission.value.client_id)}`, { csrf_token: submission.value.csrf_token });
  return r.ok ? data({ notice: 'app_revoked' }, { headers: r.headers }) : r.response;
}

export default function Apps() {
  const { t } = useTranslation();
  const format = useFormatter();
  const { apps, csrf_token } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData & { notice?: string }>();
  const scopeLabel = (scope: string) => {
    const key = scopeLabelKey(scope);
    return key ? t(key) : scope;
  };
  return (
    <PortalPage title={t('account.apps.title')} description={t('account.apps.description')}>
      {actionData?.notice ? <Alert tone="success">{t(`notices.${actionData.notice}`)}</Alert> : null}
      <ErrorSummary errors={formErrorList(t, actionData?.result?.error?.[''] ?? undefined).map((message) => ({ message }))} />
      <Section title={t('account.apps.listTitle')}>
        {apps.length === 0 ? (
          <div className="flex flex-col items-center gap-2 py-6 text-center text-sm text-ink-muted">
            <AppWindow aria-hidden="true" className="size-8" />
            <p>{t('account.apps.none')}</p>
          </div>
        ) : (
          <ul className="divide-y divide-line">
            {apps.map((app) => (
              <li key={app.client_id} className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between">
                <div className="min-w-0 space-y-2 text-sm">
                  <div>
                    <p className="font-medium">{app.name}</p>
                    <p className="text-ink-muted">{t('account.apps.since', { date: format.date(app.first_authorized_at) })} · {t('account.apps.lastUsed', { date: format.date(app.last_used_at) })}</p>
                  </div>
                  <div>
                    <p className="text-ink-muted">{t('account.apps.accessTitle')}</p>
                    <ul className="mt-1 flex flex-wrap gap-1.5">
                      {app.scopes.map((scope) => (
                        <li key={scope} className="rounded-full border border-line px-2 py-0.5 text-xs text-ink" title={scope}>{scopeLabel(scope)}</li>
                      ))}
                    </ul>
                  </div>
                </div>
                <div className="shrink-0">
                  <ConfirmAction
                    csrfToken={csrf_token}
                    fields={{ client_id: app.client_id }}
                    label={t('account.apps.revoke')}
                    accessibleLabel={t('account.apps.revokeNamed', { name: app.name })}
                    message={t('account.apps.confirmRevoke', { name: app.name })}
                    confirmLabel={t('account.apps.revoke')}
                  />
                </div>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </PortalPage>
  );
}

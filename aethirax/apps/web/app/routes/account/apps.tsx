import { parseWithZod } from '@conform-to/zod/v4';
import type { AppView } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/apps';
import { CsrfInput, SubmitButton } from '../../components/form-bits';
import { PortalPage, Section } from '../../components/portal-page';
import { Alert } from '../../components/ui/alert';
import { ErrorSummary } from '../../components/ui/error-summary';
import { formErrorList } from '../../lib/form-errors';
import { useFormatter } from '../../lib/format';
import type { ActionData } from '../../lib/interaction-types';
import { portalGet, portalMutate } from '../../lib/portal.server';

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
  return (
    <PortalPage title={t('account.apps.title')} description={t('account.apps.description')}>
      {actionData?.notice ? <Alert tone="success">{t(`notices.${actionData.notice}`)}</Alert> : null}
      <ErrorSummary errors={formErrorList(t, actionData?.result?.error?.[''] ?? undefined).map((message) => ({ message }))} />
      <Section title={t('account.apps.listTitle')}>
        {apps.length === 0 ? <p className="text-sm text-ink-muted">{t('account.apps.none')}</p> : (
          <ul className="divide-y divide-line">
            {apps.map((app) => (
              <li key={app.client_id} className="flex flex-wrap items-start justify-between gap-3 py-3">
                <div className="space-y-0.5 text-sm">
                  <p className="font-medium">{app.name}</p>
                  <p className="text-ink-muted">{t('account.apps.since', { date: format.date(app.first_authorized_at) })} · {t('account.apps.lastUsed', { date: format.date(app.last_used_at) })}</p>
                  <p className="text-ink-muted">{t('account.apps.access', { scopes: app.scopes.join(', ') })}</p>
                </div>
                <Form method="post">
                  <CsrfInput token={csrf_token} />
                  <input type="hidden" name="client_id" value={app.client_id} />
                  <SubmitButton variant="danger" aria-label={t('account.apps.revokeNamed', { name: app.name })}>{t('account.apps.revoke')}</SubmitButton>
                </Form>
              </li>
            ))}
          </ul>
        )}
      </Section>
    </PortalPage>
  );
}

import { parseWithZod } from '@conform-to/zod/v4';
import type { AccountOverview } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, redirect, useActionData, useRouteLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/delete';
import { CsrfInput, SubmitButton } from '../../components/form-bits';
import { PortalPage, Section } from '../../components/portal-page';
import { Checkbox } from '../../components/ui/checkbox';
import { ErrorSummary } from '../../components/ui/error-summary';
import { formErrorList } from '../../lib/form-errors';
import type { ActionData } from '../../lib/interaction-types';
import { portalMutate } from '../../lib/portal.server';
import type { loader as layoutLoader } from './layout';

export const meta: Route.MetaFunction = () => [{ title: 'Delete account' }];

const schema = z.object({ csrf_token: z.string(), confirm: z.literal('on', { error: 'account.delete.confirmRequired' }) });

export async function action(args: Route.ActionArgs) {
  const submission = parseWithZod(await args.request.formData(), { schema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply() }, { status: 400 });
  const r = await portalMutate(args, 'POST', '/delete', { csrf_token: submission.value.csrf_token }, (e) => submission.reply({ formErrors: e }));
  if (!r.ok) return r.response;
  throw redirect('/logged-out?notice=deletion_scheduled', { status: 303, headers: r.headers });
}

export default function DeleteAccount() {
  const { t } = useTranslation();
  const overview = useRouteLoaderData<typeof layoutLoader>('routes/account/layout')?.overview as AccountOverview | undefined;
  const actionData = useActionData<ActionData>();
  if (!overview) return null;
  const errors = [...formErrorList(t, actionData?.result?.error?.[''] ?? undefined), ...formErrorList(t, actionData?.result?.error?.['confirm'] ?? undefined)];
  return (
    <PortalPage title={t('account.delete.title')}>
      <ErrorSummary errors={errors.map((message) => ({ message, fieldId: 'confirm' }))} />
      <Section title={t('account.delete.whatHappens')}>
        <ul className="list-disc space-y-1 pl-5 text-sm">
          <li>{t('account.delete.point1')}</li>
          <li>{t('account.delete.point2')}</li>
          <li>{t('account.delete.point3')}</li>
        </ul>
        <Form method="post" className="space-y-4">
          <CsrfInput token={overview.csrf_token} />
          <Checkbox id="confirm" name="confirm" required label={t('account.delete.confirm')} />
          <SubmitButton variant="danger" pendingLabel={t('common.working')}>{t('account.delete.submit')}</SubmitButton>
        </Form>
      </Section>
    </PortalPage>
  );
}

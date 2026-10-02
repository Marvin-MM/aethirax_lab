import { csrfOnlySchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/restore-account';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { ErrorSummary } from '../components/ui/error-summary';
import { formErrorList } from '../lib/form-errors';
import { loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useFormatter } from '../lib/format';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Restore your account' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_restore_account']);
}

export async function action(args: Route.ActionArgs) {
  return submitStep(args, { schema: csrfOnlySchema, formData: await args.request.formData(), path: '/restore' });
}

export default function RestoreAccount() {
  const { t } = useTranslation();
  const format = useFormatter();
  const { step, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  return (
    <AuthLayout title={t('restore.title')} description={t('restore.description', { date: format.date(step.hard_delete_after) })}>
      <ErrorSummary errors={formErrorList(t, actionData?.result?.error?.[''] ?? undefined).map((message) => ({ message }))} />
      <Form method="post" className="space-y-4">
        <CsrfInput token={csrfToken} />
        <SubmitButton block pendingLabel={t('common.working')}>{t('restore.submit')}</SubmitButton>
      </Form>
      <p className="text-sm text-ink-muted">{t('restore.leave')}</p>
    </AuthLayout>
  );
}

import { getFormProps } from '@conform-to/react';
import { csrfOnlySchema, verifyCodeSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/verify-email';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CodeField, CsrfInput, SubmitButton } from '../components/form-bits';
import { Alert } from '../components/ui/alert';
import { ErrorSummary } from '../components/ui/error-summary';
import { formErrorList } from '../lib/form-errors';
import { loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Check your e-mail' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_verify_email']);
}

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  if (formData.get('intent') === 'resend') {
    return submitStep(args, { schema: csrfOnlySchema, formData, path: '/verify-email/resend', notice: 'code_sent' });
  }
  return submitStep(args, { schema: verifyCodeSchema, formData, path: '/verify-email' });
}

export default function VerifyEmail() {
  const { t } = useTranslation();
  const { step, csrfToken, notice } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(verifyCodeSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  return (
    <AuthLayout title={t('verifyEmail.title')} description={t('verifyEmail.description', { email: step.masked_email })}>
      {notice === 'code_sent' ? <Alert tone="success">{t('notices.code_sent')}</Alert> : null}
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        <CodeField id={fields.code.id} name={fields.code.name} label={t('fields.code')} errors={formErrorList(t, fields.code.errors)} autoFocus />
        <SubmitButton block intent="verify" pendingLabel={t('common.working')}>{t('verifyEmail.submit')}</SubmitButton>
      </Form>
      <Form method="post">
        <CsrfInput token={csrfToken} />
        <SubmitButton variant="ghost" intent="resend">{t('verifyEmail.resend')}</SubmitButton>
      </Form>
    </AuthLayout>
  );
}

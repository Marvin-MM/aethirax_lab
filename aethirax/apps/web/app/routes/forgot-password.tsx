import { getFormProps, getInputProps } from '@conform-to/react';
import { passwordResetRequestSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, Link, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/forgot-password';
import { AuthLayout } from '../components/auth-layout';
import { SubmitButton } from '../components/form-bits';
import { Turnstile } from '../components/turnstile';
import { Alert } from '../components/ui/alert';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { config } from '../lib/config.server';
import { formErrorList } from '../lib/form-errors';
import { interactionIdFrom, submitStandalone, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';
import { ResetForm } from './reset-password';

export const meta: Route.MetaFunction = () => [{ title: 'Reset your password' }];

export function loader({ request }: Route.LoaderArgs) {
  return { interactionId: interactionIdFrom(request), turnstileSiteKey: config().TURNSTILE_SITE_KEY ?? null };
}

export async function action(args: Route.ActionArgs) {
  const result = await submitStandalone(args, { schema: passwordResetRequestSchema, formData: await args.request.formData(), path: '/password-reset/request' });
  if (!result.ok) return result.response;
  // The answer is the same whether or not the address has an account.
  return data<ActionData & { sentTo?: string }>({ sentTo: result.value.email });
}

export default function ForgotPassword() {
  const { t } = useTranslation();
  const { interactionId, turnstileSiteKey } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData & { sentTo?: string }>();
  const [form, fields] = useStepForm(passwordResetRequestSchema, actionData?.result);
  const back = interactionId ? `/login?interaction=${encodeURIComponent(interactionId)}` : '/login';

  if (actionData?.sentTo) {
    return (
      <AuthLayout title={t('reset.title')}>
        <Alert tone="success">{t('reset.sent')}</Alert>
        <ResetForm email={actionData.sentTo} />
        <div className="flex flex-wrap justify-between gap-x-6 gap-y-2 border-t border-line pt-4 text-sm">
          <Link className="link" to={back}>{t('common.backToSignIn')}</Link>
          <a className="link" href={`/forgot-password${interactionId ? `?interaction=${encodeURIComponent(interactionId)}` : ''}`}>{t('reset.differentAddress')}</a>
        </div>
      </AuthLayout>
    );
  }
  return (
    <AuthLayout title={t('forgot.title')} description={t('forgot.description')}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <Field {...getInputProps(fields.email, { type: 'email' })} label={t('fields.email')} autoComplete="username" required errors={formErrorList(t, fields.email.errors)} />
        {actionData?.challenge ? <Turnstile siteKey={turnstileSiteKey} /> : null}
        <SubmitButton block pendingLabel={t('common.working')}>{t('forgot.submit')}</SubmitButton>
      </Form>
      <p className="border-t border-line pt-4 text-sm">
        <Link className="link" to={back}>{t('common.backToSignIn')}</Link>
      </p>
    </AuthLayout>
  );
}

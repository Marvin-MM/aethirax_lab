import { getFormProps, getInputProps } from '@conform-to/react';
import { csrfOnlySchema, passwordLoginSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/link-account';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { PasskeyAssertion } from '../components/passkey';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { PasswordField } from '../components/ui/password-field';
import { formErrorList } from '../lib/form-errors';
import { jsonField, loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Link your account' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_link_account']);
}

const passkeySchema = z.object({ csrf_token: z.string(), passkey_response: z.string().min(2).max(20_000) });

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  if (formData.get('intent') === 'cancel') return submitStep(args, { schema: csrfOnlySchema, formData, path: '/link/cancel' });
  if (formData.has('passkey_response')) {
    return submitStep(args, {
      schema: passkeySchema,
      formData,
      path: '/login/passkey',
      body: (v) => ({ csrf_token: v.csrf_token, remember_me: false, response: jsonField(v.passkey_response) }),
    });
  }
  return submitStep(args, { schema: passwordLoginSchema, formData, path: '/login/password' });
}

const PROVIDER_LABELS: Record<string, string> = { google: 'Google', github: 'GitHub' };

export default function LinkAccount() {
  const { t } = useTranslation();
  const { step, interactionId, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(passwordLoginSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  const provider = PROVIDER_LABELS[step.provider] ?? step.provider;
  return (
    <AuthLayout title={t('linkAccount.title', { provider })} description={t('linkAccount.description', { provider, email: step.masked_email })}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        <Field {...getInputProps(fields.email, { type: 'email' })} label={t('fields.email')} autoComplete="username" required errors={formErrorList(t, fields.email.errors)} />
        <PasswordField {...getInputProps(fields.password, { type: 'password' })} label={t('fields.password')} autoComplete="current-password" required errors={formErrorList(t, fields.password.errors)} />
        <SubmitButton block intent="password" pendingLabel={t('common.working')}>{t('linkAccount.submit')}</SubmitButton>
      </Form>
      <PasskeyAssertion optionsUrl={`/interaction/passkey-options?interaction=${encodeURIComponent(interactionId)}`} csrfToken={csrfToken} label={t('linkAccount.passkey')} />
      <Form method="post">
        <CsrfInput token={csrfToken} />
        <SubmitButton variant="ghost" intent="cancel">{t('linkAccount.cancel')}</SubmitButton>
      </Form>
    </AuthLayout>
  );
}

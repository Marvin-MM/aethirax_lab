import { getFormProps, getInputProps } from '@conform-to/react';
import { parseWithZod } from '@conform-to/zod/v4';
import { passwordStepUpSchema, type SecurityView } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, redirect, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/step-up';
import { AuthLayout } from '../components/auth-layout';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { PasskeyAssertion } from '../components/passkey';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { PasswordField } from '../components/ui/password-field';
import { config } from '../lib/config.server';
import { formErrorList } from '../lib/form-errors';
import { jsonField, type ActionData } from '../lib/interaction.server';
import { portalGet, portalMutate } from '../lib/portal.server';
import { safeReturnTo } from '../lib/steps';
import { useStepForm } from '../lib/use-step-form';

export const meta: Route.MetaFunction = () => [{ title: 'Confirm it’s you' }];

function target(request: Request): string {
  return safeReturnTo(new URL(request.url).searchParams.get('return_to'), config().publicOrigin) ?? '/account/security';
}

export async function loader(args: Route.LoaderArgs) {
  const { body, headers } = await portalGet<SecurityView>(args, '/security');
  return data({ csrfToken: body.csrf_token, stepUp: body.step_up, returnTo: target(args.request) }, { headers });
}

const passkeySchema = z.object({ csrf_token: z.string(), passkey_response: z.string().min(2).max(20_000) });

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  const passkey = formData.has('passkey_response');
  const submission = passkey ? parseWithZod(formData, { schema: passkeySchema }) : parseWithZod(formData, { schema: passwordStepUpSchema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply({ hideFields: ['password'] }) }, { status: 400 });
  const value = submission.value as Record<string, unknown>;
  const result = passkey
    ? await portalMutate(args, 'POST', '/step-up/passkey', { csrf_token: value['csrf_token'], response: jsonField(String(value['passkey_response'])) }, (e) => submission.reply({ formErrors: e }))
    : await portalMutate(args, 'POST', '/step-up', value, (e) => submission.reply({ formErrors: e, hideFields: ['password'] }));
  if (!result.ok) return result.response;
  throw redirect(target(args.request), { status: 303, headers: result.headers });
}

export default function StepUp() {
  const { t } = useTranslation();
  const { csrfToken, stepUp, returnTo } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(passwordStepUpSchema, actionData?.result);
  return (
    <AuthLayout title={t('stepUp.title')} description={t('stepUp.description')}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      {stepUp.methods.includes('passkey') ? (
        <PasskeyAssertion optionsUrl={`/step-up/passkey-options?return_to=${encodeURIComponent(returnTo)}`} csrfToken={csrfToken} label={t('stepUp.passkey')} variant="primary" />
      ) : null}
      {stepUp.methods.includes('password') ? (
        <Form method="post" {...getFormProps(form)} className="space-y-4">
          <CsrfInput token={csrfToken} />
          <input type="text" name="username" autoComplete="username" hidden readOnly />
          <PasswordField {...getInputProps(fields.password, { type: 'password' })} label={t('fields.password')} autoComplete="current-password" required errors={formErrorList(t, fields.password.errors)} />
          {stepUp.password_requires_code ? (
            <Field {...getInputProps(fields.code, { type: 'text' })} label={t('stepUp.code')} description={t('stepUp.codeHelp')} inputMode="numeric" autoComplete="one-time-code" errors={formErrorList(t, fields.code.errors)} />
          ) : null}
          <SubmitButton block pendingLabel={t('common.working')}>{t('stepUp.submit')}</SubmitButton>
        </Form>
      ) : null}
    </AuthLayout>
  );
}

import { getFormProps } from '@conform-to/react';
import { mfaSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, Link, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/mfa';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CodeField, CsrfInput, SubmitButton } from '../components/form-bits';
import { PasskeyAssertion } from '../components/passkey';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { formErrorList } from '../lib/form-errors';
import { jsonField, loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Two-step verification' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_mfa']);
}

const passkeySchema = z.object({ csrf_token: z.string(), passkey_response: z.string().min(2).max(20_000) });

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  if (formData.has('passkey_response')) {
    return submitStep(args, {
      schema: passkeySchema,
      formData,
      path: '/mfa/passkey',
      body: (v) => ({ csrf_token: v.csrf_token, response: jsonField(v.passkey_response) }),
    });
  }
  return submitStep(args, { schema: mfaSchema, formData, path: '/mfa' });
}

export default function Mfa() {
  const { t } = useTranslation();
  const { step, interactionId, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [totpForm, totpFields] = useStepForm(mfaSchema, actionData?.result, 'totp');
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  const qs = `?interaction=${encodeURIComponent(interactionId)}`;
  return (
    <AuthLayout title={t('mfa.title')} description={t('mfa.description')}>
      <ErrorSummary errors={formErrorList(t, totpForm.errors).map((message) => ({ message }))} />
      {step.methods.includes('passkey') ? (
        <PasskeyAssertion optionsUrl={`/interaction/passkey-options${qs}`} csrfToken={csrfToken} label={t('mfa.passkey')} variant="primary" />
      ) : null}
      {step.methods.includes('totp') ? (
        <Form method="post" {...getFormProps(totpForm)} className="space-y-4">
          <CsrfInput token={csrfToken} />
          <input type="hidden" name="method" value="totp" />
          <CodeField id={totpFields.code.id} name={totpFields.code.name} label={t('mfa.totpLabel')} description={t('mfa.totpHelp')} errors={formErrorList(t, totpFields.code.errors)} autoFocus={!step.methods.includes('passkey')} />
          <SubmitButton block pendingLabel={t('common.working')}>{t('mfa.submit')}</SubmitButton>
        </Form>
      ) : null}
      {step.methods.includes('recovery_code') ? (
        <details className="rounded-md border border-line p-3">
          <summary className="cursor-pointer text-sm font-medium">{t('mfa.useRecoveryCode')}</summary>
          <Form method="post" className="mt-3 space-y-3">
            <CsrfInput token={csrfToken} />
            <input type="hidden" name="method" value="recovery_code" />
            <Field id="recovery-code" name="code" label={t('mfa.recoveryCodeLabel')} autoComplete="off" spellCheck={false} required />
            <SubmitButton variant="secondary" block>{t('mfa.submitRecovery')}</SubmitButton>
          </Form>
        </details>
      ) : null}
      <p className="text-sm">
        <Link className="link" to="/recover">{t('mfa.lostAccess')}</Link>
      </p>
    </AuthLayout>
  );
}

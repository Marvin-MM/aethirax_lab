import { getFormProps, getInputProps } from '@conform-to/react';
import { passwordResetConfirmSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, Link, redirect, useActionData } from 'react-router';
import type { Route } from './+types/reset-password';
import { AuthLayout } from '../components/auth-layout';
import { CodeField, SubmitButton } from '../components/form-bits';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { PasswordField } from '../components/ui/password-field';
import { formErrorList } from '../lib/form-errors';
import { submitStandalone, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export const meta: Route.MetaFunction = () => [{ title: 'Choose a new password' }];

export async function action(args: Route.ActionArgs) {
  const result = await submitStandalone(args, { schema: passwordResetConfirmSchema, formData: await args.request.formData(), path: '/password-reset/confirm' });
  if (!result.ok) return result.response;
  throw redirect('/login?notice=password_reset', { status: 303 });
}

/** Code + new password; also shown by /forgot-password right after the code was sent. */
export function ResetForm({ email }: { email?: string }) {
  const { t } = useTranslation();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(passwordResetConfirmSchema, actionData?.result, 'reset');
  return (
    <>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" action="/reset-password" {...getFormProps(form)} className="space-y-4">
        {email ? (
          <>
            <input type="hidden" name={fields.email.name} value={email} />
            <input type="text" name="username" autoComplete="username" value={email} hidden readOnly />
          </>
        ) : (
          <Field {...getInputProps(fields.email, { type: 'email' })} label={t('fields.email')} autoComplete="username" required errors={formErrorList(t, fields.email.errors)} />
        )}
        <CodeField id={fields.code.id} name={fields.code.name} label={t('fields.code')} description={t('reset.codeHelp')} errors={formErrorList(t, fields.code.errors)} />
        <PasswordField {...getInputProps(fields.new_password, { type: 'password' })} label={t('fields.newPassword')} description={t('signup.passwordHelp')} autoComplete="new-password" required errors={formErrorList(t, fields.new_password.errors)} />
        <SubmitButton block pendingLabel={t('common.working')}>{t('reset.submit')}</SubmitButton>
      </Form>
    </>
  );
}

export default function ResetPassword() {
  const { t } = useTranslation();
  return (
    <AuthLayout title={t('reset.title')} description={t('reset.description')}>
      <ResetForm />
      <p className="text-sm">
        <Link className="link" to="/forgot-password">{t('reset.needCode')}</Link>
      </p>
    </AuthLayout>
  );
}

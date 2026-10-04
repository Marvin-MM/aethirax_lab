import { getFormProps, getInputProps } from '@conform-to/react';
import { newPasswordSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/new-password';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { ErrorSummary } from '../components/ui/error-summary';
import { PasswordField } from '../components/ui/password-field';
import { formErrorList } from '../lib/form-errors';
import { loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Choose a new password' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_password_change']);
}

export async function action(args: Route.ActionArgs) {
  return submitStep(args, { schema: newPasswordSchema, formData: await args.request.formData(), path: '/password' });
}

export default function NewPassword() {
  const { t } = useTranslation();
  const { step, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(newPasswordSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  return (
    <AuthLayout title={t('newPassword.title')} description={t(`newPassword.reason.${step.reason}`)}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        <input type="text" name="username" autoComplete="username" hidden readOnly />
        <PasswordField {...getInputProps(fields.new_password, { type: 'password' })} label={t('fields.newPassword')} description={t('signup.passwordHelp')} autoComplete="new-password" required errors={formErrorList(t, fields.new_password.errors)} />
        <SubmitButton block pendingLabel={t('common.working')}>{t('newPassword.submit')}</SubmitButton>
      </Form>
    </AuthLayout>
  );
}

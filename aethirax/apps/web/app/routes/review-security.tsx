import { getFormProps } from '@conform-to/react';
import { factorReviewSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/review-security';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { Checkbox } from '../components/ui/checkbox';
import { ErrorSummary } from '../components/ui/error-summary';
import { formErrorList } from '../lib/form-errors';
import { loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Review your sign-in methods' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_factor_review']);
}

export async function action(args: Route.ActionArgs) {
  return submitStep(args, { schema: factorReviewSchema, formData: await args.request.formData(), path: '/factors/review' });
}

export default function ReviewSecurity() {
  const { t } = useTranslation();
  const { step, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(factorReviewSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  const nothing = step.passkeys.length === 0 && !step.totp;
  return (
    <AuthLayout title={t('reviewSecurity.title')} description={t('reviewSecurity.description')}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        {nothing ? <p className="text-sm text-ink-muted">{t('reviewSecurity.none')}</p> : (
          <fieldset className="space-y-3">
            <legend className="text-sm font-medium">{t('reviewSecurity.legend')}</legend>
            {step.passkeys.map((p) => (
              <Checkbox key={p.id} id={`pk-${p.id}`} name={fields.remove_passkey_ids.name} value={p.id} label={t('reviewSecurity.removePasskey', { name: p.device_name })} />
            ))}
            {step.totp ? <Checkbox id="remove-totp" name={fields.remove_totp.name} label={t('reviewSecurity.removeTotp')} /> : null}
          </fieldset>
        )}
        <SubmitButton block pendingLabel={t('common.working')}>{t('reviewSecurity.submit')}</SubmitButton>
      </Form>
    </AuthLayout>
  );
}

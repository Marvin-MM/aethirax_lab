import { getFormProps, getInputProps } from '@conform-to/react';
import { signupSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, Link, redirect, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/signup';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { Divider, SocialButtons } from '../components/social-buttons';
import { Turnstile } from '../components/turnstile';
import { Checkbox } from '../components/ui/checkbox';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { PasswordField } from '../components/ui/password-field';
import { ApiError } from '../lib/api.server';
import { formErrorList } from '../lib/form-errors';
import { interactionIdFrom, loadStep, startSocial, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Create your account' }];

export async function loader(args: Route.LoaderArgs) {
  const id = interactionIdFrom(args.request);
  if (!id) throw redirect('/login');
  try {
    return await loadStep(args, ['show_signup'], { path: '/signup' });
  } catch (err) {
    // Someone already signed in during this interaction: continue it instead.
    if (err instanceof ApiError && (err.code === 'INTERACTION_STEP_INVALID' || err.code === 'FEATURE_DISABLED')) {
      throw redirect(`/login?interaction=${encodeURIComponent(id)}${err.code === 'FEATURE_DISABLED' ? '&error=FEATURE_DISABLED' : ''}`);
    }
    throw err;
  }
}

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  if (formData.get('intent') === 'social') return startSocial(args, formData);
  return submitStep(args, { schema: signupSchema, formData, path: '/signup' });
}

export default function Signup() {
  const { t } = useTranslation();
  const { step, interactionId, csrfToken, turnstileSiteKey } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData & { socialError?: string }>();
  const [form, fields] = useStepForm(signupSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  const errors = [...formErrorList(t, form.errors), ...(actionData?.socialError ? [t(actionData.socialError)] : [])];

  return (
    <AuthLayout title={t('signup.title')}>
      <ErrorSummary errors={errors.map((message) => ({ message }))} />
      {step.social.length > 0 ? (
        <>
          <SocialButtons providers={step.social} csrfToken={csrfToken} />
          <Divider label={t('signup.orWithEmail')} />
        </>
      ) : null}
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        <div className="grid gap-4 sm:grid-cols-2">
          <Field {...getInputProps(fields.first_name, { type: 'text' })} label={t('fields.firstName')} autoComplete="given-name" required errors={formErrorList(t, fields.first_name.errors)} />
          <Field {...getInputProps(fields.last_name, { type: 'text' })} label={t('fields.lastName')} autoComplete="family-name" required errors={formErrorList(t, fields.last_name.errors)} />
        </div>
        <Field {...getInputProps(fields.email, { type: 'email' })} label={t('fields.email')} autoComplete="email" required errors={formErrorList(t, fields.email.errors)} />
        <PasswordField
          {...getInputProps(fields.password, { type: 'password' })}
          label={t('fields.password')}
          description={t('signup.passwordHelp')}
          autoComplete="new-password"
          required
          errors={formErrorList(t, fields.password.errors)}
        />
        {step.documents.length > 0 ? (
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium text-ink">{t('signup.legalLegend')}</legend>
          {step.documents.map((doc) => (
            <Checkbox
              key={doc.id}
              id={`doc-${doc.id}`}
              name={fields.accepted_document_ids.name}
              value={doc.id}
              required
              label={
                <>
                  {t('signup.accept')}{' '}
                  <a className="link" href={doc.content_url} target="_blank" rel="noreferrer">
                    {t(`legal.${doc.type}`)} ({doc.version})
                  </a>
                </>
              }
            />
          ))}
          {fields.accepted_document_ids.errors ? <p className="text-sm font-medium text-danger">{formErrorList(t, fields.accepted_document_ids.errors).join(' ')}</p> : null}
        </fieldset>
        ) : null}
        <Checkbox id="remember_me" name="remember_me" label={t('login.rememberMe')} />
        {step.turnstile_required || actionData?.challenge ? <Turnstile siteKey={turnstileSiteKey} /> : null}
        <SubmitButton block pendingLabel={t('common.working')}>{t('signup.submit')}</SubmitButton>
      </Form>
      <p className="border-t border-line pt-4 text-sm">
        {t('signup.haveAccount')} <Link className="link" to={`/login?interaction=${encodeURIComponent(interactionId)}`}>{t('signup.signIn')}</Link>
      </p>
    </AuthLayout>
  );
}

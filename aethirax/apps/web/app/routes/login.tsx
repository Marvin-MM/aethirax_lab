import { getFormProps, getInputProps } from '@conform-to/react';
import { passwordLoginSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, Link, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/login';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { PasskeyAssertion } from '../components/passkey';
import { Turnstile } from '../components/turnstile';
import { Alert } from '../components/ui/alert';
import { Divider, SocialButtons } from '../components/social-buttons';
import { Checkbox } from '../components/ui/checkbox';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { PasswordField } from '../components/ui/password-field';
import { errorMessageKey } from '../lib/errors';
import { formErrorList } from '../lib/form-errors';
import { interactionIdFrom, jsonField, loadStep, startSocial, startStandaloneSignIn, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Sign in' }];

export async function loader(args: Route.LoaderArgs) {
  if (!interactionIdFrom(args.request)) return startStandaloneSignIn(args);
  return loadStep(args, ['show_login']);
}

const passkeySchema = z.object({ csrf_token: z.string(), passkey_response: z.string().min(2).max(20_000), remember_me: z.boolean().default(false) });

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  const intent = formData.get('intent');
  if (formData.has('passkey_response')) {
    return submitStep(args, {
      schema: passkeySchema,
      formData,
      path: '/login/passkey',
      body: (v) => ({ csrf_token: v.csrf_token, remember_me: v.remember_me, response: jsonField(v.passkey_response) }),
    });
  }
  if (intent === 'social') return startSocial(args, formData);
  return submitStep(args, { schema: passwordLoginSchema, formData, path: '/login/password' });
}

export default function Login() {
  const { t } = useTranslation();
  const { step, interactionId, csrfToken, error, notice, turnstileSiteKey } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData & { socialError?: string }>();
  const [form, fields] = useStepForm(passwordLoginSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;

  const qs = `?interaction=${encodeURIComponent(interactionId)}`;
  const challenge = step.turnstile_required || actionData?.challenge;
  const summary = [
    ...formErrorList(t, form.errors).map((message) => ({ message })),
    ...(error ? [{ message: t(errorMessageKey(error)) }] : []),
    ...(actionData?.socialError ? [{ message: t(actionData.socialError) }] : []),
  ];

  return (
    <AuthLayout title={t('login.title')}>
      {notice && t(`notices.${notice}`, { defaultValue: '' }) ? <Alert tone="success">{t(`notices.${notice}`)}</Alert> : null}
      <ErrorSummary errors={summary} />

      {step.methods.password ? (
        <Form method="post" {...getFormProps(form)} className="space-y-4">
          <CsrfInput token={csrfToken} />
          <Field
            {...getInputProps(fields.email, { type: 'email' })}
            label={t('fields.email')}
            autoComplete="username webauthn"
            defaultValue={fields.email.initialValue ?? step.login_hint ?? undefined}
            required
            errors={formErrorList(t, fields.email.errors)}
          />
          <PasswordField
            {...getInputProps(fields.password, { type: 'password' })}
            label={t('fields.password')}
            autoComplete="current-password"
            required
            errors={formErrorList(t, fields.password.errors)}
          />
          <div className="flex items-center justify-between gap-4">
            <Checkbox id="remember_me" name="remember_me" label={t('login.rememberMe')} />
            <Link className="link text-sm" to={`/forgot-password${qs}`}>{t('login.forgotPassword')}</Link>
          </div>
          {challenge ? <Turnstile siteKey={turnstileSiteKey} /> : null}
          <SubmitButton block intent="password" pendingLabel={t('common.working')}>{t('login.submit')}</SubmitButton>
        </Form>
      ) : (
        <Alert tone="info">{t('login.passwordUnavailable')}</Alert>
      )}

      {step.methods.passkey || step.methods.social.length > 0 ? (
        <div className="space-y-4">
          {step.methods.password ? <Divider label={t('login.orContinueWith')} /> : null}
          {step.methods.passkey ? (
            <PasskeyAssertion
              optionsUrl={`/interaction/passkey-options${qs}`}
              csrfToken={csrfToken}
              label={t('login.passkey')}
              autofill
            />
          ) : null}
          <SocialButtons providers={step.methods.social} csrfToken={csrfToken} />
        </div>
      ) : null}

      <div className="space-y-2 border-t border-line pt-4 text-sm">
        {step.signup_allowed ? (
          <p>
            {t('login.noAccount')} <Link className="link" to={`/signup${qs}`}>{t('login.createAccount')}</Link>
          </p>
        ) : null}
        <p>
          <Link className="link" to="/recover">{t('login.lostAccess')}</Link>
        </p>
      </div>
    </AuthLayout>
  );
}

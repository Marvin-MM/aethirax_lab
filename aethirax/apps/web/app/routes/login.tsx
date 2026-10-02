import { getFormProps, getInputProps } from '@conform-to/react';
import { passwordLoginSchema, SOCIAL_PROVIDERS, type SocialStartResponse } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, Link, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/login';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { PasskeyAssertion } from '../components/passkey';
import { Turnstile } from '../components/turnstile';
import { Alert } from '../components/ui/alert';
import { Button } from '../components/ui/button';
import { Checkbox } from '../components/ui/checkbox';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { api, ApiError, withCookies } from '../lib/api.server';
import { errorMessageKey } from '../lib/errors';
import { formErrorList } from '../lib/form-errors';
import { interactionIdFrom, jsonField, leave, loadStep, startStandaloneSignIn, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Sign in' }];

export async function loader(args: Route.LoaderArgs) {
  if (!interactionIdFrom(args.request)) return startStandaloneSignIn(args);
  return loadStep(args, ['show_login']);
}

const passkeySchema = z.object({ csrf_token: z.string(), passkey_response: z.string().min(2).max(20_000), remember_me: z.boolean().default(false) });
const socialSchema = z.object({ csrf_token: z.string(), provider: z.enum(SOCIAL_PROVIDERS) });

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
  if (intent === 'social') {
    const parsed = socialSchema.safeParse(Object.fromEntries(formData));
    const id = interactionIdFrom(args.request);
    if (!parsed.success || !id) return data<ActionData>({}, { status: 400 });
    try {
      const res = await api(args.request, args.context).post<SocialStartResponse>(`/interactions/${id}/social/${parsed.data.provider}`, { csrf_token: parsed.data.csrf_token });
      return leave(args.context, res.body.redirect_to, withCookies(res.setCookies));
    } catch (err) {
      if (!(err instanceof ApiError)) throw err;
      return data({ socialError: errorMessageKey(err.code) }, { status: 400 });
    }
  }
  return submitStep(args, { schema: passwordLoginSchema, formData, path: '/login/password' });
}

const PROVIDER_LABELS: Record<string, string> = { google: 'Google', github: 'GitHub' };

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
          <Field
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

      {step.methods.passkey ? (
        <PasskeyAssertion
          optionsUrl={`/interaction/passkey-options${qs}`}
          csrfToken={csrfToken}
          label={t('login.passkey')}
          autofill
        />
      ) : null}

      {step.methods.social.length > 0 ? (
        <div className="space-y-2">
          <p className="text-center text-sm text-ink-muted">{t('login.orContinueWith')}</p>
          {step.methods.social.map((provider) => (
            <Form key={provider} method="post">
              <CsrfInput token={csrfToken} />
              <input type="hidden" name="provider" value={provider} />
              <Button type="submit" name="intent" value="social" variant="secondary" block>
                {t('login.social', { provider: PROVIDER_LABELS[provider] ?? provider })}
              </Button>
            </Form>
          ))}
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

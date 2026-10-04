import { getFormProps, getInputProps } from '@conform-to/react';
import { newPasswordSchema, recoveryEmailSchema, verifyCodeSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, Link, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/recover';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CodeField, CsrfInput, SubmitButton } from '../components/form-bits';
import { Turnstile } from '../components/turnstile';
import { Alert } from '../components/ui/alert';
import { ErrorSummary } from '../components/ui/error-summary';
import { Field } from '../components/ui/field';
import { PasswordField } from '../components/ui/password-field';
import { formErrorList } from '../lib/form-errors';
import { useFormatter } from '../lib/format';
import { interactionIdFrom, loadStep, startStandaloneSignIn, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Recover your account' }];

export async function loader(args: Route.LoaderArgs) {
  if (!interactionIdFrom(args.request)) return startStandaloneSignIn(args, 'recovery');
  const loaded = await loadStep(args, ['show_recovery']);
  // Stable per page render: a resubmitted start is recognised (Idempotency-Key).
  return data({ ...loaded.data, idempotencyKey: `recover-${crypto.randomUUID()}` }, loaded.init ?? undefined);
}

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  switch (formData.get('intent')) {
    case 'email': {
      const key = formData.get('idempotency_key');
      return submitStep(args, {
        schema: recoveryEmailSchema,
        formData,
        path: '/recovery/email',
        ...(typeof key === 'string' && /^[A-Za-z0-9_\-:.]{8,128}$/.test(key) && { headers: { 'idempotency-key': key } }),
      });
    }
    case 'verify-primary':
      return submitStep(args, { schema: verifyCodeSchema, formData, path: '/recovery/verify' });
    case 'verify-recovery':
      return submitStep(args, { schema: verifyCodeSchema, formData, path: '/recovery/verify-recovery-email' });
    default:
      return submitStep(args, { schema: newPasswordSchema, formData, path: '/recovery/complete' });
  }
}

/** The main recovery path; `support` replaces the e-mail stages when there is no recovery address. */
const STAGES = ['email', 'verify_primary', 'verify_recovery_email', 'waiting', 'set_password'] as const;

function RecoveryProgress({ stage }: { stage: string }) {
  const { t } = useTranslation();
  const index = STAGES.indexOf(stage as (typeof STAGES)[number]);
  if (index < 0) return null;
  return (
    <div className="space-y-2">
      <p className="text-xs font-medium text-ink-muted">
        {t('recover.progress', { step: index + 1, total: STAGES.length, label: t(`recover.stageLabel.${STAGES[index]}`) })}
      </p>
      <div className="flex gap-1" aria-hidden="true">
        {STAGES.map((s, i) => (
          <span key={s} className={i <= index ? 'h-1.5 flex-1 rounded-full bg-brand' : 'h-1.5 flex-1 rounded-full bg-line'} />
        ))}
      </div>
    </div>
  );
}

export default function Recover() {
  const { t } = useTranslation();
  const format = useFormatter();
  const { step, csrfToken, idempotencyKey, turnstileSiteKey } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [emailForm, emailFields] = useStepForm(recoveryEmailSchema, actionData?.result, 'recover-email');
  const [codeForm, codeFields] = useStepForm(verifyCodeSchema, actionData?.result, 'recover-code');
  const [pwForm, pwFields] = useStepForm(newPasswordSchema, actionData?.result, 'recover-password');
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  const errors = [...formErrorList(t, emailForm.errors), ...formErrorList(t, codeForm.errors), ...formErrorList(t, pwForm.errors)];

  return (
    <AuthLayout title={t('recover.title')} description={t(`recover.stage.${step.stage}`)}>
      <RecoveryProgress stage={step.stage} />
      <ErrorSummary errors={[...new Set(errors)].map((message) => ({ message }))} />
      {step.stage === 'email' ? (
        <>
          <Alert tone="info">{t('recover.warning')}</Alert>
          <Form method="post" {...getFormProps(emailForm)} className="space-y-4">
            <CsrfInput token={csrfToken} />
            <input type="hidden" name="idempotency_key" value={idempotencyKey} />
            <Field {...getInputProps(emailFields.email, { type: 'email' })} label={t('fields.email')} autoComplete="username" required errors={formErrorList(t, emailFields.email.errors)} />
            {actionData?.challenge ? <Turnstile siteKey={turnstileSiteKey} /> : null}
            <SubmitButton block intent="email" pendingLabel={t('common.working')}>{t('recover.start')}</SubmitButton>
          </Form>
        </>
      ) : null}
      {step.stage === 'verify_primary' || step.stage === 'verify_recovery_email' ? (
        <Form method="post" {...getFormProps(codeForm)} className="space-y-4">
          <CsrfInput token={csrfToken} />
          <CodeField
            id={codeFields.code.id}
            name={codeFields.code.name}
            label={t('fields.code')}
            description={t(step.stage === 'verify_primary' ? 'recover.codeSentPrimary' : 'recover.codeSentRecovery', { email: step.stage === 'verify_primary' ? step.masked_email : step.masked_recovery_email })}
            errors={formErrorList(t, codeFields.code.errors)}
            autoFocus
          />
          <SubmitButton block intent={step.stage === 'verify_primary' ? 'verify-primary' : 'verify-recovery'} pendingLabel={t('common.working')}>{t('recover.verify')}</SubmitButton>
        </Form>
      ) : null}
      {step.stage === 'waiting' ? (
        <Alert tone="info" title={t('recover.waitingTitle')}>
          <p>{t('recover.waiting', { date: format.dateTime(step.available_at) })}</p>
          <p>{t('recover.waitingCancel')}</p>
        </Alert>
      ) : null}
      {step.stage === 'support' ? <Alert tone="info">{t('recover.support')}</Alert> : null}
      {step.stage === 'set_password' ? (
        <Form method="post" {...getFormProps(pwForm)} className="space-y-4">
          <CsrfInput token={csrfToken} />
          <input type="text" name="username" autoComplete="username" hidden readOnly />
          <PasswordField {...getInputProps(pwFields.new_password, { type: 'password' })} label={t('fields.newPassword')} description={t('recover.passwordHelp')} autoComplete="new-password" required errors={formErrorList(t, pwFields.new_password.errors)} />
          <SubmitButton block intent="complete" pendingLabel={t('common.working')}>{t('recover.complete')}</SubmitButton>
        </Form>
      ) : null}
      <div className="flex flex-wrap justify-between gap-x-6 gap-y-2 border-t border-line pt-4 text-sm">
        <Link className="link" to="/login">{t('common.backToSignIn')}</Link>
        <Link className="link" to="/recover/cancel">{t('recover.cancelLink')}</Link>
      </div>
    </AuthLayout>
  );
}

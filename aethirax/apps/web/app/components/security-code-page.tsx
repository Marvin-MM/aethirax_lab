/**
 * Shared page for the 12-digit codes printed in security e-mails: "this
 * wasn't me", e-mail change revert and recovery cancellation. No session or
 * interaction: address + code.
 */
import { getFormProps, getInputProps } from '@conform-to/react';
import { securityCodeSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, Link, useActionData } from 'react-router';
import { AuthLayout } from './auth-layout';
import { SubmitButton } from './form-bits';
import { Turnstile } from './turnstile';
import { Alert } from './ui/alert';
import { ErrorSummary } from './ui/error-summary';
import { Field } from './ui/field';
import { formErrorList } from '../lib/form-errors';
import type { ActionData } from '../lib/interaction-types';
import { useStepForm } from '../lib/use-step-form';

export function SecurityCodePage({ kind, turnstileSiteKey }: { kind: 'report' | 'revert' | 'cancel'; turnstileSiteKey: string | null }) {
  const { t } = useTranslation();
  const actionData = useActionData<ActionData & { done?: boolean }>();
  const [form, fields] = useStepForm(securityCodeSchema, actionData?.result);
  if (actionData?.done) {
    return (
      <AuthLayout title={t(`securityCode.${kind}.doneTitle`)}>
        <Alert tone="success">{t(`securityCode.${kind}.done`)}</Alert>
        <p className="text-sm">
          <Link className="link" to="/login">{t('common.backToSignIn')}</Link>
        </p>
      </AuthLayout>
    );
  }
  return (
    <AuthLayout title={t(`securityCode.${kind}.title`)} description={t(`securityCode.${kind}.description`)}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <Field {...getInputProps(fields.email, { type: 'email' })} label={t('fields.email')} autoComplete="email" required errors={formErrorList(t, fields.email.errors)} />
        <Field
          {...getInputProps(fields.code, { type: 'text' })}
          label={t('fields.securityCode')}
          description={t('securityCode.codeHelp')}
          inputMode="numeric"
          autoComplete="off"
          spellCheck={false}
          required
          className="font-mono tracking-widest"
          errors={formErrorList(t, fields.code.errors)}
        />
        {actionData?.challenge ? <Turnstile siteKey={turnstileSiteKey} /> : null}
        <SubmitButton block variant={kind === 'report' ? 'danger' : 'primary'} pendingLabel={t('common.working')}>{t(`securityCode.${kind}.submit`)}</SubmitButton>
      </Form>
      <p className="border-t border-line pt-4 text-sm">
        <Link className="link" to="/login">{t('common.backToSignIn')}</Link>
      </p>
    </AuthLayout>
  );
}

import { getFormProps, getInputProps } from '@conform-to/react';
import { parseWithZod } from '@conform-to/zod/v4';
import {
  codeConfirmSchema,
  csrfRequestSchema,
  passwordChangeSchema,
  recoveryEmailChangeSchema,
  renamePasskeySchema,
  totpActivateSchema,
  type RecoveryCodesResponse,
  type SecurityView,
  type TotpSetupResponse,
} from '@aethirax/contracts';
import { CircleCheck } from 'lucide-react';
import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { data, Form, redirect, useActionData, useLoaderData, useSearchParams } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/security';
import { ConfirmAction } from '../../components/confirm-action';
import { CopyButton, DownloadButton } from '../../components/copy-button';
import { CodeField, CsrfInput, SubmitButton } from '../../components/form-bits';
import { PasskeyRegistration } from '../../components/passkey';
import { PortalPage, Section } from '../../components/portal-page';
import { Alert } from '../../components/ui/alert';
import { buttonClasses } from '../../components/ui/button';
import { ErrorSummary } from '../../components/ui/error-summary';
import { Field } from '../../components/ui/field';
import { PasswordField } from '../../components/ui/password-field';
import { formErrorList } from '../../lib/form-errors';
import { useFormatter } from '../../lib/format';
import { jsonField } from '../../lib/interaction.server';
import type { ActionData } from '../../lib/interaction-types';
import { portalGet, portalMutate } from '../../lib/portal.server';
import { useStepForm } from '../../lib/use-step-form';

export const meta: Route.MetaFunction = () => [{ title: 'Security' }];

export async function loader(args: Route.LoaderArgs) {
  const { body, headers } = await portalGet<SecurityView>(args, '/security');
  return data({ security: body }, { headers });
}

type Intent =
  | 'password'
  | 'passkey-register'
  | 'passkey-rename'
  | 'passkey-remove'
  | 'totp-setup'
  | 'totp-activate'
  | 'totp-remove'
  | 'recovery-codes'
  | 'recovery-email'
  | 'recovery-email-verify'
  | 'recovery-email-remove';

interface SecurityActionData extends ActionData {
  intent?: Intent;
  notice?: string;
  totpSetup?: TotpSetupResponse;
  recoveryCodes?: string[];
}

const idSchema = z.object({ csrf_token: z.string(), id: z.string().uuid() });
const passkeyRegisterSchema = z.object({ csrf_token: z.string(), passkey_response: z.string().min(2).max(20_000), device_name: z.string().trim().max(100).optional() });

export async function action(args: Route.ActionArgs) {
  const formData = await args.request.formData();
  const intent = String(formData.get('intent') ?? '') as Intent;
  const ok = (extra: Omit<SecurityActionData, 'intent'>, headers: Headers) => data<SecurityActionData>({ intent, ...extra }, { headers });
  const invalid = (result: ActionData['result']) => data<SecurityActionData>({ intent, result }, { status: 400 });

  switch (intent) {
    case 'password': {
      const s = parseWithZod(formData, { schema: passwordChangeSchema });
      if (s.status !== 'success') return invalid(s.reply({ hideFields: ['current_password', 'new_password'] }));
      const r = await portalMutate(args, 'POST', '/password', s.value, (e) => s.reply({ formErrors: e, hideFields: ['current_password', 'new_password'] }));
      // The session was rotated: post/redirect/get so the next request carries the new cookie.
      if (r.ok) throw redirect('/account/security?notice=password_changed', { status: 303, headers: r.headers });
      return withIntent(r.response, intent);
    }
    case 'passkey-register': {
      const s = parseWithZod(formData, { schema: passkeyRegisterSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'POST', '/passkeys/registration', { csrf_token: s.value.csrf_token, response: jsonField(s.value.passkey_response), ...(s.value.device_name && { device_name: s.value.device_name }) });
      return r.ok ? ok({ notice: 'passkey_added' }, r.headers) : withIntent(r.response, intent);
    }
    case 'passkey-rename': {
      const s = parseWithZod(formData, { schema: renamePasskeySchema.extend({ id: z.string().uuid() }) });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'PATCH', `/passkeys/${s.value.id}`, { csrf_token: s.value.csrf_token, device_name: s.value.device_name });
      return r.ok ? ok({ notice: 'passkey_renamed' }, r.headers) : withIntent(r.response, intent);
    }
    case 'passkey-remove': {
      const s = parseWithZod(formData, { schema: idSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'DELETE', `/passkeys/${s.value.id}`, { csrf_token: s.value.csrf_token });
      return r.ok ? ok({ notice: 'passkey_removed' }, r.headers) : withIntent(r.response, intent);
    }
    case 'totp-setup': {
      const s = parseWithZod(formData, { schema: csrfRequestSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate<TotpSetupResponse>(args, 'POST', '/totp/setup', s.value);
      return r.ok ? ok({ totpSetup: r.body }, r.headers) : withIntent(r.response, intent);
    }
    case 'totp-activate': {
      const s = parseWithZod(formData, { schema: totpActivateSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate<{ recovery_codes: string[] }>(args, 'POST', '/totp/activate', s.value, (e) => s.reply({ formErrors: e }));
      return r.ok ? ok({ notice: 'totp_enabled', recoveryCodes: r.body.recovery_codes }, r.headers) : withIntent(r.response, intent);
    }
    case 'totp-remove': {
      const s = parseWithZod(formData, { schema: csrfRequestSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'DELETE', '/totp', s.value);
      return r.ok ? ok({ notice: 'totp_removed' }, r.headers) : withIntent(r.response, intent);
    }
    case 'recovery-codes': {
      const s = parseWithZod(formData, { schema: csrfRequestSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate<RecoveryCodesResponse>(args, 'POST', '/recovery-codes', s.value);
      return r.ok ? ok({ recoveryCodes: r.body.recovery_codes }, r.headers) : withIntent(r.response, intent);
    }
    case 'recovery-email': {
      const s = parseWithZod(formData, { schema: recoveryEmailChangeSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'POST', '/recovery-email', s.value, (e) => s.reply({ formErrors: e }));
      return r.ok ? ok({ notice: 'recovery_email_code_sent' }, r.headers) : withIntent(r.response, intent);
    }
    case 'recovery-email-verify': {
      const s = parseWithZod(formData, { schema: codeConfirmSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'POST', '/recovery-email/verify', s.value, (e) => s.reply({ formErrors: e }));
      return r.ok ? ok({ notice: 'recovery_email_verified' }, r.headers) : withIntent(r.response, intent);
    }
    case 'recovery-email-remove': {
      const s = parseWithZod(formData, { schema: csrfRequestSchema });
      if (s.status !== 'success') return invalid(s.reply());
      const r = await portalMutate(args, 'DELETE', '/recovery-email', s.value);
      return r.ok ? ok({ notice: 'recovery_email_removed' }, r.headers) : withIntent(r.response, intent);
    }
    default:
      return data<SecurityActionData>({}, { status: 400 });
  }
}

/** Tags a portal error response with the form it belongs to. */
function withIntent(response: ReturnType<typeof data<ActionData>>, intent: Intent) {
  return data<SecurityActionData>({ ...response.data, intent }, response.init ?? undefined);
}

function qrDataUri(svg: string): string {
  // An <img> data URI, not inline SVG: no HTML is ever injected (Trusted Types).
  return `data:image/svg+xml;base64,${btoa(unescape(encodeURIComponent(svg)))}`;
}

function RecoveryCodes({ codes }: { codes: string[] }) {
  const { t } = useTranslation();
  const ref = useRef<HTMLDivElement>(null);
  // Shown once: bring them into view and focus, wherever the user was on the page.
  useEffect(() => {
    ref.current?.scrollIntoView({ block: 'center' });
    ref.current?.focus({ preventScroll: true });
  }, [codes]);
  const text = `${t('account.security.recoveryCodesFileHeader')}\n\n${codes.join('\n')}\n`;
  return (
    <div ref={ref} tabIndex={-1} className="focus:outline-none">
    <Alert tone="info" title={t('account.security.recoveryCodesNewTitle')}>
      <p>{t('account.security.recoveryCodesOnce')}</p>
      <ul id="new-recovery-codes" className="mt-3 grid grid-cols-1 gap-x-6 gap-y-1 rounded-md border border-line bg-panel p-3 font-mono text-sm min-[360px]:grid-cols-2" aria-label={t('account.security.recoveryCodesTitle')}>
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <div className="mt-3 flex flex-wrap gap-2">
        <CopyButton value={codes.join('\n')} label={t('account.security.copyCodes')} />
        <DownloadButton text={text} filename="aethirax-recovery-codes.txt" label={t('account.security.downloadCodes')} />
      </div>
    </Alert>
    </div>
  );
}

/** Which section a success notice belongs to: feedback appears next to the control that was used. */
const NOTICE_SECTION: Record<string, string> = {
  password_changed: 'password',
  passkey_added: 'passkeys',
  passkey_renamed: 'passkeys',
  passkey_removed: 'passkeys',
  totp_enabled: 'totp',
  totp_removed: 'totp',
  recovery_email_code_sent: 'recovery-email',
  recovery_email_verified: 'recovery-email',
  recovery_email_removed: 'recovery-email',
};

function SectionNotice({ notice, section }: { notice: string | null; section: string }) {
  const { t } = useTranslation();
  return notice && NOTICE_SECTION[notice] === section ? <Alert tone="success">{t(`notices.${notice}`)}</Alert> : null;
}

export default function Security() {
  const { t } = useTranslation();
  const format = useFormatter();
  const { security } = useLoaderData<typeof loader>();
  const actionData = useActionData<SecurityActionData>();
  const [params] = useSearchParams();
  const notice = actionData?.notice ?? (params.get('notice') === 'password_changed' ? 'password_changed' : null);
  const result = (intent: Intent) => (actionData?.intent === intent ? actionData.result : undefined);
  const [pwForm, pwFields] = useStepForm(passwordChangeSchema, result('password'), 'password-form');
  const [totpForm, totpFields] = useStepForm(totpActivateSchema, result('totp-activate'), 'totp-form');
  const [reForm, reFields] = useStepForm(recoveryEmailChangeSchema, result('recovery-email'), 'recovery-email-form');
  const [rvForm, rvFields] = useStepForm(codeConfirmSchema, result('recovery-email-verify'), 'recovery-email-verify-form');
  const csrf = security.csrf_token;
  const hasSecondFactor = security.totp.enabled || security.passkeys.length > 0;
  const otherErrors = actionData?.intent && !['password', 'totp-activate', 'recovery-email', 'recovery-email-verify'].includes(actionData.intent) ? formErrorList(t, actionData.result?.error?.[''] ?? undefined) : [];

  return (
    <PortalPage title={t('account.security.title')} description={security.step_up.fresh ? t('account.security.stepUpFresh', { time: format.dateTime(security.step_up.expires_at) }) : t('account.security.stepUpNeeded')}>
      <ErrorSummary errors={otherErrors.map((message) => ({ message }))} />

      <Section id="password" title={t('account.security.passwordTitle')} description={security.password.set ? t('account.security.passwordHelp') : t('account.security.passwordNotSet')}>
        <SectionNotice notice={notice} section="password" />
        <ErrorSummary errors={formErrorList(t, pwForm.errors).map((message) => ({ message }))} />
        <Form method="post" {...getFormProps(pwForm)} className="max-w-lg space-y-4">
          <CsrfInput token={csrf} />
          <input type="text" name="username" autoComplete="username" hidden readOnly />
          {security.password.set ? (
            <PasswordField {...getInputProps(pwFields.current_password, { type: 'password' })} label={t('fields.currentPassword')} autoComplete="current-password" required errors={formErrorList(t, pwFields.current_password.errors)} />
          ) : null}
          <PasswordField {...getInputProps(pwFields.new_password, { type: 'password' })} label={t('fields.newPassword')} description={t('signup.passwordHelp')} autoComplete="new-password" required errors={formErrorList(t, pwFields.new_password.errors)} />
          <SubmitButton intent="password" pendingLabel={t('common.working')}>{security.password.set ? t('account.security.changePassword') : t('account.security.setPassword')}</SubmitButton>
        </Form>
      </Section>

      <Section id="passkeys" title={t('account.security.passkeysTitle')} description={t('account.security.passkeysHelp')}>
        <SectionNotice notice={notice} section="passkeys" />
        {security.passkeys.length === 0 ? <p className="text-sm text-ink-muted">{t('account.security.noPasskeys')}</p> : (
          <ul className="divide-y divide-line">
            {security.passkeys.map((p) => (
              <li key={p.id} className="space-y-3 py-3">
                <div>
                  <p className="font-medium">{p.device_name}</p>
                  <p className="text-sm text-ink-muted">
                    {p.synced ? t('account.security.synced') : t('account.security.deviceBound')} · {t('account.security.added', { date: format.date(p.created_at) })}
                    {p.last_used_at ? ` · ${t('account.security.lastUsed', { date: format.date(p.last_used_at) })}` : ''}
                  </p>
                </div>
                <div className="flex flex-wrap items-start gap-2">
                  <details className="group">
                    <summary className={buttonClasses({ variant: 'secondary', size: 'sm' })} aria-label={t('account.security.renamePasskeyNamed', { name: p.device_name })}>
                      {t('account.security.renameAction')}
                    </summary>
                    <Form method="post" className="mt-3 flex flex-wrap items-end gap-2">
                      <CsrfInput token={csrf} />
                      <input type="hidden" name="id" value={p.id} />
                      <Field id={`rename-${p.id}`} name="device_name" label={t('account.security.rename')} defaultValue={p.device_name} maxLength={100} required />
                      <SubmitButton variant="secondary" intent="passkey-rename">{t('common.save')}</SubmitButton>
                    </Form>
                  </details>
                  <ConfirmAction
                    csrfToken={csrf}
                    intent="passkey-remove"
                    fields={{ id: p.id }}
                    label={t('common.remove')}
                    accessibleLabel={t('account.security.removePasskeyNamed', { name: p.device_name })}
                    message={t('account.security.confirmRemovePasskey', { name: p.device_name })}
                    confirmLabel={t('account.security.removePasskey')}
                    align="start"
                  />
                </div>
              </li>
            ))}
          </ul>
        )}
        <PasskeyRegistration optionsUrl="/account/security/passkey-options" csrfToken={csrf} label={t('account.security.addPasskey')} />
      </Section>

      <Section id="totp" title={t('account.security.totpTitle')} description={t('account.security.totpHelp')}>
        <SectionNotice notice={notice} section="totp" />
        {actionData?.recoveryCodes && actionData.intent === 'totp-activate' ? <RecoveryCodes codes={actionData.recoveryCodes} /> : null}
        {security.totp.enabled ? (
          <div className="space-y-3">
            <p className="flex items-center gap-2 text-sm font-medium text-success">
              <CircleCheck aria-hidden="true" className="size-4" /> {t('account.security.totpOn')}
            </p>
            <ConfirmAction
              csrfToken={csrf}
              intent="totp-remove"
              label={t('account.security.removeTotp')}
              message={t('account.security.confirmRemoveTotp')}
              confirmLabel={t('account.security.removeTotp')}
              align="start"
            />
          </div>
        ) : actionData?.totpSetup || (actionData?.intent === 'totp-activate' && actionData.result) ? (
          <div className="space-y-4">
            {actionData.totpSetup ? (
              <>
                <img src={qrDataUri(actionData.totpSetup.qr_svg)} alt={t('account.security.qrAlt')} className="size-48 rounded-md bg-white p-2" />
                <p className="text-sm">{t('account.security.secretManual')}</p>
                <div className="flex flex-wrap items-center gap-3">
                  <p id="totp-secret" className="break-all rounded-md border border-line bg-surface px-3 py-2 font-mono text-sm">{actionData.totpSetup.secret}</p>
                  <CopyButton value={actionData.totpSetup.secret} label={t('account.security.copyKey')} />
                </div>
              </>
            ) : null}
            <ErrorSummary errors={formErrorList(t, totpForm.errors).map((message) => ({ message }))} />
            <Form method="post" {...getFormProps(totpForm)} className="space-y-3">
              <CsrfInput token={csrf} />
              <CodeField id={totpFields.code.id} name={totpFields.code.name} label={t('account.security.totpCode')} errors={formErrorList(t, totpFields.code.errors)} />
              <SubmitButton intent="totp-activate" pendingLabel={t('common.working')}>{t('account.security.activateTotp')}</SubmitButton>
            </Form>
          </div>
        ) : (
          <Form method="post">
            <CsrfInput token={csrf} />
            <SubmitButton variant="secondary" intent="totp-setup">{t('account.security.setupTotp')}</SubmitButton>
          </Form>
        )}
      </Section>

      <Section
        id="recovery-codes"
        title={t('account.security.recoveryCodesTitle')}
        description={hasSecondFactor ? t('account.security.recoveryCodesRemaining', { count: security.recovery_codes.remaining }) : t('account.security.recoveryCodesNeedFactor')}
      >
        {actionData?.recoveryCodes && actionData.intent === 'recovery-codes' ? <RecoveryCodes codes={actionData.recoveryCodes} /> : null}
        {!hasSecondFactor ? null : security.recovery_codes.remaining > 0 ? (
          <ConfirmAction
            csrfToken={csrf}
            intent="recovery-codes"
            variant="secondary"
            label={t('account.security.regenerate')}
            message={t('account.security.confirmRegenerate')}
            confirmLabel={t('account.security.regenerate')}
            align="start"
          />
        ) : (
          <Form method="post">
            <CsrfInput token={csrf} />
            <SubmitButton variant="secondary" intent="recovery-codes">{t('account.security.generate')}</SubmitButton>
          </Form>
        )}
      </Section>

      <Section id="recovery-email" title={t('account.security.recoveryEmailTitle')} description={t('account.security.recoveryEmailHelp')}>
        <SectionNotice notice={notice} section="recovery-email" />
        {security.recovery_email.email ? (
          <p className="text-sm">
            {t('account.security.recoveryEmailCurrent', { email: security.recovery_email.email })}{' '}
            {security.recovery_email.verified ? null : <span className="text-ink-muted">({t('account.security.unverified')})</span>}
          </p>
        ) : null}
        {security.recovery_email.pending_email ? (
          <>
            <ErrorSummary errors={formErrorList(t, rvForm.errors).map((message) => ({ message }))} />
            <Form method="post" {...getFormProps(rvForm)} className="max-w-lg space-y-3">
              <CsrfInput token={csrf} />
              <CodeField id={rvFields.code.id} name={rvFields.code.name} label={t('fields.code')} description={t('account.security.recoveryEmailPending', { email: security.recovery_email.pending_email })} errors={formErrorList(t, rvFields.code.errors)} />
              <SubmitButton intent="recovery-email-verify">{t('account.security.verify')}</SubmitButton>
            </Form>
          </>
        ) : null}
        <ErrorSummary errors={formErrorList(t, reForm.errors).map((message) => ({ message }))} />
        <Form method="post" {...getFormProps(reForm)} className="max-w-lg space-y-3">
          <CsrfInput token={csrf} />
          <Field {...getInputProps(reFields.email, { type: 'email' })} label={security.recovery_email.email ? t('account.security.recoveryEmailChange') : t('account.security.recoveryEmailAdd')} autoComplete="email" required errors={formErrorList(t, reFields.email.errors)} />
          <SubmitButton variant="secondary" intent="recovery-email">{t('account.security.sendCode')}</SubmitButton>
        </Form>
        {security.recovery_email.email ? (
          <ConfirmAction
            csrfToken={csrf}
            intent="recovery-email-remove"
            label={t('account.security.recoveryEmailRemove')}
            message={t('account.security.confirmRecoveryEmailRemove')}
            confirmLabel={t('account.security.recoveryEmailRemove')}
            align="start"
          />
        ) : null}
      </Section>
    </PortalPage>
  );
}

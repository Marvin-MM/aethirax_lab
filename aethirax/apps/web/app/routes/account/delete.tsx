import { getFormProps, getInputProps } from '@conform-to/react';
import { parseWithZod } from '@conform-to/zod/v4';
import type { AccountOverview } from '@aethirax/contracts';
import { TriangleAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { data, Form, redirect, useActionData, useRouteLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/delete';
import { CsrfInput, SubmitButton } from '../../components/form-bits';
import { PortalPage, Section } from '../../components/portal-page';
import { Field } from '../../components/ui/field';
import { ErrorSummary } from '../../components/ui/error-summary';
import { formErrorList } from '../../lib/form-errors';
import type { ActionData } from '../../lib/interaction-types';
import { portalGet, portalMutate } from '../../lib/portal.server';
import { useStepForm } from '../../lib/use-step-form';
import type { loader as layoutLoader } from './layout';

export const meta: Route.MetaFunction = () => [{ title: 'Delete account' }];

const schema = z.object({ csrf_token: z.string(), confirm_email: z.string().trim().min(1).max(320) });

export async function action(args: Route.ActionArgs) {
  const submission = parseWithZod(await args.request.formData(), { schema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply() }, { status: 400 });
  // Typed confirmation (a safeguard against slips, not an authorisation check: the server requires a recent sign-in).
  const { body: overview } = await portalGet<AccountOverview>(args, '/overview');
  if (submission.value.confirm_email.toLowerCase() !== overview.profile.email.toLowerCase()) {
    return data<ActionData>({ result: submission.reply({ fieldErrors: { confirm_email: ['account.delete.confirmMismatch'] } }) }, { status: 400 });
  }
  const r = await portalMutate(args, 'POST', '/delete', { csrf_token: submission.value.csrf_token }, (e) => submission.reply({ formErrors: e }));
  if (!r.ok) return r.response;
  throw redirect('/logged-out?notice=deletion_scheduled', { status: 303, headers: r.headers });
}

export default function DeleteAccount() {
  const { t } = useTranslation();
  const overview = useRouteLoaderData<typeof layoutLoader>('routes/account/layout')?.overview as AccountOverview | undefined;
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(schema, actionData?.result);
  if (!overview) return null;
  const formErrors = formErrorList(t, form.errors);
  const emailErrors = formErrorList(t, fields.confirm_email.errors);
  return (
    <PortalPage title={t('account.delete.title')} description={t('account.delete.description')}>
      <ErrorSummary errors={[...formErrors.map((message) => ({ message })), ...emailErrors.map((message) => ({ message, fieldId: fields.confirm_email.id }))]} />
      <Section title={t('account.delete.whatHappens')}>
        <ul className="space-y-2 text-sm">
          {(['point1', 'point2', 'point3'] as const).map((key) => (
            <li key={key} className="flex gap-2">
              <span aria-hidden="true" className="mt-2 size-1.5 shrink-0 rounded-full bg-ink-muted" />
              <span>{t(`account.delete.${key}`)}</span>
            </li>
          ))}
        </ul>
      </Section>
      <section aria-labelledby="delete-confirm-title" className="space-y-4 rounded-xl border border-danger bg-panel p-5">
        <div className="flex gap-3">
          <TriangleAlert aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-danger" />
          <div className="space-y-1">
            <h2 id="delete-confirm-title" className="text-lg font-semibold text-ink">{t('account.delete.confirmTitle')}</h2>
            <p className="text-sm text-ink-muted">{t('account.delete.confirmHelp')}</p>
            <p className="break-all text-sm font-medium text-ink">{overview.profile.email}</p>
          </div>
        </div>
        <Form method="post" {...getFormProps(form)} className="max-w-lg space-y-4">
          <CsrfInput token={overview.csrf_token} />
          <Field
            {...getInputProps(fields.confirm_email, { type: 'email' })}
            label={t('account.delete.confirmLabel')}
            autoComplete="off"
            spellCheck={false}
            required
            errors={emailErrors}
          />
          <SubmitButton variant="danger" pendingLabel={t('common.working')}>{t('account.delete.submit')}</SubmitButton>
        </Form>
      </section>
    </PortalPage>
  );
}

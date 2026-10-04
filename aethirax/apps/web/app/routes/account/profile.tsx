import { getFormProps, getInputProps } from '@conform-to/react';
import { parseWithZod } from '@conform-to/zod/v4';
import { profileUpdateSchema, type AccountOverview } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, useActionData, useRouteLoaderData } from 'react-router';
import type { Route } from './+types/profile';
import { CsrfInput, SubmitButton } from '../../components/form-bits';
import { Alert } from '../../components/ui/alert';
import { ErrorSummary } from '../../components/ui/error-summary';
import { Field } from '../../components/ui/field';
import { formErrorList } from '../../lib/form-errors';
import type { ActionData } from '../../lib/interaction-types';
import { portalMutate } from '../../lib/portal.server';
import { useStepForm } from '../../lib/use-step-form';
import type { loader as layoutLoader } from './layout';
import { PortalPage, Section } from '../../components/portal-page';

export const meta: Route.MetaFunction = () => [{ title: 'Profile' }];

export async function action(args: Route.ActionArgs) {
  const submission = parseWithZod(await args.request.formData(), { schema: profileUpdateSchema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply() }, { status: 400 });
  const result = await portalMutate(args, 'PATCH', '/profile', submission.value, (e) => submission.reply({ formErrors: e }));
  if (!result.ok) return result.response;
  return data<ActionData & { saved: boolean }>({ result: submission.reply(), saved: true }, { headers: result.headers });
}

export default function Profile() {
  const { t } = useTranslation();
  const overview = useRouteLoaderData<typeof layoutLoader>('routes/account/layout')?.overview as AccountOverview | undefined;
  const actionData = useActionData<ActionData & { saved?: boolean }>();
  const [form, fields] = useStepForm(profileUpdateSchema, actionData?.result);
  if (!overview) return null;
  return (
    <PortalPage title={t('account.profile.title')}>
      {actionData?.saved ? <Alert tone="success">{t('account.profile.saved')}</Alert> : null}
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Section title={t('account.profile.nameTitle')}>
        <Form method="post" {...getFormProps(form)} className="max-w-2xl space-y-4">
          <CsrfInput token={overview.csrf_token} />
          <div className="grid gap-4 sm:grid-cols-2">
            <Field {...getInputProps(fields.first_name, { type: 'text' })} defaultValue={fields.first_name.initialValue ?? overview.profile.first_name} label={t('fields.firstName')} autoComplete="given-name" required errors={formErrorList(t, fields.first_name.errors)} />
            <Field {...getInputProps(fields.last_name, { type: 'text' })} defaultValue={fields.last_name.initialValue ?? overview.profile.last_name} label={t('fields.lastName')} autoComplete="family-name" required errors={formErrorList(t, fields.last_name.errors)} />
          </div>
          <SubmitButton pendingLabel={t('common.working')}>{t('common.save')}</SubmitButton>
        </Form>
      </Section>
      <Section title={t('account.profile.emailTitle')} description={t('account.profile.emailHelp')}>
        <p className="text-sm font-medium">{overview.profile.email}</p>
      </Section>
    </PortalPage>
  );
}

import { getFormProps } from '@conform-to/react';
import { logoutConfirmSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/logout';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { Checkbox } from '../components/ui/checkbox';
import { ErrorSummary } from '../components/ui/error-summary';
import { api, ApiError, withCookies } from '../lib/api.server';
import { config } from '../lib/config.server';
import { formErrorList } from '../lib/form-errors';
import { errorText, interactionIdFrom, leave, loadStep, type ActionData } from '../lib/interaction.server';
import { isCrossOrigin } from '../lib/steps';
import { useStepForm } from '../lib/use-step-form';
import { parseWithZod } from '@conform-to/zod/v4';
import { redirect } from 'react-router';
import type { InteractionResponse } from '@aethirax/contracts';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Sign out' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_logout_confirmation']);
}

export async function action(args: Route.ActionArgs) {
  const id = interactionIdFrom(args.request);
  if (!id) throw redirect('/logged-out');
  const submission = parseWithZod(await args.request.formData(), { schema: logoutConfirmSchema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply() }, { status: 400 });
  try {
    // The logout endpoint answers with the final redirect; it is not a sign-in step.
    const res = await api(args.request, args.context).post<InteractionResponse>(`/interactions/${id}/logout`, submission.value);
    const headers = withCookies(res.setCookies);
    const location = res.body.step.type === 'redirect' ? res.body.step.location : '/logged-out';
    if (isCrossOrigin(location, config().publicOrigin)) return leave(args.context, location, headers);
    throw redirect(location, { status: 303, headers });
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    return data<ActionData>({ result: submission.reply({ formErrors: [errorText(err)] }) }, { status: 400, headers: withCookies(err.setCookies) });
  }
}

export default function Logout() {
  const { t } = useTranslation();
  const { step, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form] = useStepForm(logoutConfirmSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  return (
    <AuthLayout title={t('logout.title')} description={step.client_name ? t('logout.fromApp', { name: step.client_name }) : t('logout.description')}>
      <ErrorSummary errors={formErrorList(t, form.errors).map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        <Checkbox id="all_apps" name="all_apps" label={t('logout.allApps')} />
        <SubmitButton block pendingLabel={t('common.working')}>{t('logout.submit')}</SubmitButton>
      </Form>
    </AuthLayout>
  );
}

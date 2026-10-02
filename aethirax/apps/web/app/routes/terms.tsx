import { getFormProps } from '@conform-to/react';
import { acceptTermsSchema } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Form, useActionData, useLoaderData } from 'react-router';
import type { Route } from './+types/terms';
import { AuthLayout } from '../components/auth-layout';
import { Continue } from '../components/continue';
import { CsrfInput, SubmitButton } from '../components/form-bits';
import { Checkbox } from '../components/ui/checkbox';
import { ErrorSummary } from '../components/ui/error-summary';
import { formErrorList } from '../lib/form-errors';
import { loadStep, submitStep, type ActionData } from '../lib/interaction.server';
import { useStepForm } from '../lib/use-step-form';

export { shouldRevalidate } from '../lib/should-revalidate';

export const meta: Route.MetaFunction = () => [{ title: 'Updated terms' }];

export async function loader(args: Route.LoaderArgs) {
  return loadStep(args, ['show_terms']);
}

export async function action(args: Route.ActionArgs) {
  return submitStep(args, { schema: acceptTermsSchema, formData: await args.request.formData(), path: '/terms' });
}

export default function Terms() {
  const { t } = useTranslation();
  const { step, csrfToken } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData>();
  const [form, fields] = useStepForm(acceptTermsSchema, actionData?.result);
  if (actionData?.continueTo) return <Continue to={actionData.continueTo} />;
  return (
    <AuthLayout title={t('terms.title')} description={t('terms.description')}>
      <ErrorSummary errors={[...formErrorList(t, form.errors), ...formErrorList(t, fields.document_ids.errors)].map((message) => ({ message }))} />
      <Form method="post" {...getFormProps(form)} className="space-y-4">
        <CsrfInput token={csrfToken} />
        <fieldset className="space-y-3">
          <legend className="sr-only">{t('terms.legend')}</legend>
          {step.documents.map((doc) => (
            <Checkbox
              key={doc.id}
              id={`doc-${doc.id}`}
              name={fields.document_ids.name}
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
        </fieldset>
        <SubmitButton block pendingLabel={t('common.working')}>{t('terms.submit')}</SubmitButton>
      </Form>
    </AuthLayout>
  );
}

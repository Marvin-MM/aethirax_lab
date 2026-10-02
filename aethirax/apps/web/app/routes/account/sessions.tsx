import { parseWithZod } from '@conform-to/zod/v4';
import type { SessionView } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Form, redirect, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/sessions';
import { CsrfInput, SubmitButton } from '../../components/form-bits';
import { PortalPage, Section } from '../../components/portal-page';
import { Alert } from '../../components/ui/alert';
import { ErrorSummary } from '../../components/ui/error-summary';
import { formErrorList } from '../../lib/form-errors';
import { useFormatter } from '../../lib/format';
import type { ActionData } from '../../lib/interaction-types';
import { portalGet, portalMutate } from '../../lib/portal.server';

export const meta: Route.MetaFunction = () => [{ title: 'Where you’re signed in' }];

export async function loader(args: Route.LoaderArgs) {
  const { body, headers } = await portalGet<{ csrf_token: string; sessions: SessionView[] }>(args, '/sessions');
  return data(body, { headers });
}

const schema = z.object({ csrf_token: z.string(), intent: z.enum(['revoke', 'revoke-others']), handle: z.string().max(128).optional() });

export async function action(args: Route.ActionArgs) {
  const submission = parseWithZod(await args.request.formData(), { schema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply() }, { status: 400 });
  const { csrf_token, intent, handle } = submission.value;
  if (intent === 'revoke-others') {
    const r = await portalMutate<{ revoked: number }>(args, 'POST', '/sessions/revoke-others', { csrf_token });
    return r.ok ? data({ notice: 'sessions_revoked' }, { headers: r.headers }) : r.response;
  }
  const r = await portalMutate<{ signed_out: boolean }>(args, 'DELETE', `/sessions/${encodeURIComponent(handle ?? '')}`, { csrf_token });
  if (!r.ok) return r.response;
  if (r.body.signed_out) throw redirect('/logged-out', { status: 303, headers: r.headers });
  return data({ notice: 'session_revoked' }, { headers: r.headers });
}

export default function Sessions() {
  const { t } = useTranslation();
  const format = useFormatter();
  const { sessions, csrf_token } = useLoaderData<typeof loader>();
  const actionData = useActionData<ActionData & { notice?: string }>();
  const others = sessions.filter((s) => !s.is_current).length;
  return (
    <PortalPage title={t('account.sessions.title')} description={t('account.sessions.description')}>
      {actionData?.notice ? <Alert tone="success">{t(`notices.${actionData.notice}`)}</Alert> : null}
      <ErrorSummary errors={formErrorList(t, actionData?.result?.error?.[''] ?? undefined).map((message) => ({ message }))} />
      <Section title={t('account.sessions.listTitle')}>
        <ul className="divide-y divide-line">
          {sessions.map((s) => (
            <li key={s.handle} className="flex flex-wrap items-start justify-between gap-3 py-3">
              <div className="space-y-0.5 text-sm">
                <p className="font-medium">
                  {s.device}
                  {s.is_current ? <span className="ml-2 rounded bg-success-surface px-1.5 py-0.5 text-xs text-success">{t('account.sessions.current')}</span> : null}
                </p>
                <p className="text-ink-muted">{[s.location, s.ip_address].filter(Boolean).join(' · ') || t('account.sessions.unknownLocation')}</p>
                <p className="text-ink-muted">{t('account.sessions.lastActive', { date: format.dateTime(s.last_active_at) })}</p>
                {s.apps.length > 0 ? <p className="text-ink-muted">{t('account.sessions.apps', { apps: s.apps.map((a) => a.name).join(', ') })}</p> : null}
              </div>
              <Form method="post">
                <CsrfInput token={csrf_token} />
                <input type="hidden" name="handle" value={s.handle} />
                <SubmitButton variant={s.is_current ? 'secondary' : 'danger'} intent="revoke" {...(!s.is_current && { 'aria-label': t('account.sessions.revokeNamed', { device: s.device }) })}>
                  {s.is_current ? t('account.sessions.signOutHere') : t('account.sessions.revoke')}
                </SubmitButton>
              </Form>
            </li>
          ))}
        </ul>
        {others > 0 ? (
          <Form method="post">
            <CsrfInput token={csrf_token} />
            <SubmitButton variant="secondary" intent="revoke-others">{t('account.sessions.revokeOthers')}</SubmitButton>
          </Form>
        ) : null}
      </Section>
    </PortalPage>
  );
}

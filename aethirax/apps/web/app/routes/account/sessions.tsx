import { parseWithZod } from '@conform-to/zod/v4';
import type { SessionView } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { Monitor, Smartphone } from 'lucide-react';
import { data, redirect, useActionData, useLoaderData } from 'react-router';
import { z } from 'zod';
import type { Route } from './+types/sessions';
import { ConfirmAction } from '../../components/confirm-action';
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

/** A phone or tablet icon when the user agent says so; a computer otherwise. */
function DeviceIcon({ device }: { device: string }) {
  const Icon = /iPhone|Android|Mobile|iPad|Tablet/i.test(device) ? Smartphone : Monitor;
  return <Icon aria-hidden="true" className="size-5 text-ink-muted" />;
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
            <li key={s.handle} className="flex flex-col gap-3 py-4 first:pt-0 last:pb-0 sm:flex-row sm:items-start sm:justify-between">
              <div className="flex min-w-0 gap-3">
                <div className="mt-0.5 shrink-0"><DeviceIcon device={s.device} /></div>
                <div className="min-w-0 space-y-0.5 text-sm">
                  <p className="flex flex-wrap items-center gap-2 font-medium">
                    <span className="break-words">{s.device}</span>
                    {s.is_current ? <span className="rounded-full bg-success-surface px-2 py-0.5 text-xs font-medium text-success">{t('account.sessions.current')}</span> : null}
                  </p>
                  <p className="text-ink-muted">{[s.location, s.ip_address].filter(Boolean).join(' · ') || t('account.sessions.unknownLocation')}</p>
                  <p className="text-ink-muted">{t('account.sessions.lastActive', { date: format.dateTime(s.last_active_at) })}</p>
                  {s.apps.length > 0 ? <p className="text-ink-muted">{t('account.sessions.apps', { apps: s.apps.map((a) => a.name).join(', ') })}</p> : null}
                </div>
              </div>
              <div className="shrink-0">
                <ConfirmAction
                  csrfToken={csrf_token}
                  intent="revoke"
                  fields={{ handle: s.handle }}
                  variant={s.is_current ? 'secondary' : 'danger'}
                  label={s.is_current ? t('account.sessions.signOutHere') : t('account.sessions.revoke')}
                  {...(!s.is_current && { accessibleLabel: t('account.sessions.revokeNamed', { device: s.device }) })}
                  message={s.is_current ? t('account.sessions.confirmHere') : t('account.sessions.confirmRevoke', { device: s.device })}
                  confirmLabel={s.is_current ? t('account.sessions.signOutHere') : t('account.sessions.revoke')}
                />
              </div>
            </li>
          ))}
        </ul>
      </Section>
      {others > 0 ? (
        <Section title={t('account.sessions.othersTitle')} description={t('account.sessions.othersHelp', { count: others })}>
          <ConfirmAction
            csrfToken={csrf_token}
            intent="revoke-others"
            align="start"
            label={t('account.sessions.revokeOthers')}
            message={t('account.sessions.confirmOthers', { count: others })}
            confirmLabel={t('account.sessions.revokeOthers')}
          />
        </Section>
      ) : null}
    </PortalPage>
  );
}

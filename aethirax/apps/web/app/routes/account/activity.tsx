import type { ActivityPage } from '@aethirax/contracts';
import { useTranslation } from 'react-i18next';
import { data, Link, useLoaderData } from 'react-router';
import type { Route } from './+types/activity';
import { PortalPage, Section } from '../../components/portal-page';
import { useFormatter } from '../../lib/format';
import { portalGet } from '../../lib/portal.server';

export const meta: Route.MetaFunction = () => [{ title: 'Recent activity' }];

export async function loader(args: Route.LoaderArgs) {
  const cursor = new URL(args.request.url).searchParams.get('cursor');
  const safe = cursor && /^[A-Za-z0-9_\-.=]{1,200}$/.test(cursor) ? cursor : null;
  const { body, headers } = await portalGet<ActivityPage>(args, `/activity?limit=25${safe ? `&cursor=${encodeURIComponent(safe)}` : ''}`);
  return data(body, { headers });
}

export default function Activity() {
  const { t } = useTranslation();
  const format = useFormatter();
  const { items, next_cursor } = useLoaderData<typeof loader>();
  return (
    <PortalPage title={t('account.activity.title')} description={t('account.activity.description')}>
      <Section title={t('account.activity.listTitle')}>
        {items.length === 0 ? <p className="text-sm text-ink-muted">{t('account.activity.none')}</p> : (
          <ol className="divide-y divide-line">
            {items.map((item) => (
              <li key={item.id} className="space-y-0.5 py-3 text-sm">
                <p className="font-medium">{t(`activity.${item.type}`, { defaultValue: item.type.replace(/[._]/g, ' ') })}</p>
                <p className="text-ink-muted">
                  <time dateTime={item.occurred_at}>{format.dateTime(item.occurred_at)}</time>
                  {item.device ? ` · ${item.device}` : ''}
                  {item.ip_address ? ` · ${item.ip_address}` : ''}
                </p>
              </li>
            ))}
          </ol>
        )}
        {next_cursor ? <Link className="link text-sm" to={`?cursor=${encodeURIComponent(next_cursor)}`}>{t('account.activity.older')}</Link> : null}
      </Section>
    </PortalPage>
  );
}

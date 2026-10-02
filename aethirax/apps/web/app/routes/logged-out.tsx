import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import type { Route } from './+types/logged-out';
import { AuthLayout } from '../components/auth-layout';
import { Alert } from '../components/ui/alert';

export const meta: Route.MetaFunction = () => [{ title: 'Signed out' }];

export default function LoggedOut() {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const notice = params.get('notice');
  return (
    <AuthLayout title={t('loggedOut.title')}>
      {notice === 'deletion_scheduled' ? <Alert tone="info">{t('notices.deletion_scheduled')}</Alert> : <p className="text-ink-muted">{t('loggedOut.body')}</p>}
      <p>
        <Link className="link" to="/login">{t('loggedOut.signIn')}</Link>
      </p>
    </AuthLayout>
  );
}

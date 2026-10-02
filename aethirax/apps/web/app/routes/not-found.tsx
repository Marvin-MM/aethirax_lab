import { data } from 'react-router';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import type { Route } from './+types/not-found';
import { AuthLayout } from '../components/auth-layout';

export const meta: Route.MetaFunction = () => [{ title: 'Page not found' }];

export function loader() {
  return data(null, { status: 404 });
}

export default function NotFound() {
  const { t } = useTranslation();
  return (
    <AuthLayout title={t('errorPage.notFoundTitle')}>
      <p className="text-ink-muted">{t('errorPage.notFoundBody')}</p>
      <p>
        <Link className="link" to="/account">{t('errorPage.home')}</Link>
      </p>
    </AuthLayout>
  );
}

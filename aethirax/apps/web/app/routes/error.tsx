import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import type { Route } from './+types/error';
import { AuthLayout } from '../components/auth-layout';
import { errorMessageKey } from '../lib/errors';

export const meta: Route.MetaFunction = () => [{ title: 'Something went wrong' }];

/** Error page: a known code maps to fixed copy; the request is never echoed. */
export default function ErrorPage() {
  const { t } = useTranslation();
  const [params] = useSearchParams();
  const code = (params.get('error') ?? '').replace(/[^A-Z_]/g, '').slice(0, 64);
  return (
    <AuthLayout title={t('errorPage.title')}>
      <p className="text-ink-muted">{t(code ? errorMessageKey(code) : 'errorPage.body')}</p>
      <p>
        <Link className="link" to="/login">{t('common.backToSignIn')}</Link>
      </p>
    </AuthLayout>
  );
}

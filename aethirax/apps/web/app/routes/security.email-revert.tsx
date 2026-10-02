import { securityCodeSchema } from '@aethirax/contracts';
import { data, useLoaderData } from 'react-router';
import type { Route } from './+types/security.email-revert';
import { config } from '../lib/config.server';
import { withCookies } from '../lib/api.server';
import { submitStandalone } from '../lib/interaction.server';
import { SecurityCodePage } from '../components/security-code-page';

export const meta: Route.MetaFunction = () => [{ title: 'Account security' }];

export function loader() {
  return { turnstileSiteKey: config().TURNSTILE_SITE_KEY ?? null };
}

export async function action(args: Route.ActionArgs) {
  const result = await submitStandalone(args, { schema: securityCodeSchema, formData: await args.request.formData(), path: '/security/email-revert' });
  if (!result.ok) return result.response;
  // The server may clear this browser's session cookies (lockdown / revert).
  return data({ done: true }, { headers: withCookies(result.setCookies) });
}

export default function Page() {
  const { turnstileSiteKey } = useLoaderData<typeof loader>();
  return <SecurityCodePage kind="revert" turnstileSiteKey={turnstileSiteKey} />;
}

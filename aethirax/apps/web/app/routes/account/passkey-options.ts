import { data } from 'react-router';
import type { Route } from './+types/passkey-options';
import { portalMutate } from '../../lib/portal.server';

/** Registration options for a new passkey (fresh step-up required by the server). */
export async function action(args: Route.ActionArgs) {
  const csrf = (await args.request.formData()).get('csrf_token');
  if (typeof csrf !== 'string') return data({ error: 'invalid_request' }, { status: 400 });
  const result = await portalMutate<{ options: unknown }>(args, 'POST', '/passkeys/registration/options', { csrf_token: csrf });
  if (!result.ok) return data({ error: 'failed' }, { status: 400 });
  result.headers.set('Cache-Control', 'no-store');
  return data({ options: result.body.options }, { headers: result.headers });
}

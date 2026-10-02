/**
 * WebAuthn options for the current interaction (sign-in or second factor;
 * the server decides). Called by the page's own script, same origin.
 */
import { data } from 'react-router';
import type { Route } from './+types/interaction.passkey-options';
import { api, ApiError, withCookies } from '../lib/api.server';
import { interactionIdFrom } from '../lib/interaction.server';

export async function action(args: Route.ActionArgs) {
  const id = interactionIdFrom(args.request);
  const csrf = (await args.request.formData()).get('csrf_token');
  if (!id || typeof csrf !== 'string') return data({ error: 'invalid_request' }, { status: 400 });
  try {
    const res = await api(args.request, args.context).post<{ options: unknown }>(`/interactions/${id}/passkey/options`, { csrf_token: csrf });
    return data({ options: res.body.options }, { headers: withCookies(res.setCookies, { 'Cache-Control': 'no-store' }) });
  } catch (err) {
    if (err instanceof ApiError) return data({ error: err.code }, { status: err.status });
    throw err;
  }
}

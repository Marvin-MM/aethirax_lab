/**
 * Account portal calls (§17.5) on `/internal/interaction/v1/account/*`,
 * authenticated by the user's forwarded Aethirax session cookie.
 *
 * - No session → sign in, then come back (`return_to`).
 * - A sensitive action without a fresh step-up → the step-up page, then back.
 */
import { data, redirect, type AppLoadContext } from 'react-router';
import { api, ApiError, withCookies } from './api.server';
import { errorText } from './interaction.server';
import type { ActionData } from './interaction-types';

interface Args {
  request: Request;
  context: AppLoadContext;
}

function here(request: Request): string {
  const url = new URL(request.url);
  return `${url.pathname}${url.search}`;
}

function signIn(request: Request, setCookies: readonly string[] = []): never {
  throw redirect(`/login?return_to=${encodeURIComponent(here(request))}`, { headers: withCookies(setCookies) });
}

export async function portalGet<T>(args: Args, path: string): Promise<{ body: T; headers: Headers }> {
  try {
    const res = await api(args.request, args.context).get<T>(`/account${path}`);
    return { body: res.body, headers: withCookies(res.setCookies, { 'Cache-Control': 'no-store' }) };
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) signIn(args.request, err.setCookies);
    throw err;
  }
}

export type PortalResult<T> = { ok: true; body: T; headers: Headers } | { ok: false; response: ReturnType<typeof data<ActionData>> };

export async function portalMutate<T>(
  args: Args,
  method: 'POST' | 'PATCH' | 'DELETE',
  path: string,
  body: Record<string, unknown>,
  formErrors?: (formErrors: string[]) => ActionData['result'],
): Promise<PortalResult<T>> {
  const client = api(args.request, args.context);
  try {
    const res = method === 'POST' ? await client.post<T>(`/account${path}`, body) : method === 'PATCH' ? await client.patch<T>(`/account${path}`, body) : await client.delete<T>(`/account${path}`, body);
    return { ok: true, body: res.body, headers: withCookies(res.setCookies) };
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    if (err.status === 401) signIn(args.request, err.setCookies);
    if (err.code === 'STEP_UP_REQUIRED') {
      const back = new URL(args.request.url).pathname;
      throw redirect(`/step-up?return_to=${encodeURIComponent(back)}`, { status: 303 });
    }
    const message = errorText(err);
    return {
      ok: false,
      response: data<ActionData>(
        { result: formErrors ? formErrors([message]) : { status: 'error', error: { '': [message] } } },
        { status: err.status >= 500 ? 503 : 400, headers: withCookies(err.setCookies) },
      ),
    };
  }
}

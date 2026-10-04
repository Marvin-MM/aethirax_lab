/**
 * Interaction pages (§17.3): the server is the state machine. Each page
 * loads the interaction, renders the step it is told to render, and sends
 * form fields straight through. Server cookies are relayed unchanged.
 */
import { parseWithZod } from '@conform-to/zod/v4';
import { SOCIAL_PROVIDERS, type InteractionResponse, type InteractionStep, type InteractionStepType, type SocialStartResponse } from '@aethirax/contracts';
import { data, redirect, type AppLoadContext } from 'react-router';
import { z, type ZodType } from 'zod';
import { api, ApiError, withCookies } from './api.server';
import { config } from './config.server';
import { toBranding, type BrandingData } from './branding';
import type { ActionData, StepData } from './interaction-types';
import { errorMessageKey } from './errors';
import { isCrossOrigin, safeReturnTo, stepPath } from './steps';
import { webContext } from './load-context';

interface Args {
  request: Request;
  context: AppLoadContext;
}

export type { ActionData, StepData } from './interaction-types';

export function interactionIdFrom(request: Request): string | null {
  const id = new URL(request.url).searchParams.get('interaction');
  return id && /^ix_[A-Za-z0-9_-]{10,64}$/.test(id) ? id : null;
}

function branding(ix: InteractionResponse): BrandingData | null {
  return toBranding(ix.client?.branding, config().logoOrigins);
}

/** Starts a standalone sign-in (no OIDC request) and lands on /login with the binding cookie. */
export async function startStandaloneSignIn({ request, context }: Args, purpose: 'sign_in' | 'recovery' = 'sign_in'): Promise<never> {
  const url = new URL(request.url);
  const returnTo = safeReturnTo(url.searchParams.get('return_to'), config().publicOrigin);
  const res = await api(request, context).post<InteractionResponse>('/interactions', {
    purpose,
    ...(returnTo && { return_to: `${config().publicOrigin}${returnTo}` }),
  });
  const target = purpose === 'recovery' ? '/recover' : stepPath(res.body.step.type, res.body.interaction_id).split('?')[0]!;
  // One-off notices (e.g. "password changed") survive the hop.
  const notice = url.searchParams.get('notice');
  const keep = notice && /^[a-z_]{1,40}$/.test(notice) ? `&notice=${notice}` : '';
  throw redirect(`${target}?interaction=${encodeURIComponent(res.body.interaction_id)}${keep}`, { headers: withCookies(res.setCookies) });
}

/**
 * Loads the interaction for a page. Redirects when the server says another
 * step comes next (or the interaction completed); otherwise returns the step.
 */
export async function loadStep<T extends InteractionStepType>(
  args: Args,
  expected: readonly T[],
  options: { path?: string } = {},
): Promise<ReturnType<typeof data<StepData<Extract<InteractionStep, { type: T }>>>>> {
  const id = interactionIdFrom(args.request);
  if (!id) throw redirect('/login');
  const url = new URL(args.request.url);
  if (webContext(args.context).leaving.value) {
    // The action already finished the interaction; the page renders the Continue view.
    return data({ interactionId: id, csrfToken: '', step: null as never, branding: null, notice: null, error: null, turnstileSiteKey: null });
  }
  let res;
  try {
    res = await api(args.request, args.context).get<InteractionResponse>(`/interactions/${id}${options.path ?? ''}`);
  } catch (err) {
    if (err instanceof ApiError && (err.code === 'INTERACTION_NOT_FOUND' || err.status === 404)) {
      throw redirect('/error?error=INTERACTION_NOT_FOUND', { headers: withCookies(err.setCookies) });
    }
    throw err;
  }
  const ix = res.body;
  const headers = withCookies(res.setCookies);
  if (ix.step.type === 'redirect') throw redirect(ix.step.location, { headers });
  if (ix.step.type === 'error') throw redirect(`/error?error=${encodeURIComponent(ix.step.code)}`, { headers });
  if (!(expected as readonly string[]).includes(ix.step.type)) throw redirect(stepPath(ix.step.type, ix.interaction_id), { headers });

  const step = ix.step as Extract<InteractionStep, { type: T }>;
  if ('turnstile_required' in step && step.turnstile_required && config().TURNSTILE_SITE_KEY) webContext(args.context).allowTurnstile.value = true;
  return data(
    {
      interactionId: ix.interaction_id,
      csrfToken: ix.csrf_token,
      step,
      branding: branding(ix),
      notice: url.searchParams.get('notice'),
      error: url.searchParams.get('error'),
      turnstileSiteKey: config().TURNSTILE_SITE_KEY ?? null,
    },
    { headers },
  );
}

/** Error text for a form: an i18n key, or the server's own wording where it is safe and specific. */
export function errorText(err: ApiError): string {
  // Password-policy and input-validation messages are specific, never enumerating.
  if (err.code === 'VALIDATION_ERROR' && err.message) return `raw:${err.message}`;
  return errorMessageKey(err.code);
}

/** Answers a POST with the Continue page (the browser leaves this origin). */
export function leave(context: AppLoadContext, location: string, headers?: Headers): ReturnType<typeof data<ActionData>> {
  webContext(context).leaving.value = location;
  return data<ActionData>({ continueTo: location }, headers ? { headers } : undefined);
}

/** Where the browser goes after a step response. */
export function followStep(context: AppLoadContext, ix: InteractionResponse, setCookies: readonly string[], notice?: string): never | ReturnType<typeof data<ActionData>> {
  const headers = withCookies(setCookies);
  if (ix.step.type === 'redirect') {
    const location = ix.step.location;
    if (isCrossOrigin(location, config().publicOrigin)) return leave(context, location, headers);
    throw redirect(location, { status: 303, headers });
  }
  if (ix.step.type === 'error') throw redirect(`/error?error=${encodeURIComponent(ix.step.code)}`, { status: 303, headers });
  const target = stepPath(ix.step.type, ix.interaction_id);
  throw redirect(notice ? `${target}&notice=${encodeURIComponent(notice)}` : target, { status: 303, headers });
}

/**
 * Validates the form with the shared schema (Conform), posts it to the
 * Interaction API and follows the next step. Errors come back to the form.
 */
export async function submitStep<S extends ZodType>(
  args: Args,
  options: {
    schema: S;
    formData: FormData;
    path: string;
    body?: (value: S['_output']) => unknown;
    notice?: string;
    headers?: Record<string, string>;
  },
): Promise<ReturnType<typeof data<ActionData>>> {
  const id = interactionIdFrom(args.request);
  if (!id) throw redirect('/login');
  const submission = parseWithZod(options.formData, { schema: options.schema });
  if (submission.status !== 'success') return data<ActionData>({ result: submission.reply({ hideFields: ['password', 'new_password', 'current_password'] }) }, { status: 400 });
  try {
    const res = await api(args.request, args.context).post<InteractionResponse>(`/interactions/${id}${options.path}`, options.body ? options.body(submission.value) : submission.value, options.headers);
    return followStep(args.context, res.body, res.setCookies, options.notice);
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    if (err.code === 'INTERACTION_NOT_FOUND') throw redirect('/error?error=INTERACTION_NOT_FOUND', { status: 303 });
    const challenge = err.code === 'CHALLENGE_REQUIRED' || err.code === 'CHALLENGE_FAILED';
    if (challenge && config().TURNSTILE_SITE_KEY) webContext(args.context).allowTurnstile.value = true;
    return data<ActionData>(
      { result: submission.reply({ formErrors: [errorText(err)], hideFields: ['password', 'new_password', 'current_password'] }), challenge },
      { status: err.status >= 500 ? 503 : 400, headers: withCookies(err.setCookies) },
    );
  }
}

/** Turnstile writes its token into this field (data-response-field-name). */
export const TURNSTILE_FIELD = 'turnstile_token';

/**
 * A form that is not part of an interaction (password reset, security
 * codes): validates, posts, and returns either `ok` or the form errors.
 */
export async function submitStandalone<S extends ZodType>(
  args: Args,
  options: { schema: S; formData: FormData; path: string; body?: (value: S['_output']) => unknown; headers?: Record<string, string> },
): Promise<{ ok: true; value: S['_output']; setCookies: string[] } | { ok: false; response: ReturnType<typeof data<ActionData>> }> {
  const submission = parseWithZod(options.formData, { schema: options.schema });
  if (submission.status !== 'success') {
    return { ok: false, response: data<ActionData>({ result: submission.reply({ hideFields: ['new_password', 'code'] }) }, { status: 400 }) };
  }
  try {
    const res = await api(args.request, args.context).post(options.path, options.body ? options.body(submission.value) : submission.value, options.headers);
    return { ok: true, value: submission.value, setCookies: res.setCookies };
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    const challenge = err.code === 'CHALLENGE_REQUIRED' || err.code === 'CHALLENGE_FAILED';
    if (challenge && config().TURNSTILE_SITE_KEY) webContext(args.context).allowTurnstile.value = true;
    return {
      ok: false,
      response: data<ActionData>({ result: submission.reply({ formErrors: [errorText(err)], hideFields: ['new_password', 'code'] }), challenge }, { status: err.status >= 500 ? 503 : 400, headers: withCookies(err.setCookies) }),
    };
  }
}

/** A JSON form field (WebAuthn response); malformed input becomes null and fails server validation. */
export function jsonField(value: string): unknown {
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return null;
  }
}

const socialSchema = z.object({ csrf_token: z.string(), provider: z.enum(SOCIAL_PROVIDERS) });

/**
 * "Continue with Google / GitHub" from any sign-in or sign-up step: the
 * server returns the provider URL and the browser leaves through the
 * Continue page (a cross-origin redirect after POST is blocked by CSP).
 */
export async function startSocial(args: Args, formData: FormData): Promise<ReturnType<typeof data<ActionData & { socialError?: string }>>> {
  const parsed = socialSchema.safeParse(Object.fromEntries(formData));
  const id = interactionIdFrom(args.request);
  if (!parsed.success || !id) return data({ socialError: 'errors.socialFailed' }, { status: 400 });
  try {
    const res = await api(args.request, args.context).post<SocialStartResponse>(`/interactions/${id}/social/${parsed.data.provider}`, { csrf_token: parsed.data.csrf_token });
    return leave(args.context, res.body.redirect_to, withCookies(res.setCookies));
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    return data({ socialError: errorMessageKey(err.code) }, { status: err.status >= 500 ? 503 : 400 });
  }
}

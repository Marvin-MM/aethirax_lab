/**
 * Client for the server's private Interaction API (§17.2, §17.3).
 *
 * - Authenticated with the internal bearer secret (rotatable on the server).
 * - Forwards the browser's cookies and the real client IP / User-Agent in
 *   the trusted headers the server accepts only from this app.
 * - Returns the server's Set-Cookie headers so they reach the browser
 *   unchanged. The web app never reads session secrets, tokens or
 *   credentials: it passes form fields through and renders the result.
 */
import type { AppLoadContext } from 'react-router';
import { config } from './config.server';
import { webContext } from './load-context';

export interface ApiErrorBody {
  code: string;
  message: string;
  details?: unknown;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly setCookies: string[] = [],
    readonly details?: unknown,
  ) {
    super(message);
  }
}

export interface ApiResult<T> {
  status: number;
  body: T;
  setCookies: string[];
}

export interface ApiCaller {
  get<T>(path: string): Promise<ApiResult<T>>;
  post<T>(path: string, body?: unknown, headers?: Record<string, string>): Promise<ApiResult<T>>;
  patch<T>(path: string, body?: unknown): Promise<ApiResult<T>>;
  delete<T>(path: string, body?: unknown): Promise<ApiResult<T>>;
}

const BASE_PATH = '/internal/interaction/v1';
const TIMEOUT_MS = 10_000;

function readError(status: number, body: unknown): ApiErrorBody {
  const error = (body as { error?: Partial<ApiErrorBody> } | null)?.error;
  if (error && typeof error.code === 'string') {
    return { code: error.code, message: typeof error.message === 'string' ? error.message : '', details: error.details };
  }
  return { code: status === 429 ? 'RATE_LIMITED' : status >= 500 ? 'SERVER_ERROR' : 'REQUEST_FAILED', message: '' };
}

export function api(request: Request, loadContext: AppLoadContext): ApiCaller {
  const cfg = config();
  const context = webContext(loadContext);
  async function call<T>(method: string, path: string, body?: unknown, extra: Record<string, string> = {}): Promise<ApiResult<T>> {
    const headers: Record<string, string> = {
      authorization: `Bearer ${cfg.INTERNAL_API_SECRET}`,
      accept: 'application/json',
      'x-aethirax-client-ip': context.clientIp,
      'x-aethirax-user-agent': (request.headers.get('user-agent') ?? '').slice(0, 512),
      'x-request-id': context.requestId,
      ...extra,
    };
    const cookie = request.headers.get('cookie');
    if (cookie) headers['cookie'] = cookie;
    if (body !== undefined) headers['content-type'] = 'application/json';

    let response: Response;
    try {
      response = await fetch(`${cfg.SERVER_INTERNAL_URL}${BASE_PATH}${path}`, {
        method,
        headers,
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
        ...(body !== undefined && { body: JSON.stringify(body) }),
      });
    } catch {
      throw new ApiError(503, 'SERVICE_UNAVAILABLE', 'The sign-in service is unavailable.');
    }
    const setCookies = response.headers.getSetCookie();
    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = null;
      }
    }
    if (!response.ok) {
      const error = readError(response.status, parsed);
      throw new ApiError(response.status, error.code, error.message, setCookies, error.details);
    }
    return { status: response.status, body: parsed as T, setCookies };
  }
  return {
    get: (path) => call('GET', path),
    post: (path, body, headers) => call('POST', path, body ?? {}, headers),
    patch: (path, body) => call('PATCH', path, body ?? {}),
    delete: (path, body) => call('DELETE', path, body ?? {}),
  };
}

/** Response headers carrying the server's cookies to the browser, unchanged. */
export function withCookies(setCookies: readonly string[], init?: HeadersInit): Headers {
  const headers = new Headers(init);
  for (const cookie of setCookies) headers.append('Set-Cookie', cookie);
  return headers;
}

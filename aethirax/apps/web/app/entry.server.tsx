/**
 * Server rendering on Web Streams (`renderToReadableStream`), which runs on
 * Bun (ADR 0006). Every inline script React Router emits carries the
 * request's CSP nonce.
 */
import { isbot } from 'isbot';
import { renderToReadableStream } from 'react-dom/server';
import { I18nextProvider } from 'react-i18next';
import type { AppLoadContext, EntryContext } from 'react-router';
import { ServerRouter } from 'react-router';
import { config } from './lib/config.server';
import { createI18n, negotiateLocale } from './lib/i18n';
import { NonceProvider } from './lib/nonce';

export const streamTimeout = 5_000;

export default async function handleRequest(
  request: Request,
  status: number,
  headers: Headers,
  routerContext: EntryContext,
  loadContext: AppLoadContext,
): Promise<Response> {
  const url = new URL(request.url);
  const locale = negotiateLocale(url.searchParams.get('ui_locales'), request.headers.get('accept-language'), config().DEFAULT_LOCALE);
  const i18n = createI18n(locale);
  let failed = false;
  // Abort a render that streams for too long; the timer is cleared once it completes.
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), streamTimeout + 1_000);
  const body = await renderToReadableStream(
    <NonceProvider value={loadContext.nonce}>
      <I18nextProvider i18n={i18n}>
        <ServerRouter context={routerContext} url={request.url} nonce={loadContext.nonce} />
      </I18nextProvider>
    </NonceProvider>,
    {
      nonce: loadContext.nonce,
      signal: controller.signal,
      onError(error: unknown) {
        failed = true;
        console.error('[web] render error', error instanceof Error ? error.message : error);
      },
    },
  );
  void body.allReady.finally(() => clearTimeout(timer));
  // Crawlers get the complete document in one piece.
  if (isbot(request.headers.get('user-agent') ?? '')) await body.allReady;
  headers.set('Content-Type', 'text/html; charset=utf-8');
  return new Response(body, { status: failed ? 500 : status, headers });
}

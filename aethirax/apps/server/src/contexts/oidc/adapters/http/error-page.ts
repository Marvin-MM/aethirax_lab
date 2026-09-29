/**
 * Backend-rendered error page for authorization/logout requests that cannot
 * be answered with a redirect (unknown client, unregistered redirect URI).
 * No scripts, no external resources, never framed.
 */
import { escapeHtml } from '../../../../shared/utils/html.js';

export const ERROR_PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

export function renderOidcErrorPage(error: string, description: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Sign-in request error · Aethirax</title>
<style>
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f6f7f9; color: #1c1f24; }
  main { max-width: 32rem; margin: 12vh auto; padding: 2rem; background: #fff; border-radius: 12px; border: 1px solid #e3e6ea; }
  h1 { font-size: 1.25rem; margin: 0 0 .75rem; }
  p { line-height: 1.5; margin: .5rem 0; }
  code { background: #f0f2f5; padding: .1rem .35rem; border-radius: 4px; }
  @media (prefers-color-scheme: dark) {
    body { background: #111316; color: #e6e8eb; }
    main { background: #1a1d21; border-color: #2a2e34; }
    code { background: #262a30; }
  }
</style>
</head>
<body>
<main>
  <h1>This sign-in request can't be completed</h1>
  <p>${escapeHtml(description)}</p>
  <p>Error code: <code>${escapeHtml(error)}</code></p>
  <p>Return to the application you came from and try again. If the problem continues, contact the application's support.</p>
</main>
</body>
</html>`;
}

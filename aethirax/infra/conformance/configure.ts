/**
 * Writes the conformance-suite plan configuration (static clients, discovery,
 * browser automation for the hosted sign-in) from the E2E stack state.
 *
 *   bun infra/conformance/configure.ts <state.json> <out.json>
 */
import { readFileSync, writeFileSync } from 'node:fs';

const [statePath, outPath] = process.argv.slice(2);
if (!statePath || !outPath) throw new Error('usage: configure.ts <state.json> <out.json>');
const state = JSON.parse(readFileSync(statePath, 'utf8')) as {
  issuer: string;
  conformance: { clients: { clientId: string; clientSecret: string }[]; user: { email: string; password: string } } | null;
};
if (!state.conformance || state.conformance.clients.length < 3) throw new Error('the stack was not prepared for conformance (E2E_CONFORMANCE_REDIRECT_URI)');
const op = state.issuer;
const { user, clients } = state.conformance;

// The hosted sign-in: e-mail + password form (plain HTML; works without JavaScript).
const login = (placeholder: boolean) => ({
  task: 'Login',
  optional: true,
  match: `${op}/login*`,
  commands: [
    ...(placeholder ? [['wait', 'xpath', '//*', 10, 'Sign in', 'update-image-placeholder-optional']] : []),
    ['text', 'name', 'email', user.email, 'optional'],
    ['text', 'name', 'password', user.password, 'optional'],
    ['click', 'css', 'button[name=intent][value=password]'],
  ],
});
// After the POST, the browser leaves the origin through the Continue page.
const continuePage = {
  task: 'Continue to the client',
  optional: true,
  match: `${op}/login*`,
  commands: [['click', 'xpath', "//a[normalize-space()='Continue']", 'optional']],
};
const complete = { task: 'Verify Complete', match: '*/test/*/callback*', commands: [['wait', 'id', 'submission_complete', 10]] };
const signIn = (placeholder = false) => [{ match: `${op}/oauth/authorize*`, tasks: [login(placeholder), continuePage, complete] }];
const errorPage = [{
  comment: 'expect the OP error page (never a redirect)',
  match: `${op}/oauth/authorize*`,
  tasks: [{ task: 'Expect the error page', match: `${op}/oauth/authorize*`, commands: [['wait', 'xpath', '//*', 10, "This sign-in request can't be completed", 'update-image-placeholder']] }],
}];

const config = {
  alias: 'aethirax',
  description: 'Aethirax OpenID Provider (local conformance run)',
  server: { discoveryUrl: `${op}/.well-known/openid-configuration` },
  client: { client_id: clients[0]!.clientId, client_secret: clients[0]!.clientSecret },
  client2: { client_id: clients[1]!.clientId, client_secret: clients[1]!.clientSecret },
  // oidcc-server-client-secret-post expects a separate client per authentication method.
  client_secret_post: { client_id: clients[2]!.clientId, client_secret: clients[2]!.clientSecret },
  browser: signIn(),
  override: {
    'oidcc-prompt-login': { browser: signIn(true) },
    'oidcc-max-age-1': { browser: signIn(true) },
    'oidcc-ensure-registered-redirect-uri': { browser: errorPage },
    'oidcc-ensure-redirect-uri-in-authorization-request': { browser: errorPage },
    'oidcc-redirect-uri-query-added': { browser: errorPage },
    'oidcc-redirect-uri-query-mismatch': { browser: errorPage },
    // Request objects are not supported; the invalid redirect_uri alone gets the error page.
    'oidcc-ensure-request-object-with-redirect-uri': { browser: errorPage },
  },
};
writeFileSync(outPath, JSON.stringify(config, null, 2), { mode: 0o600 });
console.log(`[conformance] plan configuration written to ${outPath}`);

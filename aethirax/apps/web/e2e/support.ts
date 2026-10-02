/**
 * Shared end-to-end helpers: mail sink, TOTP, accessibility and CSP checks,
 * and the common sign-in flows (through the mock product, as a real
 * integration would drive them).
 */
import { createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import AxeBuilder from '@axe-core/playwright';
import { expect, test as base, type Page } from '@playwright/test';
import pg from 'pg';

export const ORIGIN = 'http://localhost:8080';
export const MOCK = 'http://localhost:4100';
const MAIL_SINK = 'http://127.0.0.1:4200';
export const PASSWORD = 'correct horse battery staple 42';
export const NEW_PASSWORD = 'a different long passphrase for e2e';

export function uniqueEmail(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}@e2e.example.test`;
}

// ---------------------------------------------------------------------------
// Mail sink
// ---------------------------------------------------------------------------
interface Mail { id: string; to: string[]; subject: string; text: string; receivedAt: string }

/** Waits for the next e-mail to `to` after `since` matching `subject`. */
export async function waitForMail(to: string, opts: { since: number; subject?: RegExp; timeoutMs?: number }): Promise<Mail> {
  const deadline = Date.now() + (opts.timeoutMs ?? 30_000);
  while (Date.now() < deadline) {
    const res = await fetch(`${MAIL_SINK}/messages?to=${encodeURIComponent(to)}`);
    const mails = (await res.json()) as Mail[];
    const match = mails.filter((m) => Date.parse(m.receivedAt) >= opts.since - 1000 && (!opts.subject || opts.subject.test(m.subject))).at(-1);
    if (match) return match;
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`no e-mail to ${to}${opts.subject ? ` matching ${opts.subject}` : ''}`);
}

export function sixDigitCode(text: string): string {
  const m = /\b(\d{6})\b/.exec(text);
  if (!m) throw new Error('no 6-digit code in e-mail');
  return m[1]!;
}

export function twelveDigitCode(text: string): string {
  const m = /\b(\d{4}[ -]?\d{4}[ -]?\d{4})\b/.exec(text);
  if (!m) throw new Error('no 12-digit code in e-mail');
  return m[1]!;
}

// ---------------------------------------------------------------------------
// TOTP (RFC 6238, SHA-1, 30 s, 6 digits)
// ---------------------------------------------------------------------------
function base32(secret: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of secret.replace(/=+$/, '').toUpperCase().replace(/\s/g, '')) bits += alphabet.indexOf(c).toString(2).padStart(5, '0');
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(bytes);
}

export function totp(secret: string, at = Date.now()): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / 30)));
  const hmac = createHmac('sha1', base32(secret)).update(counter).digest();
  const offset = hmac[hmac.length - 1]! & 0xf;
  const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, '0');
}

/** A code from the next time step: never the one already used (replay protection). */
export function nextTotp(secret: string): string {
  return totp(secret, Date.now() + 30_000);
}

// ---------------------------------------------------------------------------
// Database (time travel only; E2E database)
// ---------------------------------------------------------------------------
export async function e2eSql(sql: string, params: unknown[] = []): Promise<pg.QueryResult> {
  const env = readFileSync(resolve(import.meta.dirname, '.stack/server.env'), 'utf8');
  const url = JSON.parse(/^DATABASE_URL=(.*)$/m.exec(env)![1]!) as string;
  if (!new URL(url).pathname.endsWith('_e2e')) throw new Error('refusing a non-E2E database');
  const client = new pg.Client({ connectionString: url });
  await client.connect();
  try {
    return await client.query(sql, params);
  } finally {
    await client.end();
  }
}

// ---------------------------------------------------------------------------
// Accessibility (§17.6: WCAG 2.2 AA, zero serious or critical violations)
// ---------------------------------------------------------------------------
export async function expectAccessible(page: Page): Promise<void> {
  // axe runs as a script in the page; the no-JavaScript project renders the
  // same markup, which the JavaScript project checks.
  if (test.info().project.use.javaScriptEnabled === false) return;
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  const serious = results.violations.filter((v) => v.impact === 'serious' || v.impact === 'critical');
  expect(serious.map((v) => `${v.id}: ${v.help} (${v.nodes.map((n) => n.target.join(' ')).join(', ')})`), `axe on ${page.url()}`).toEqual([]);
}

// ---------------------------------------------------------------------------
// Fixture: no CSP or Trusted Types violation on any page
// ---------------------------------------------------------------------------
export const test = base.extend<{ cspGuard: void }>({
  cspGuard: [
    async ({ page }, use) => {
      const violations: string[] = [];
      page.on('console', (msg) => {
        const text = msg.text();
        if (/Content Security Policy|Trusted ?Type|TrustedHTML|TrustedScript/i.test(text)) violations.push(text);
      });
      page.on('pageerror', (err) => {
        if (/Trusted|Content Security Policy/i.test(err.message)) violations.push(err.message);
      });
      await use();
      expect(violations, 'CSP / Trusted Types violations').toEqual([]);
    },
    { auto: true },
  ],
});
export { expect };

// ---------------------------------------------------------------------------
// Flows
// ---------------------------------------------------------------------------
/** Submits a form whose response may be the cross-origin Continue page (meta refresh / script). */
export async function submitAndLeave(page: Page, button: ReturnType<Page['getByRole']>, targetOrigin: string): Promise<void> {
  await button.click();
  await page.waitForURL((url) => url.origin === targetOrigin, { timeout: 30_000 });
}

/** Creates an account from the mock product: signup, terms, e-mail code, back in the product. */
export async function signUpThroughMock(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto(MOCK);
  await page.getByRole('link', { name: 'Sign in with Aethirax' }).click();
  await page.waitForURL(/\/login\?interaction=/);
  await page.getByRole('link', { name: 'Create an account' }).click();
  await page.waitForURL(/\/signup\?interaction=/);
  await page.getByLabel('First name').fill('Ada');
  await page.getByLabel('Last name').fill('Tester');
  await page.getByLabel('E-mail address').fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password);
  for (const box of await page.getByRole('checkbox', { name: /I accept the/ }).all()) await box.check();
  const since = Date.now();
  await page.getByRole('button', { name: 'Create account' }).click();
  await page.waitForURL(/\/verify-email\?interaction=/);
  const mail = await waitForMail(email, { since, subject: /Verify your email/ });
  await page.getByLabel('6-digit code').fill(sixDigitCode(mail.text));
  await submitAndLeave(page, page.getByRole('button', { name: 'Verify' }), MOCK);
  await expect(page.locator('#status')).toHaveText('Signed in');
}

/** Signs in on the hosted login page (password). */
export async function fillPasswordLogin(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.getByLabel('E-mail address').fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in', exact: true }).click();
}

export async function signInThroughMock(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto(MOCK);
  await page.getByRole('link', { name: 'Sign in with Aethirax' }).click();
  await page.waitForURL(/\/login\?interaction=/);
  await page.getByLabel('E-mail address').fill(email);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await submitAndLeave(page, page.getByRole('button', { name: 'Sign in', exact: true }), MOCK);
  await expect(page.locator('#status')).toHaveText('Signed in');
}

/** Standalone hosted sign-in, landing in the account portal. */
export async function signInToPortal(page: Page, email: string, password = PASSWORD): Promise<void> {
  await page.goto('/login');
  await page.waitForURL(/\/login\?interaction=/);
  await fillPasswordLogin(page, email, password);
  await page.waitForURL(/\/account$/);
}

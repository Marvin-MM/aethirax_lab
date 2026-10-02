import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, test } from 'vitest';
import en from '../app/locales/en';
import { negotiateLocale } from '../app/lib/i18n';
import { errorMessageKey } from '../app/lib/errors';

function has(path: string): boolean {
  let node: unknown = en;
  for (const part of path.split('.')) {
    if (node && typeof node === 'object' && part in node) node = (node as Record<string, unknown>)[part];
    else return false;
  }
  return typeof node === 'string';
}

function hasPlural(path: string): boolean {
  return has(path) || (has(`${path}_one`) && has(`${path}_other`));
}

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sources(path) : /\.(tsx?|ts)$/.test(name) ? [path] : [];
  });
}

describe('i18n', () => {
  test('every static key used in the app exists in English', () => {
    const missing: string[] = [];
    for (const file of sources(join(__dirname, '../app'))) {
      for (const match of readFileSync(file, 'utf8').matchAll(/\bt\(\s*'([a-zA-Z0-9_.]+)'/g)) {
        if (!hasPlural(match[1]!)) missing.push(`${match[1]} (${file})`);
      }
    }
    expect(missing).toEqual([]);
  });

  test('every error code maps to existing copy', () => {
    for (const code of ['INVALID_CREDENTIALS', 'OTP_INVALID', 'STEP_UP_REQUIRED', 'SOMETHING_UNKNOWN']) expect(has(errorMessageKey(code))).toBe(true);
  });

  test('locale negotiation: ui_locales first, then Accept-Language, then the default', () => {
    expect(negotiateLocale('fr-CA en', null, 'en')).toBe('en');
    expect(negotiateLocale(null, 'de;q=0.9, en-GB;q=0.8', 'en')).toBe('en');
    expect(negotiateLocale(null, null, 'xx')).toBe('en');
  });
});

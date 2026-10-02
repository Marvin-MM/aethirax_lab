import { describe, expect, test } from 'vitest';
import { isCrossOrigin, safeReturnTo, stepPath } from '../app/lib/steps';

const ORIGIN = 'https://auth.example.com';

describe('step routing', () => {
  test('each step has a page, with the interaction id', () => {
    expect(stepPath('show_mfa', 'ix_abc')).toBe('/mfa?interaction=ix_abc');
    expect(stepPath('show_password_change', 'ix_abc')).toBe('/new-password?interaction=ix_abc');
    expect(stepPath('error', 'ix_abc')).toBe('/error?interaction=ix_abc');
  });
});

describe('return_to (open redirect protection)', () => {
  test.each([
    ['/account/security', '/account/security'],
    ['/account?client_id=x', '/account?client_id=x'],
  ])('keeps same-origin paths: %s', (input, expected) => {
    expect(safeReturnTo(input, ORIGIN)).toBe(expected);
  });

  test.each(['https://evil.example/x', '//evil.example/x', '/\\evil.example', 'javascript:alert(1)', '', 'account'])('rejects %s', (input) => {
    expect(safeReturnTo(input, ORIGIN)).toBeNull();
  });

  test('cross-origin detection', () => {
    expect(isCrossOrigin('https://app.example.com/cb', ORIGIN)).toBe(true);
    expect(isCrossOrigin('/account', ORIGIN)).toBe(false);
    expect(isCrossOrigin('https://auth.example.com/account', ORIGIN)).toBe(false);
  });
});

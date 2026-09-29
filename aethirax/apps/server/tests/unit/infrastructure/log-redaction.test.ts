import { describe, expect, test } from 'bun:test';
import { redactDeep, REDACTED, isSensitiveKey } from '../../../src/infrastructure/observability/redaction.js';

describe('deep log redaction', () => {
  test('redacts sensitive keys at any depth and in any casing/separator style', () => {
    const input = {
      userId: 'u1',
      body: { new_password: 'hunter2hunter2hunter2', nested: { deeper: { preAuthToken: 'pat', 'X-CSRF-Token': 'csrf' } } },
      grpc: { signed_cookie_value: 'v1.abc.sig', mfa_code: '123456' },
      payload: { otpEncrypted: { ciphertext: 'c' }, recoveryCodes: ['AAAA-BBBB'] },
      headers: { authorization: 'Bearer x', cookie: 'a=b', 'set-cookie': ['s=1'] },
    };
    const out = JSON.stringify(redactDeep(input));
    for (const secret of ['hunter2hunter2hunter2', 'pat', 'csrf', 'v1.abc.sig', '123456', '"c"', 'AAAA-BBBB', 'Bearer x', 'a=b', 's=1']) {
      expect(out).not.toContain(secret);
    }
    expect(out).toContain('"userId":"u1"');
    expect(out).toContain(REDACTED);
  });

  test('keeps error codes readable (a bare `code` key is not treated as secret)', () => {
    expect(isSensitiveKey('code')).toBe(false);
    expect(JSON.stringify(redactDeep({ err: { code: 'OTP_INVALID' } }))).toContain('OTP_INVALID');
  });

  test('handles cycles without throwing', () => {
    const a: Record<string, unknown> = { name: 'a' };
    a['self'] = a;
    expect(() => redactDeep(a)).not.toThrow();
  });
});

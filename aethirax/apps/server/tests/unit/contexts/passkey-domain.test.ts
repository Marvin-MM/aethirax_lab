import { describe, expect, test } from 'bun:test';
import { evaluateSignCount, normalizeDeviceName, toPasskeySummary, type Passkey } from '../../../src/contexts/credential/domain/passkey.js';
import { computeAssurance } from '../../../src/contexts/credential/domain/assurance.js';

describe('sign counter policy (§9.2)', () => {
  test('synced passkeys reporting 0 are fine', () => {
    expect(evaluateSignCount(0, 0)).toEqual({ kind: 'unchanged' });
  });
  test('an increasing counter advances', () => {
    expect(evaluateSignCount(4, 5)).toEqual({ kind: 'advance', next: 5 });
    expect(evaluateSignCount(0, 1)).toEqual({ kind: 'advance', next: 1 });
  });
  test('only a previously increasing counter going backwards is an anomaly', () => {
    expect(evaluateSignCount(7, 3)).toEqual({ kind: 'anomaly' });
    expect(evaluateSignCount(7, 0)).toEqual({ kind: 'anomaly' });
    expect(evaluateSignCount(7, 7)).toEqual({ kind: 'unchanged' });
  });
});

describe('passkey assurance (§9.2)', () => {
  test('UV passkey alone is AAL2 with pop+mfa; without UV it is AAL1 with pop', () => {
    expect(computeAssurance([{ method: 'passkey', userVerified: true }])).toMatchObject({ acr: 'urn:aethirax:acr:aal2', amr: ['pop', 'mfa'] });
    expect(computeAssurance([{ method: 'passkey', userVerified: false }])).toMatchObject({ acr: 'urn:aethirax:acr:aal1', amr: ['pop'] });
  });
  test('password + non-UV passkey is AAL2', () => {
    expect(computeAssurance([{ method: 'password' }, { method: 'passkey', userVerified: false }]).acr).toBe('urn:aethirax:acr:aal2');
  });
});

describe('device names and summaries', () => {
  test('control characters are stripped, length bounded, empty falls back', () => {
    expect(normalizeDeviceName('  My\u0000 phone\n ', 'x')).toBe('My phone');
    expect(normalizeDeviceName('', 'Passkey 2')).toBe('Passkey 2');
    expect(normalizeDeviceName('a'.repeat(300), 'x')).toHaveLength(100);
  });
  test('summaries expose the synced flag and no key material', () => {
    const passkey: Passkey = {
      id: 'p1', userId: 'u1', credentialId: 'cred', publicKey: new Uint8Array([1, 2]), signCount: 0, transports: [],
      aaguid: null, backupEligible: true, backupState: true, deviceName: 'Phone', createdAt: new Date(), lastUsedAt: null, revokedAt: null,
    };
    const summary = toPasskeySummary(passkey);
    expect(summary.synced).toBe(true);
    expect(JSON.stringify(summary)).not.toContain('cred');
    expect(toPasskeySummary({ ...passkey, backupState: false }).synced).toBe(false);
  });
});

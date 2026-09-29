import { describe, expect, test } from 'bun:test';
import { isLocallyBlocklisted, contextWordsFromEmail } from '../../../src/domain/value-objects/password-blocklist.js';

describe('local password blocklist', () => {
  test('rejects common passwords regardless of case and separators', () => {
    expect(isLocallyBlocklisted('Password123')).toBe(true);
    expect(isLocallyBlocklisted('correct horse battery staple')).toBe(true);
    expect(isLocallyBlocklisted('Q W E R T Y U I O P')).toBe(true);
  });

  test('rejects repetitive and sequential strings', () => {
    expect(isLocallyBlocklisted('aaaaaaaaaaaaaaaa')).toBe(true);
    expect(isLocallyBlocklisted('abcabcabcabcabc')).toBe(true);
    expect(isLocallyBlocklisted('abcdefghijklmnop')).toBe(true);
    expect(isLocallyBlocklisted('987654321')).toBe(true);
  });

  test('rejects the service name and the user\'s own identifiers (with trailing digits)', () => {
    expect(isLocallyBlocklisted('aethirax2026')).toBe(true);
    const context = contextWordsFromEmail('grace.hopper+work@example.com');
    expect(context).toContain('grace.hopper');
    expect(isLocallyBlocklisted('gracehopper1906', context)).toBe(true);
    expect(isLocallyBlocklisted('hopperhopper', context)).toBe(true);
  });

  test('accepts a long, unrelated passphrase', () => {
    expect(isLocallyBlocklisted('violet lantern drifts past quiet harbours', contextWordsFromEmail('ada@example.com'))).toBe(false);
  });
});

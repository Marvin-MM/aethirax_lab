/**
 * Local password blocklist (NIST SP 800-63B §3.1.1.2).
 *
 * Checked for EVERY new password, and the only breach defence while the
 * HaveIBeenPwned range API is unreachable. It is intentionally small and
 * pure: common passwords long enough to pass the 8/15-character minimums,
 * repetitive or sequential strings, and context-specific words (the service
 * name and the user's own identifiers).
 */

const COMMON_PASSWORDS = new Set([
  'password', 'password1', 'password12', 'password123', 'password1234', 'passw0rd', 'p@ssw0rd', 'p@ssword',
  'passwordpassword', 'mypassword', 'newpassword', 'changeme', 'changeme123', 'default123',
  '12345678', '123456789', '1234567890', '12345678910', '123456789012345', '1234567890123456',
  '87654321', '987654321', '0987654321', '11111111', '00000000', '11223344', '12341234', '123123123',
  'qwertyui', 'qwertyuiop', 'qwerty123', 'qwerty1234', 'qwertyuiop123', '1qaz2wsx', '1q2w3e4r', '1q2w3e4r5t',
  'q1w2e3r4t5', 'zaq12wsx', 'asdfghjkl', 'asdfasdf', 'zxcvbnm123', 'iloveyou', 'iloveyou1', 'iloveyou123',
  'letmein', 'letmein1', 'letmein123', 'welcome1', 'welcome123', 'admin123', 'administrator', 'superman',
  'sunshine', 'princess', 'football', 'baseball', 'starwars', 'trustno1', 'whatever', 'computer', 'internet',
  'dragon123', 'monkey123', 'master123', 'shadow123', 'michael1', 'jennifer', 'jordan23', 'liverpool',
  'chelsea1', 'arsenal1', 'manchester', 'uganda123', 'kampala123', 'correcthorsebatterystaple',
  'thequickbrownfox', 'abcdefgh', 'abcd1234', 'abc12345', 'abcdefg1', 'aa123456', 'a1b2c3d4',
]);

const SERVICE_WORDS = ['aethirax'];

function isRepetitive(value: string): boolean {
  // Whole password is one character repeated, or one short unit repeated.
  for (let unit = 1; unit <= 4; unit++) {
    if (value.length % unit !== 0 || value.length / unit < 3) continue;
    const chunk = value.slice(0, unit);
    if (chunk.repeat(value.length / unit) === value) return true;
  }
  return false;
}

function isSequential(value: string): boolean {
  if (value.length < 6) return false;
  let ascending = true;
  let descending = true;
  for (let i = 1; i < value.length; i++) {
    const diff = value.charCodeAt(i) - value.charCodeAt(i - 1);
    if (diff !== 1) ascending = false;
    if (diff !== -1) descending = false;
  }
  return ascending || descending;
}

function squash(value: string): string {
  return value.toLowerCase().replace(/[\s._-]+/g, '');
}

/**
 * Returns true when the (already NFKC-normalised) password must be rejected
 * by the local blocklist. `contextWords` are the user's own identifiers (for
 * example the e-mail local part and names); a password that is just one of
 * those, optionally with trailing digits, is rejected.
 */
export function isLocallyBlocklisted(password: string, contextWords: readonly string[] = []): boolean {
  const lower = password.toLowerCase();
  const squashed = squash(password);
  if (COMMON_PASSWORDS.has(lower) || COMMON_PASSWORDS.has(squashed)) return true;
  if (isRepetitive(lower) || isSequential(lower)) return true;

  const withoutTrailingDigits = squashed.replace(/\d+$/, '');
  const context = [...SERVICE_WORDS, ...contextWords]
    .map(squash)
    .filter((word) => word.length >= 4);
  return context.some((word) => squashed === word || withoutTrailingDigits === word || squashed === `${word}${word}`);
}

/** Context words derived from an e-mail address: the local part and its dot/plus-separated pieces. */
export function contextWordsFromEmail(email: string): string[] {
  const local = email.split('@')[0] ?? '';
  const base = local.split('+')[0] ?? local;
  return [base, ...base.split(/[._-]/)].filter(Boolean);
}

/**
 * Zod's built-in messages become i18n keys (rendered with `t`); messages
 * written in the shared schemas stay as they are.
 */
import { z } from 'zod';

z.config({
  // No `new Function` JIT (blocked by the CSP and Trusted Types).
  jitless: true,
  customError: (issue) => {
    switch (issue.code) {
      case 'invalid_type':
        return issue.input === undefined ? 'validation.required' : 'validation.invalid';
      case 'too_small':
        return issue.origin === 'string' && issue.minimum === 1 ? 'validation.required' : issue.origin === 'array' ? 'validation.selectOne' : 'validation.tooShort';
      case 'too_big':
        return 'validation.tooLong';
      case 'invalid_format':
        return issue.format === 'email' ? 'validation.email' : 'validation.invalid';
      default:
        return undefined;
    }
  },
});

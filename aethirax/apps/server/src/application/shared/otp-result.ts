import { OtpError } from '../../shared/errors/index.js';

/** Maps a failed OTP transaction result to the standard error (authenticated flows). */
export function throwForOtpFailure(reason: string | undefined): never {
  switch (reason) {
    case 'max_attempts':
      throw new OtpError('Maximum verification attempts exceeded. Please request a new code.', 'OTP_MAX_ATTEMPTS');
    case 'expired':
      throw new OtpError('Verification code has expired. Please request a new one.', 'OTP_EXPIRED');
    case 'used':
      throw new OtpError('This verification code has already been used.', 'OTP_ALREADY_USED');
    default:
      throw new OtpError('Invalid verification code.', 'OTP_INVALID');
  }
}

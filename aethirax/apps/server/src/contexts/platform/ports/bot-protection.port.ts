export type ChallengeResult = 'pass' | 'fail' | 'unavailable';

/** Server-side verification of a bot-challenge token (Cloudflare Turnstile). */
export interface IChallengeVerifier {
  verify(token: string, remoteIp: string): Promise<ChallengeResult>;
}

export type ProtectedAction = 'signup' | 'login' | 'password_reset' | 'recovery_start' | 'otp_resend' | 'security_report';

/** Adaptive challenge policy as seen by use cases (implemented by BotProtectionService). */
export interface IBotProtection {
  challengeRequired(action: ProtectedAction, ip: string, account?: string | null): Promise<boolean>;
  guard(action: ProtectedAction, input: { ip: string; account?: string | null; token?: string | null }): Promise<void>;
  recordFailure(action: ProtectedAction, ip: string, account?: string | null): Promise<void>;
}

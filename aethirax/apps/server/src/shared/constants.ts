/**
 * Application-wide constants.
 * No environment-specific values here — those live in env.ts.
 */

// ---------------------------------------------------------------------------
// OTP settings
// ---------------------------------------------------------------------------
export const OTP_DIGITS = 6;
export const OTP_EXPIRY_MINUTES = 10;
export const OTP_MAX_ATTEMPTS = 5;

// ---------------------------------------------------------------------------
// MFA (Priority 11)
// ---------------------------------------------------------------------------
export const MFA_PENDING_FACTOR_TTL_MINUTES = 10;
export const PRE_AUTH_TOKEN_TTL_SECONDS = 5 * 60;
export const PRE_AUTH_MAX_ATTEMPTS = 5;
export const STEP_UP_FRESHNESS_MINUTES = 5;
// Attempt cap for /auth/step-up password verification — without it, a
// stolen session cookie would allow unthrottled online password guessing.
export const STEP_UP_MAX_ATTEMPTS = 5;
export const STEP_UP_ATTEMPT_WINDOW_SECONDS = 15 * 60;
export const RECOVERY_CODE_COUNT = 10;

// ---------------------------------------------------------------------------
// Login / lockout (Priority 8: progressive backoff, not a flat lock — a
// flat lock lets an attacker lock out a victim by deliberately failing
// their login. Backoff escalates but always resolves; it never permanently
// blocks the legitimate owner.)
// ---------------------------------------------------------------------------
export const LOGIN_BACKOFF_THRESHOLD = 3; // attempts before any delay kicks in
export const LOGIN_BACKOFF_BASE_SECONDS = 5;
export const LOGIN_BACKOFF_MAX_SECONDS = 15 * 60; // cap — always eventually allowed
export const LOGIN_ATTEMPT_COUNT_TTL_SECONDS = 60 * 60; // rolling window for the raw failure count

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------
export const SESSION_ID_BYTES = 32; // 256 bits of randomness

// ---------------------------------------------------------------------------
// Argon2id defaults (overridable via env)
// ---------------------------------------------------------------------------
export const DEFAULT_ARGON2_MEMORY_COST = 65536; // 64 MB
export const DEFAULT_ARGON2_TIME_COST = 3;
export const DEFAULT_ARGON2_PARALLELISM = 4;

// ---------------------------------------------------------------------------
// OTP attempt tracking
// ---------------------------------------------------------------------------
export const OTP_ATTEMPT_KEY_PREFIX = 'otp_attempts';
export const SESSION_KEY_PREFIX = 'session';
export const USER_SESSIONS_KEY_PREFIX = 'user_sessions';
export const LOGIN_ATTEMPTS_KEY_PREFIX = 'login_attempts';
export const OAUTH_STATE_KEY_PREFIX = 'oauth_state';
export const KNOWN_IPS_KEY_PREFIX = 'known_ips';
export const KNOWN_IPS_TTL_SECONDS = 90 * 24 * 60 * 60; // 90 days

// ---------------------------------------------------------------------------
// Email rate limit
// ---------------------------------------------------------------------------
export const VERIFY_EMAIL_MAX_SENDS_PER_HOUR = 3;

// ---------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------
export const ENCRYPTION_ALGORITHM = 'AES-GCM';
export const ENCRYPTION_KEY_BYTES = 32; // 256 bits
export const ENCRYPTION_IV_BYTES = 12; // 96 bits for GCM

// ---------------------------------------------------------------------------
// Cookie signing
// ---------------------------------------------------------------------------
export const COOKIE_SIGNATURE_SEPARATOR = '.';

// ---------------------------------------------------------------------------
// OAuth scopes
// ---------------------------------------------------------------------------
export const GOOGLE_OAUTH_SCOPES = ['openid', 'email', 'profile'];
export const GITHUB_OAUTH_SCOPES = ['user:email', 'read:user'];

// ---------------------------------------------------------------------------
// Cleanup jobs
// ---------------------------------------------------------------------------
export const OTP_CLEANUP_INTERVAL_MS = 6 * 60 * 60 * 1000; // 6 hours
export const OTP_CLEANUP_OLDER_THAN_HOURS = 24;

// ---------------------------------------------------------------------------
// gRPC
// ---------------------------------------------------------------------------
export const GRPC_SERVICE_SECRET_HEADER = 'x-service-secret';
export const GRPC_MAX_RECEIVE_MESSAGE_LENGTH = 4 * 1024 * 1024; // 4 MB
/** Upper bound on ids per BatchGetUsers call (DoS guard). */
export const GRPC_BATCH_GET_USERS_MAX = 100;

import { z } from 'zod';

// ---------------------------------------------------------------------------
// Environment Schema — Zod v4 compatible
// Validates all required environment variables at startup.
// The service will crash immediately with a descriptive error if any are
// missing or invalid — fail fast rather than behave unexpectedly at runtime.
// ---------------------------------------------------------------------------


/** Helper to parse a boolean env var */
function envBool(def: 'true' | 'false') {
  return z.preprocess((v) => {
    if (v === 'true' || v === true) return true;
    if (v === 'false' || v === false) return false;
    return def === 'true';
  }, z.boolean());
}

/**
 * Converts empty-string env vars to `undefined` before validation.
 *
 * WHY: When an env var is present in the shell or .env file but has no value
 * (e.g. `SERVICE_SECRET_PREVIOUS=`), process.env gives us an empty string "",
 * NOT undefined. Zod's .optional() only skips validation for `undefined`, so
 * a chain like z.string().min(32).optional() still runs min(32) against ""
 * and fails. This helper normalises the empty string to undefined first so
 * the subsequent .optional() can short-circuit correctly.
 */
function optStr(schema: z.ZodString) {
  return z.preprocess((v) => (v === '' || v === undefined ? undefined : v), schema.optional());
}

function commaSeparatedAllowlist(itemSchema: z.ZodType<string>, label: string) {
  return z.string().default('').superRefine((value, ctx) => {
    for (const item of value.split(',').map((entry) => entry.trim()).filter(Boolean)) {
      if (!itemSchema.safeParse(item).success) {
        ctx.addIssue({ code: 'custom', message: `${label} contains an invalid value` });
      }
    }
  });
}

const envSchema = z.object({
  // ---- Server ---------------------------------------------------------------
  PORT: z.preprocess((v) => Number(v ?? 5000), z.number().min(1).max(65535)),
  GRPC_PORT: z.preprocess((v) => Number(v ?? 50051), z.number().min(1).max(65535)),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  SERVICE_SECRET: z.string().min(32, 'SERVICE_SECRET must be at least 32 characters'),
  SERVICE_SECRET_KEY_RING: z.string().optional(),
  // Priority 14/15: rotatable — accept either during a rotation window so
  // rotating the secret never requires a simultaneous deploy of both ends.
  SERVICE_SECRET_PREVIOUS: optStr(z.string().min(32, 'SERVICE_SECRET_PREVIOUS must be at least 32 characters')),

  // ---- gRPC mTLS (Priority 14) -----------------------------------------------
  // Interim CN/SAN allowlist with manually-issued certs — no real PKI exists
  // yet. All three paths must be set together to enable mTLS; when unset,
  // the server falls back to plaintext + shared-secret-only auth (today's
  // behavior), and per-method scope enforcement is skipped since there is
  // no verified caller identity to key it by.
  GRPC_TLS_CERT_PATH: z.string().optional(),
  GRPC_TLS_KEY_PATH: z.string().optional(),
  GRPC_TLS_CA_PATH: z.string().optional(),
  // Comma-separated cert CNs/SANs allowed to call this service at all.
  GRPC_ALLOWED_CALLER_IDENTITIES: z.string().default(''),
  // Caller identity -> allowed method names, e.g.
  // {"billing.internal":["ValidateSessionCookie","HealthCheck"]}. Default-deny:
  // with mTLS active, an allowlisted identity missing from this map can call
  // nothing. Validated here so a malformed value refuses startup.
  GRPC_METHOD_SCOPES_JSON: z.preprocess(
    (v) => {
      if (v === undefined || v === '') return undefined;
      if (typeof v !== 'string') return v;
      try { return JSON.parse(v); } catch { return v; }
    },
    z.record(z.string().min(1), z.array(z.string().min(1)).min(1)).optional(),
  ),
  // aethirax.identity.v1 TokenService: verified caller identity → OAuth client_id it acts as,
  // e.g. {"billing.svc.internal":"billing-web"}.
  GRPC_CALLER_CLIENTS_JSON: z.preprocess(
    (v) => {
      if (v === undefined || v === '') return undefined;
      if (typeof v !== 'string') return v;
      try { return JSON.parse(v); } catch { return v; }
    },
    z.record(z.string().min(1), z.string().min(1)).optional(),
  ),
  // Server-enforced maximum deadline for aethirax.identity.v1 methods.
  GRPC_MAX_DEADLINE_MS: z.coerce.number().int().min(100).max(60_000).default(10_000),

  // ---- Trust proxy (Priority 15) ---------------------------------------------
  // Comma-separated CIDRs (e.g. ingress/load-balancer ranges). X-Forwarded-For
  // is only honored when the immediate TCP peer is on this list — otherwise
  // any client could spoof their IP to dodge per-IP rate limiting or forge
  // the IP recorded in audit logs. Empty (default) means the header is never
  // trusted and the raw socket address is used everywhere.
  TRUSTED_PROXY_CIDRS: z.string().default(''),

  // ---- Database -------------------------------------------------------------
  DATABASE_URL: z.string().min(1, 'DATABASE_URL is required'),
  DB_POOL_MAX: z.preprocess((v) => Number(v ?? 3), z.number().int().min(1).max(50)),
  DB_POOL_IDLE_TIMEOUT_MS: z.preprocess((v) => Number(v ?? 60000), z.number().int().min(1000)),
  DB_POOL_CONNECTION_TIMEOUT_MS: z.preprocess((v) => Number(v ?? 5000), z.number().int().min(1000)),
  DB_POOL_MAX_LIFETIME_SECONDS: z.preprocess((v) => Number(v ?? 1800), z.number().int().min(30)),

  // ---- Redis ----------------------------------------------------------------
  REDIS_URL: z.string().default('redis://localhost:6379'),
  REDIS_PASSWORD: z.string().optional().default(''),

  // ---- Session / Cookie -----------------------------------------------------
  COOKIE_SECRET: z.string().min(32, 'COOKIE_SECRET must be at least 32 characters'),
  COOKIE_KEY_RING: z.string().optional(),
  // Priority 15: rotatable — accepted alongside COOKIE_SECRET during a
  // rotation window so existing signed cookies don't all invalidate at once.
  COOKIE_SECRET_PREVIOUS: optStr(z.string().min(32, 'COOKIE_SECRET_PREVIOUS must be at least 32 characters')),
  // Priority 9: dedicated CSRF signing key — distinct from COOKIE_SECRET so
  // a compromise of one does not compromise the other.
  CSRF_SIGNING_KEY: z.string().min(32, 'CSRF_SIGNING_KEY must be at least 32 characters'),
  CSRF_KEY_RING: z.string().optional(),
  // Priority 15: rotatable, same pattern as COOKIE_SECRET_PREVIOUS.
  CSRF_SIGNING_KEY_PREVIOUS: optStr(z.string().min(32, 'CSRF_SIGNING_KEY_PREVIOUS must be at least 32 characters')),
  COOKIE_NAME: z.string().min(1).default('aethirax_sid'),
  // Empty string = host-only cookies (no Domain attribute emitted). Set to
  // ".example.com" to share the session cookie across sibling subdomains
  // (app.example.com ↔ auth.example.com) for platform SSO.
  COOKIE_DOMAIN: z.string().default(''),
  // SameSite for the session + CSRF cookies. 'lax' (default) is correct when
  // the frontend lives on the SAME registrable domain as this service
  // (e.g. app.example.com → auth.example.com). 'none' is a TEMPORARY fallback
  // for a cross-site frontend (e.g. a different registrable domain): it forces
  // Secure and makes the cookies third-party — Safari, Firefox, and Chrome
  // incognito block third-party cookies regardless of this attribute, so
  // treat 'none' as a stopgap while moving the frontend onto the same
  // domain, never as the long-term configuration.
  COOKIE_SAMESITE: z.enum(['lax', 'strict', 'none']).default('lax'),

  // ---- Public origin / issuer (§8.2, §20) ------------------------------------
  // The single public origin of Aethirax (the OIDC issuer). Must be HTTPS in
  // production; `iss` in every token equals it exactly.
  PUBLIC_ORIGIN: z.string().url().default('http://localhost:5000').transform((v) => v.replace(/\/+$/, '')),

  // ---- SSO session classes (§7.2) ---------------------------------------------
  SESSION_STANDARD_IDLE_SECONDS: z.coerce.number().int().min(60).default(24 * 3600),
  SESSION_STANDARD_ABSOLUTE_SECONDS: z.coerce.number().int().min(60).default(7 * 24 * 3600),
  SESSION_REMEMBERED_IDLE_SECONDS: z.coerce.number().int().min(60).default(7 * 24 * 3600),
  SESSION_REMEMBERED_ABSOLUTE_SECONDS: z.coerce.number().int().min(60).default(30 * 24 * 3600),
  SESSION_ADMIN_IDLE_SECONDS: z.coerce.number().int().min(60).default(15 * 60),
  SESSION_ADMIN_ABSOLUTE_SECONDS: z.coerce.number().int().min(60).default(4 * 3600),
  // Transition window (§7.1): convert pre-remediation Redis session records on
  // first use. Remove (set false) one absolute lifetime (30 days) after deploy.
  SESSION_LEGACY_RECORD_MIGRATION: envBool('true'),
  // Decision D12: the legacy direct-login HTTP API (and its shared-domain
  // cookie) stays available until consumers migrate to OIDC. Deprecated.
  LEGACY_DIRECT_AUTH_API_ENABLED: envBool('true'),
  // Optional MaxMind GeoLite2/GeoIP2 database (City or Country) for coarse
  // session location.
  GEOIP_DB_PATH: optStr(z.string().min(1)),

  // ---- Private Interaction API (§17.3) -----------------------------------------
  // Separate listener, never routed publicly. Only the hosted web app calls it,
  // authenticated with INTERNAL_API_SECRET (rotatable) and optionally mTLS.
  INTERNAL_API_PORT: z.coerce.number().int().min(1).max(65535).default(5001),
  INTERNAL_API_HOST: z.string().min(1).default('127.0.0.1'),
  INTERNAL_API_SECRET: z.string().min(32, 'INTERNAL_API_SECRET must be at least 32 characters'),
  INTERNAL_API_SECRET_PREVIOUS: optStr(z.string().min(32)),
  INTERNAL_API_KEY_RING: z.string().optional(),
  // Identity of the hosted web app (mTLS certificate CN/SAN, or the key-ring
  // kid when only the shared secret is used). Trusted client-IP/User-Agent
  // headers are accepted only from this identity.
  WEB_APP_IDENTITY: z.string().min(1).default('web'),
  INTERACTION_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
  // Passkeys (§9): RP ID = the PUBLIC_ORIGIN host; this is the display name.
  WEBAUTHN_RP_NAME: z.string().min(1).max(64).default('Aethirax'),
  // Account lifecycle (§10). Path B waiting period: 3–7 days.
  RECOVERY_WAIT_DAYS: z.coerce.number().int().min(3).max(7).default(5),
  // HMAC key for 12-digit report / cancellation / revert codes (>= 32 chars); _RING (JSON) enables rotation.
  REPORT_CODE_HMAC_SECRET: z.string().min(32, 'REPORT_CODE_HMAC_SECRET must be at least 32 characters'),
  REPORT_CODE_HMAC_KEY_RING: z.string().optional(),

  // ---- OIDC provider (§8) --------------------------------------------------------
  // Key-encryption key for signing keys at rest (AES-256-GCM, 64 hex chars).
  // A JSON key ring (SIGNING_KEY_ENCRYPTION_KEY_RING) allows KEK rotation;
  // the interface is KMS-ready.
  SIGNING_KEY_ENCRYPTION_KEY: z.string().regex(/^[0-9a-fA-F]{64}$/, 'SIGNING_KEY_ENCRYPTION_KEY must be 64 hex characters (32 bytes)'),
  SIGNING_KEY_ENCRYPTION_KEY_ID: z.string().min(1).max(50).default('kek-1'),
  SIGNING_KEY_ENCRYPTION_KEY_RING: z.string().optional(),
  // Keyed hash (HMAC-SHA256) for client secrets: they are 256-bit random, so
  // a keyed hash is appropriate and keeps /oauth/token fast.
  CLIENT_SECRET_HMAC_KEY: z.string().min(32, 'CLIENT_SECRET_HMAC_KEY must be at least 32 characters'),
  CLIENT_SECRET_HMAC_KEY_RING: z.string().optional(),
  // Resource indicator (RFC 8707) identifying the Account API.
  ACCOUNT_API_RESOURCE: z.string().url().optional(),
  JWKS_CACHE_MAX_AGE: z.coerce.number().int().min(60).max(86400).default(3600),
  ACCESS_TOKEN_DEFAULT_TTL: z.coerce.number().int().min(300).max(3600).default(900),
  ID_TOKEN_TTL: z.coerce.number().int().min(60).max(3600).default(600),
  AUTHORIZATION_CODE_TTL_SECONDS: z.coerce.number().int().min(10).max(600).default(60),
  REFRESH_GRACE_SECONDS: z.coerce.number().int().min(0).max(60).default(10),
  // Retiring keys stay published until every token they signed has expired.
  SIGNING_KEY_RETIRE_MARGIN_SECONDS: z.coerce.number().int().min(0).default(3600),

  // ---- Argon2 ---------------------------------------------------------------
  ARGON2_MEMORY_COST: z.preprocess((v) => Number(v ?? 65536), z.number().min(8192)),
  ARGON2_TIME_COST: z.preprocess((v) => Number(v ?? 3), z.number().min(1)),
  ARGON2_PARALLELISM: z.preprocess((v) => Number(v ?? 4), z.number().min(1)),

  // ---- OTP HMAC (Priority 7) -------------------------------------------------
  // Server-side secret for HMAC-SHA256 OTP hashing. Distinct from
  // COOKIE_SECRET/ENCRYPTION_KEY — a compromise of one should not compromise
  // the others. otp_secret_kid records which key-ring entry signed a row.
  OTP_HMAC_SECRET: z.string().min(32, 'OTP_HMAC_SECRET must be at least 32 characters'),
  OTP_HMAC_KEY_RING: z.string().optional(),

  // ---- MFA (Priority 11) -----------------------------------------------------
  // Distinct from OTP_HMAC_SECRET — recovery codes bypass the second factor
  // entirely, so a compromise of one secret shouldn't compromise the other.
  RECOVERY_CODE_HMAC_SECRET: z.string().min(32, 'RECOVERY_CODE_HMAC_SECRET must be at least 32 characters'),
  RECOVERY_CODE_HMAC_KEY_RING: z.string().optional(),
  TOTP_ENCRYPTION_KEY_RING: z.string().optional(),
  MFA_TOTP_ISSUER: z.string().min(1).default('Aethirax'),

  // ---- OAuth — Google -------------------------------------------------------
  GOOGLE_CLIENT_ID: z.string().min(1, 'GOOGLE_CLIENT_ID is required'),
  GOOGLE_CLIENT_SECRET: z.string().min(1, 'GOOGLE_CLIENT_SECRET is required'),
  GOOGLE_REDIRECT_URI: z.string().min(1, 'GOOGLE_REDIRECT_URI is required'),

  // ---- OAuth — GitHub -------------------------------------------------------
  GITHUB_CLIENT_ID: z.string().min(1, 'GITHUB_CLIENT_ID is required'),
  GITHUB_CLIENT_SECRET: z.string().min(1, 'GITHUB_CLIENT_SECRET is required'),
  GITHUB_REDIRECT_URI: z.string().min(1, 'GITHUB_REDIRECT_URI is required'),

  // ---- Email (Priority 13: Resend is the only provider, dev and prod) -------
  RESEND_API_KEY: z.string().min(1, 'RESEND_API_KEY is required'),
  /** Resend API base URL. Overridden only for local end-to-end tests (a mail sink); HTTPS in production. */
  RESEND_API_URL: z.string().url().default('https://api.resend.com'),
  EMAIL_FROM_ADDRESS: z.string().email('EMAIL_FROM_ADDRESS must be a valid email'),
  EMAIL_FROM_NAME: z.string().min(1).default('Aethirax'),
  EMAIL_REPLY_TO: z.string().email().optional(),
  RESEND_WEBHOOK_SECRET: optStr(z.string().min(20)),
  OUTBOX_PAYLOAD_ENCRYPTION_KEY: optStr(
    z
      .string()
      .length(64, 'OUTBOX_PAYLOAD_ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes)')
      .regex(/^[0-9a-fA-F]{64}$/, 'OUTBOX_PAYLOAD_ENCRYPTION_KEY must be a hex string'),
  ),
  OUTBOX_PAYLOAD_KEY_RING: z.string().optional(),

  // ---- Africa's Talking (SMS) -----------------------------------------------
  AT_API_KEY: z.string().min(1, 'AT_API_KEY is required'),
  AT_USERNAME: z.string().min(1, 'AT_USERNAME is required'),
  AT_SENDER_ID: z.string().optional().default(''),

  // ---- Encryption -----------------------------------------------------------
  ENCRYPTION_KEY: z
    .string()
    .length(64, 'ENCRYPTION_KEY must be exactly 64 hex characters (32 bytes)')
    .regex(/^[0-9a-fA-F]{64}$/, 'ENCRYPTION_KEY must be a hex string'),
  ENCRYPTION_KEY_RING: z.string().optional(),

  // ---- CORS -----------------------------------------------------------------
  CORS_ORIGINS: z.string().min(1).default('http://localhost:3000'),

  // ---- Frontend URLs --------------------------------------------------------
  FRONTEND_URL: z.string().default('http://localhost:3000'),
  FRONTEND_AFTER_OAUTH_URL: z.string().default('http://localhost:3000/auth/oauth-callback'),

  // ---- Rate Limits ----------------------------------------------------------
  RATE_LIMIT_LOGIN_MAX: z.preprocess((v) => Number(v ?? 10), z.number().positive()),
  RATE_LIMIT_LOGIN_WINDOW_MS: z.preprocess((v) => Number(v ?? 900000), z.number().positive()),
  // Priority 8: third, stricter layer keyed on the (IP, account) pair —
  // slows credential stuffing against one target from one source, on top
  // of the per-IP and per-account (progressive backoff) limits.
  RATE_LIMIT_LOGIN_IP_ACCOUNT_MAX: z.preprocess((v) => Number(v ?? 5), z.number().positive()),
  RATE_LIMIT_LOGIN_IP_ACCOUNT_WINDOW_MS: z.preprocess((v) => Number(v ?? 900000), z.number().positive()),
  RATE_LIMIT_SIGNUP_MAX: z.preprocess((v) => Number(v ?? 5), z.number().positive()),
  RATE_LIMIT_SIGNUP_WINDOW_MS: z.preprocess((v) => Number(v ?? 3600000), z.number().positive()),
  RATE_LIMIT_SIGNUP_EMAIL_MAX: z.preprocess((v) => Number(v ?? 3), z.number().positive()),
  RATE_LIMIT_SIGNUP_EMAIL_WINDOW_MS: z.preprocess((v) => Number(v ?? 3600000), z.number().positive()),
  RATE_LIMIT_SIGNUP_IP_EMAIL_MAX: z.preprocess((v) => Number(v ?? 2), z.number().positive()),
  RATE_LIMIT_SIGNUP_IP_EMAIL_WINDOW_MS: z.preprocess((v) => Number(v ?? 3600000), z.number().positive()),
  RATE_LIMIT_PASSWORD_RESET_MAX: z.preprocess((v) => Number(v ?? 3), z.number().positive()),
  // §10.1 / §10.2: strict, separate limits for starting Path B recovery and
  // for the 12-digit code flows ("this wasn't me", revert, cancel).
  RATE_LIMIT_RECOVERY_START_IP_MAX: z.coerce.number().int().positive().default(10), // per hour
  RATE_LIMIT_RECOVERY_START_EMAIL_MAX: z.coerce.number().int().positive().default(3), // per 24 hours
  RATE_LIMIT_SECURITY_CODE_IP_MAX: z.coerce.number().int().positive().default(10), // per hour
  RATE_LIMIT_SECURITY_CODE_EMAIL_MAX: z.coerce.number().int().positive().default(5), // per hour
  // §11.1: Account API, per user and per client, per minute.
  RATE_LIMIT_ACCOUNT_API_USER_MAX: z.coerce.number().int().positive().default(60),
  RATE_LIMIT_ACCOUNT_API_CLIENT_MAX: z.coerce.number().int().positive().default(600),
  // §14.2 endpoint classes (sliding window, per minute).
  RATE_LIMIT_OAUTH_TOKEN_IP_MAX: z.coerce.number().int().positive().default(300),
  RATE_LIMIT_OAUTH_TOKEN_CLIENT_MAX: z.coerce.number().int().positive().default(600),
  RATE_LIMIT_OAUTH_INTROSPECT_CLIENT_MAX: z.coerce.number().int().positive().default(1200),
  RATE_LIMIT_INTERACTION_IP_MAX: z.coerce.number().int().positive().default(120),
  // §14.1: Cloudflare Turnstile (adaptive). Without a secret, challenged requests
  // fall back to the stricter limit (never fail open).
  TURNSTILE_SECRET_KEY: optStr(z.string().min(10)),
  TURNSTILE_VERIFY_URL: z.string().url().optional(),
  BOT_IP_FAILURE_THRESHOLD: z.coerce.number().int().positive().default(10),
  BOT_ACCOUNT_FAILURE_THRESHOLD: z.coerce.number().int().positive().default(5),
  BOT_VELOCITY_THRESHOLD: z.coerce.number().int().positive().default(30),
  BOT_FALLBACK_MAX: z.coerce.number().int().positive().default(5),
  // §14.6: optional comma-separated CIDRs allowed to use the Admin API (empty = any).
  ADMIN_IP_ALLOWLIST: z.string().default(''),
  // §14.7: OpenTelemetry (traces + metrics over OTLP/HTTP). Unset = disabled.
  OTEL_EXPORTER_OTLP_ENDPOINT: z.string().url().optional(),
  OTEL_SERVICE_NAME: z.string().min(1).default('aethirax-server'),
  OTEL_TRACES_SAMPLE_RATIO: z.coerce.number().min(0).max(1).default(0.1),
  // Optional MaxMind ASN database for failed-login metrics by ASN.
  GEOIP_ASN_DB_PATH: z.string().optional(),
  // §14.9: add `preload` to HSTS once the production domain is ready for the preload list.
  HSTS_PRELOAD: z.enum(['true', 'false']).default('false').transform((v) => v === 'true'),
  // §12: outbound webhooks and back-channel logout.
  // Development only: allows http:// and private/loopback targets. Refused in production.
  /**
   * OpenID conformance testing only (docs/conformance): client ids whose
   * requests may omit PKCE and nonce and which may use client_secret_post,
   * as the OpenID Foundation test plans require. Refused in production.
   */
  OIDC_CONFORMANCE_CLIENT_IDS: z.string().default(''),
  WEBHOOK_ALLOW_PRIVATE_TARGETS: z.enum(['true', 'false']).default('false').transform((v) => v === 'true'),
  WEBHOOK_TIMEOUT_MS: z.coerce.number().int().min(500).max(30000).default(5000),
  // Encrypts webhook signing secrets at rest (64 hex); falls back to ENCRYPTION_KEY. _RING enables rotation.
  WEBHOOK_SECRET_ENCRYPTION_KEY: optStr(z.string().regex(/^[0-9a-fA-F]{64}$/, 'WEBHOOK_SECRET_ENCRYPTION_KEY must be 64 hex characters')),
  WEBHOOK_SECRET_KEY_RING: z.string().optional(),
  RATE_LIMIT_PASSWORD_RESET_WINDOW_MS: z.preprocess((v) => Number(v ?? 900000), z.number().positive()),
  RATE_LIMIT_VERIFY_EMAIL_MAX: z.preprocess((v) => Number(v ?? 3), z.number().positive()),
  RATE_LIMIT_VERIFY_EMAIL_WINDOW_MS: z.preprocess((v) => Number(v ?? 3600000), z.number().positive()),
  RATE_LIMIT_VERIFY_PHONE_MAX: z.preprocess((v) => Number(v ?? 3), z.number().positive()),
  RATE_LIMIT_VERIFY_PHONE_WINDOW_MS: z.preprocess((v) => Number(v ?? 3600000), z.number().positive()),
  RATE_LIMIT_GLOBAL_MAX: z.preprocess((v) => Number(v ?? 100), z.number().positive()),
  RATE_LIMIT_GLOBAL_WINDOW_MS: z.preprocess((v) => Number(v ?? 60000), z.number().positive()),

  // ---- Audit retention --------------------------------------------------------
  // audit_logs rows themselves are immutable and retained indefinitely (they
  // are the security history). This only controls how long audit_subject_map
  // keeps a live ip_last_seen value before it's masked.
  AUDIT_IP_RETENTION_DAYS: z.preprocess((v) => Number(v ?? 90), z.number().positive()),

  // ---- Circuit Breaker ------------------------------------------------------
  CB_FAILURE_THRESHOLD: z.preprocess((v) => Number(v ?? 5), z.number().positive()),
  CB_RESET_TIMEOUT_MS: z.preprocess((v) => Number(v ?? 30000), z.number().positive()),
  CB_CALL_TIMEOUT_MS: z.preprocess((v) => Number(v ?? 5000), z.number().positive()),


  // ---- Resilience -------------------------------------------------------------
  // ALLOW_DEGRADED_MODE only affects startup tolerance: when true, the process
  // boots even if Redis is unreachable. It does NOT enable any fallback
  // authentication path — every session validation still fails closed (503)
  // until Redis is reachable. Production should leave this false so the
  // process crashes fast on a missing hard dependency instead of serving
  // a permanently-unhealthy /health/ready.
  ALLOW_DEGRADED_MODE: envBool('false'),

  // ---- Superadmin bootstrap allowlist ---------------------------------------
  // Comma-separated emails (and/or user ids) that are seeded as `superadmin`
  // (the auth-level role with every platform permission). On startup, existing
  // matching users are PROMOTED to superadmin (promote-only, never auto-demoted);
  // on signup, a matching new user is created as superadmin. This is the ONLY
  // bootstrap for platform authority — org-level roles in downstream services are
  // separate. Empty (default) means no superadmins until one is assigned in-app.
  SUPERADMIN_EMAILS: commaSeparatedAllowlist(z.string().email(), 'SUPERADMIN_EMAILS'),
  SUPERADMIN_USER_IDS: commaSeparatedAllowlist(z.string().uuid(), 'SUPERADMIN_USER_IDS'),
  OAUTH_FRONTEND_CALLBACK_URLS: z.string().default(''),
});

const refinedEnvSchema = envSchema.superRefine((env, ctx) => {
  if (env.NODE_ENV === 'production' && !env.PUBLIC_ORIGIN.startsWith('https://')) {
    ctx.addIssue({ code: 'custom', path: ['PUBLIC_ORIGIN'], message: 'PUBLIC_ORIGIN must be https:// in production' });
  }
  if (env.NODE_ENV === 'production' && env.OIDC_CONFORMANCE_CLIENT_IDS.trim()) {
    ctx.addIssue({ code: 'custom', path: ['OIDC_CONFORMANCE_CLIENT_IDS'], message: 'OIDC_CONFORMANCE_CLIENT_IDS is for conformance testing and must be empty in production' });
  }
  if (env.NODE_ENV === 'production' && !env.RESEND_API_URL.startsWith('https://')) {
    ctx.addIssue({ code: 'custom', path: ['RESEND_API_URL'], message: 'RESEND_API_URL must be https:// in production' });
  }
  if (env.NODE_ENV === 'production' && env.WEBHOOK_ALLOW_PRIVATE_TARGETS) {
    ctx.addIssue({ code: 'custom', path: ['WEBHOOK_ALLOW_PRIVATE_TARGETS'], message: 'WEBHOOK_ALLOW_PRIVATE_TARGETS must not be enabled in production' });
  }
  for (const cls of ['STANDARD', 'REMEMBERED', 'ADMIN'] as const) {
    if (env[`SESSION_${cls}_ABSOLUTE_SECONDS`] < env[`SESSION_${cls}_IDLE_SECONDS`]) {
      ctx.addIssue({ code: 'custom', path: [`SESSION_${cls}_ABSOLUTE_SECONDS`], message: 'absolute lifetime must be >= idle timeout' });
    }
  }
});

export type Env = z.infer<typeof refinedEnvSchema>;

/**
 * Validates and returns the typed environment configuration.
 * Crashes the process immediately if validation fails.
 */
export function validateEnv(): Env {
  const result = refinedEnvSchema.safeParse(process.env);

  if (!result.success) {
    console.error('❌ [Config] Environment validation failed. Refusing to start.');
    console.error('');
    const issues = result.error.issues;
    for (const issue of issues) {
      console.error(`  [${issue.path.join('.')}] ${issue.message}`);
    }
    console.error('');
    console.error('Please check your .env file against .env.example');
    process.exit(1);
  }

  return result.data;
}

// Export the validated, typed configuration singleton
export const env = validateEnv();

// Derived helpers
export const isDevelopment = env.NODE_ENV === 'development';
export const isProduction = env.NODE_ENV === 'production';
export const isTest = env.NODE_ENV === 'test';

// Parsed CORS origins list
export const corsOrigins = env.CORS_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean);

// ---- Superadmin bootstrap allowlist -----------------------------------------
// Emails/ids seeded as `superadmin` on startup (promote-only) and on signup.
// This is only the BOOTSTRAP; the effective role/permissions are then persisted
// in the RBAC tables and managed in-app.
const superadminEmails = new Set(
  env.SUPERADMIN_EMAILS.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
);
const superadminUserIds = new Set(
  env.SUPERADMIN_USER_IDS.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
);

/** True if this email/id is on the SUPERADMIN allowlist (bootstrap only). */
export function isSuperadminSeed(email?: string | null, userId?: string | null): boolean {
  if (email && superadminEmails.has(email.toLowerCase())) return true;
  if (userId && superadminUserIds.has(userId.toLowerCase())) return true;
  return false;
}

/** The configured superadmin emails (lowercased), for startup reconciliation. */
export function getSuperadminEmails(): string[] {
  return [...superadminEmails];
}
export function getSuperadminUserIds(): string[] {
  return [...superadminUserIds];
}

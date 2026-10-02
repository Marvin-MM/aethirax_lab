/**
 * Elysia HTTP server factory.
 * Assembles all plugins and route groups into a single Elysia app.
 */
import Elysia from 'elysia';
import cors from '@elysiajs/cors';
import { helmet } from 'elysia-helmet';
import { createRequestIdPlugin, createErrorHandlerPlugin } from './adapters/inbound/http/middleware/error-handler.js';
import { createSessionPlugin } from './adapters/inbound/http/middleware/session.middleware.js';
import { createCsrfPlugin } from './adapters/inbound/http/middleware/csrf.middleware.js';
import { createGlobalAuthRateLimitPlugin } from './adapters/inbound/http/middleware/global-auth-rate-limit.middleware.js';
import { createAuthRoutes } from './adapters/inbound/http/routes/auth.routes.js';
import { createVerificationRoutes } from './adapters/inbound/http/routes/verification.routes.js';
import { createPasswordRoutes } from './adapters/inbound/http/routes/password.routes.js';
import { createOAuthRoutes } from './adapters/inbound/http/routes/oauth.routes.js';
import { createProfileRoutes } from './adapters/inbound/http/routes/profile.routes.js';
import { createMfaRoutes } from './adapters/inbound/http/routes/mfa.routes.js';
import { createHealthRoutes } from './adapters/inbound/http/routes/health.routes.js';
import { createAdminRoutes } from './adapters/inbound/http/routes/admin.routes.js';
import { createTrustedProxyChecker } from './shared/utils/client-ip.js';
import type { Container } from './infrastructure/container.js';
import type { Env } from './infrastructure/config/env.js';
import { logger } from './infrastructure/logger.js';
import { resolveKeyRing } from './shared/crypto/key-ring.js';
import { createLegacyApiPlugin } from './adapters/inbound/http/middleware/legacy-api.middleware.js';
import { createInteractionApi } from './contexts/oidc/adapters/http/interaction-api.js';
import { createOidcRoutes, OIDC_PATH_PREFIXES } from './contexts/oidc/adapters/http/oidc-routes.js';
import { createAccountPortalApi } from './contexts/account/adapters/http/account-portal-api.js';
import { createTracingPlugin } from './adapters/inbound/http/middleware/tracing.middleware.js';
import { ACCOUNT_API_PREFIX, createAccountApi } from './contexts/account/adapters/http/account-api.js';
import { ADMIN_API_PREFIX, createAdminApi } from './contexts/admin/adapters/http/admin-api.js';
import { createResendWebhookRoutes } from './adapters/inbound/http/routes/resend-webhook.routes.js';
import { getPrismaClient } from './adapters/outbound/persistence/prisma-client.js';

// The return type uses any because Elysia's plugin composition
// produces a type too specific for the bare Elysia<""> return type.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function createHttpServer(env: Env, container: Container): Elysia<any> {
  const serviceSecretKeyRing = resolveKeyRing({
    ringJson: env.SERVICE_SECRET_KEY_RING,
    currentSecret: env.SERVICE_SECRET,
    previousSecret: env.SERVICE_SECRET_PREVIOUS,
  });
  // X-Forwarded-For is only trusted from our own ingress/LB — see
  // shared/utils/client-ip.ts module doc.
  const isTrustedProxy = createTrustedProxyChecker(
    env.TRUSTED_PROXY_CIDRS.split(',').map((s) => s.trim()).filter(Boolean),
  );
  const cookies = container.sessionCookies;
  const productOrigins = env.CORS_ORIGINS.split(',').map((o) => o.trim()).filter(Boolean);
  // State-changing cookie-authenticated requests may come from the
  // configured product origins (legacy API) or from Aethirax itself.
  const allowedOrigins = [...new Set([...productOrigins, env.PUBLIC_ORIGIN])];

  const app = new Elysia()
    // --- Tracing first, so every request (including rejected ones) gets a span (§14.7) ---
    .use(createTracingPlugin())
    // --- Security headers (helmet) ---
    .use(helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameAncestors: ["'none'"],
          baseUri: ["'none'"],
          upgradeInsecureRequests: [],
        },
      },
      crossOriginEmbedderPolicy: false, // Allow OAuth provider redirects
      // §14.9: HSTS (preload only once the domain is ready), nosniff, referrer policy.
      hsts: { maxAge: 63_072_000, includeSubDomains: true, preload: env.HSTS_PRELOAD },
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    }))
    // --- CORS (legacy API consumers only; OIDC endpoints use redirects) ---
    .use(
      cors({
        origin: productOrigins,
        credentials: true,
        methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID', 'X-Service-Secret', 'X-CSRF-Token'],
        exposeHeaders: ['X-Request-ID'],
      }),
    )
    // --- Global middleware ---
    .use(createRequestIdPlugin())
    .use(createErrorHandlerPlugin())
    .use(createLegacyApiPlugin({
      enabled: env.LEGACY_DIRECT_AUTH_API_ENABLED,
      isEngaged: (key) => container.killSwitches.isEngaged(key),
      interactionCookieName: container.sessionCookies.interactionCookieName,
      migrationGuideUrl: `${env.PUBLIC_ORIGIN}/docs/integration-guide#migrating-from-the-legacy-cookie-validation-path`,
    }))
    .use(createResendWebhookRoutes({
      prisma: getPrismaClient(),
      ...(env.RESEND_WEBHOOK_SECRET && { webhookSecret: env.RESEND_WEBHOOK_SECRET }),
    }))
    .use(
      createGlobalAuthRateLimitPlugin({
        rateLimiter: container.rateLimiter,
        max: env.RATE_LIMIT_GLOBAL_MAX,
        windowMs: env.RATE_LIMIT_GLOBAL_WINDOW_MS,
        isTrustedProxy,
      }),
    )
    // --- Session derive (makes `auth` available to all routes) ---
    .use(createSessionPlugin({
      validateCookie: container.validateSessionCookieUseCase,
      accountState: container.accountStateService,
      cookies,
    }))
    // --- CSRF (reads `auth` from the session plugin — registered after it) ---
    // Admin API: own cookie, own CSRF (session-bound token + exact Origin).
    .use(createCsrfPlugin({ cookies, allowedOrigins, exemptPathPrefixes: [...OIDC_PATH_PREFIXES, `${ACCOUNT_API_PREFIX}/`, `${ADMIN_API_PREFIX}/`] }))
    // --- Admin API v1 (§14.6) ---
    .use(createAdminApi({
      publicOrigin: env.PUBLIC_ORIGIN,
      isAllowedIp: env.ADMIN_IP_ALLOWLIST.trim()
        ? createTrustedProxyChecker(env.ADMIN_IP_ALLOWLIST.split(',').map((s) => s.trim()).filter(Boolean))
        : null,
      isTrustedProxy,
      cookies,
      sessions: container.sessionService,
      users: container.userRepo,
      csrfKeyRing: container.csrfKeyRing,
      stepUp: container.stepUpUseCase,
      passkeys: container.passkeyService,
      clients: container.oidc.clients,
      registration: container.oidc.registration,
      webhooks: container.events.subscriptions,
      webhookRepo: container.events.subscriptionRepo,
      signingKeys: container.oidc.signingKeys,
      revocation: container.oidc.revocation,
      killSwitches: container.killSwitches,
      recovery: container.lifecycle.recovery,
      queries: container.adminQueries,
      auditChain: container.auditChainVerifier,
      idempotency: container.idempotencyStore,
      audit: container.auditRepo,
    }))
    // --- Account API (§11): bearer tokens only ---
    .use(createAccountApi({
      resource: env.ACCOUNT_API_RESOURCE ?? null,
      service: container.accountApiService,
      tokens: container.oidc.queries,
      rateLimiter: container.rateLimiter,
      limits: { perUserPerMinute: env.RATE_LIMIT_ACCOUNT_API_USER_MAX, perClientPerMinute: env.RATE_LIMIT_ACCOUNT_API_CLIENT_MAX },
      isTrustedProxy,
      features: container.killSwitches,
    }))
    // --- OIDC provider (§8) ---
    .use(createOidcRoutes({
      issuer: container.oidc.issuer,
      jwksMaxAgeSeconds: env.JWKS_CACHE_MAX_AGE,
      authorization: container.oidc.authorization,
      tokens: container.oidc.tokens,
      queries: container.oidc.queries,
      logout: container.oidc.logout,
      authenticator: container.oidc.authenticator,
      signer: container.oidc.signingKeys,
      cookies,
      validateCookie: container.validateSessionCookieUseCase,
      isTrustedProxy,
      rateLimiter: container.rateLimiter,
      limits: {
        tokenPerIp: env.RATE_LIMIT_OAUTH_TOKEN_IP_MAX,
        tokenPerClient: env.RATE_LIMIT_OAUTH_TOKEN_CLIENT_MAX,
        introspectPerClient: env.RATE_LIMIT_OAUTH_INTROSPECT_CLIENT_MAX,
      },
      features: container.killSwitches,
      conformanceMode: env.OIDC_CONFORMANCE_CLIENT_IDS.trim() !== '',
    }))
    // --- Health routes (public) ---
    .use(
      createHealthRoutes({
        healthCheckUseCase: container.healthCheckUseCase,
        serviceSecret: serviceSecretKeyRing,
        emailOutboxRepo: container.emailOutboxRepo,
      }),
    )
    // --- LEGACY direct-auth API (deprecated, D12) ---
    .group('/api/v1/auth', (app) =>
      app
        .use(
          createAuthRoutes({
            signupUseCase: container.signupUseCase,
            loginUseCase: container.loginUseCase,
            logoutUseCase: container.logoutUseCase,
            logoutAllUseCase: container.logoutAllUseCase,
            stepUpUseCase: container.stepUpUseCase,
            verifyMfaChallengeUseCase: container.verifyMfaChallengeUseCase,
            cookies,
            isTrustedProxy,
            bot: container.botProtection,
          }),
        )
        .use(
          createPasswordRoutes({
            requestPasswordReset: container.requestPasswordResetUseCase,
            idempotency: container.idempotencyStore,
            bot: container.botProtection,
            confirmPasswordReset: container.confirmPasswordResetUseCase,
            changePassword: container.changePasswordUseCase,
            isTrustedProxy,
            cookies,
          }),
        )
        .use(
          createVerificationRoutes({
            sendEmailVerification: container.sendEmailVerificationUseCase,
            confirmEmailVerification: container.confirmEmailVerificationUseCase,
            sendPhoneVerification: container.sendPhoneVerificationUseCase,
            confirmPhoneVerification: container.confirmPhoneVerificationUseCase,
            idempotency: container.idempotencyStore,
            bot: container.botProtection,
            isTrustedProxy,
          }),
        )
        .use(
          createOAuthRoutes({
            oauthAuthorize: container.oauthAuthorizeUseCase,
            oauthCallback: container.oauthCallbackUseCase,
            verifyMfaChallenge: container.verifyMfaChallengeUseCase,
            frontendAfterOAuthUrl: env.FRONTEND_AFTER_OAUTH_URL,
            allowedFrontendCallbackUrls: [...new Set([env.FRONTEND_AFTER_OAUTH_URL, ...env.OAUTH_FRONTEND_CALLBACK_URLS.split(',').map((value) => value.trim()).filter(Boolean)])],
            cookies,
            legacyCookieDomain: env.COOKIE_DOMAIN,
            isTrustedProxy,
            hosted: {
              publicOrigin: env.PUBLIC_ORIGIN,
              interactions: container.interactionService,
              signIn: container.signInFlow,
              legacyFlowsAllowed: async () => env.LEGACY_DIRECT_AUTH_API_ENABLED && !(await container.killSwitches.isEngaged('legacy_direct_auth_api')),
            },
          }),
        )
        .use(
          createProfileRoutes({
            getProfile: container.getProfileUseCase,
            updateProfile: container.updateProfileUseCase,
            updatePhone: container.updatePhoneUseCase,
            sendPhoneVerification: container.sendPhoneVerificationUseCase,
            requestEmailChange: container.requestEmailChangeUseCase,
            completeEmailChange: container.completeEmailChangeUseCase,
            listSessions: container.listSessionsUseCase,
            revokeSession: container.revokeSessionUseCase,
            isTrustedProxy,
            cookies,
          }),
        )
        .use(
          createMfaRoutes({
            setupTotp: container.setupTotpUseCase,
            activateTotp: container.activateTotpUseCase,
            disableMfa: container.disableMfaUseCase,
            regenerateRecoveryCodes: container.regenerateRecoveryCodesUseCase,
            isTrustedProxy,
          }),
        ),
    )
    // --- LEGACY platform admin (RBAC) routes (deprecated, D12) ---
    .group('/api/v1', (app) => app.use(createAdminRoutes({ rbac: container.rbacService, auditRepo: container.auditRepo, isTrustedProxy })))
    // --- Not found handler ---
    .all('*', ({ set }) => {
      set.status = 404;
      return { success: false, error: { code: 'NOT_FOUND', message: 'Route not found' } };
    });

  if (env.NODE_ENV === 'development') {
    logger.debug('[HTTP] Routes registered');
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return app as unknown as Elysia<any>;
}

/**
 * The private Interaction API app (served on INTERNAL_API_PORT only).
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function createInternalServer(env: Env, container: Container): Elysia<any> {
  return createInteractionApi({
    internalSecret: container.internalApiKeyRing,
    webAppIdentity: env.WEB_APP_IDENTITY,
    interactions: container.interactionService,
    signIn: container.signInFlow,
    cookies: container.sessionCookies,
    validateCookie: container.validateSessionCookieUseCase,
    interactionTtlSeconds: env.INTERACTION_TTL_SECONDS,
    logout: container.oidc.logout,
    clients: container.oidc.clients,
    lifecycle: { recovery: container.lifecycle.recovery, reports: container.lifecycle.reports },
    rateLimiter: container.rateLimiter,
    perIpPerMinute: env.RATE_LIMIT_INTERACTION_IP_MAX,
    idempotency: container.idempotencyStore,
    social: { authorize: container.oauthAuthorizeUseCase, providers: container.socialProviders },
    passwordReset: { request: container.requestPasswordResetUseCase, confirm: container.confirmPasswordResetUseCase },
    bot: container.botProtection,
    accountPortal: (authenticateCaller) => createAccountPortalApi({
      authenticateCaller,
      cookies: container.sessionCookies,
      validateCookie: container.validateSessionCookieUseCase,
      sessions: container.sessionService,
      users: container.userRepo,
      csrfKeyRing: container.csrfKeyRing,
      passkeys: container.passkeyService,
      inventory: container.secondFactorInventory,
      recoveryCodes: container.recoveryCodeRepo,
      stepUp: container.stepUpUseCase,
      setupTotp: container.setupTotpUseCase,
      activateTotp: container.activateTotpUseCase,
      disableTotp: container.disableMfaUseCase,
      regenerateRecoveryCodes: container.regenerateRecoveryCodesUseCase,
      deletion: container.lifecycle.deletion,
      audit: container.auditRepo,
      accountViews: container.accountApiService,
      updateProfile: container.updateProfileUseCase,
      changePassword: container.changePasswordUseCase,
      recoveryEmail: container.recoveryEmailService,
      recoveryRequests: container.recoveryRequestRepo,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    }) as unknown as Elysia<any>,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
  }) as unknown as Elysia<any>;
}

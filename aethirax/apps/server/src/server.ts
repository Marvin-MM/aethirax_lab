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
import { createResendWebhookRoutes } from './adapters/inbound/http/routes/resend-webhook.routes.js';
import { getPrismaClient } from './adapters/outbound/persistence/prisma-client.js';

// The return type uses any because Elysia's plugin composition
// produces a type too specific for the bare Elysia<""> return type.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function createHttpServer(env: Env, container: Container): Elysia<any> {
  // The __Host- cookie prefix requires Secure, which requires HTTPS —
  // browsers reject it over plain HTTP, so local dev keeps the bare name.
  const cookieSecure = env.NODE_ENV !== 'development';
  const cookieKeyRing = resolveKeyRing({
    ringJson: env.COOKIE_KEY_RING,
    currentSecret: env.COOKIE_SECRET,
    previousSecret: env.COOKIE_SECRET_PREVIOUS,
  });
  const csrfKeyRing = resolveKeyRing({
    ringJson: env.CSRF_KEY_RING,
    currentSecret: env.CSRF_SIGNING_KEY,
    previousSecret: env.CSRF_SIGNING_KEY_PREVIOUS,
  });
  const serviceSecretKeyRing = resolveKeyRing({
    ringJson: env.SERVICE_SECRET_KEY_RING,
    currentSecret: env.SERVICE_SECRET,
    previousSecret: env.SERVICE_SECRET_PREVIOUS,
  });
  // Priority 15: X-Forwarded-For is only trusted from our own ingress/LB —
  // see shared/utils/client-ip.ts module doc.
  const isTrustedProxy = createTrustedProxyChecker(
    env.TRUSTED_PROXY_CIDRS.split(',').map((s) => s.trim()).filter(Boolean),
  );

  const app = new Elysia()
    // --- Security headers (helmet) ---
    .use(helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          objectSrc: ["'none'"],
          upgradeInsecureRequests: [],
        },
      },
      crossOriginEmbedderPolicy: false, // Allow OAuth provider redirects
    }))
    // --- CORS ---
    .use(
      cors({
        origin: env.CORS_ORIGINS.split(',').map((o) => o.trim()),
        credentials: true,
        methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization', 'X-Request-ID', 'X-Service-Secret', 'X-CSRF-Token'],
        exposeHeaders: ['X-Request-ID'],
      }),
    )
    // --- Global middleware ---
    .use(createRequestIdPlugin())
    .use(createErrorHandlerPlugin())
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
    // --- Session derive (makes auth available to all routes) ---
    .use(
      createSessionPlugin(
        container.sessionStore,
        env.COOKIE_NAME,
        cookieKeyRing,
        env.SESSION_TTL_DAYS * 24 * 60 * 60,
        cookieSecure,
        env.COOKIE_DOMAIN,
        env.COOKIE_SAMESITE,
        undefined,
        async (userId) => (await container.accountStateService.get(userId))?.isActive === true,
      ),
    )
    // --- CSRF derive (reads `auth` from the session plugin above —
    // must be registered after it) ---
    .use(
      createCsrfPlugin({
        csrfSigningKey: csrfKeyRing,
        secure: cookieSecure,
        allowedOrigins: env.CORS_ORIGINS.split(',').map((o) => o.trim()),
        anonymousCookieTtlSeconds: 60 * 60,
        cookieDomain: env.COOKIE_DOMAIN,
        sameSite: env.COOKIE_SAMESITE,
      }),
    )
    // --- Health routes (public) ---
    .use(
      createHealthRoutes({
        healthCheckUseCase: container.healthCheckUseCase,
        serviceSecret: serviceSecretKeyRing,
        emailOutboxRepo: container.emailOutboxRepo,
      }),
    )
    // --- Auth routes (public — signup/login do not require session) ---
    .group('/api/v1/auth', (app) =>
      app
        .use(
          createAuthRoutes({
            signupUseCase: container.signupUseCase,
            loginUseCase: container.loginUseCase,
            logoutUseCase: container.logoutUseCase,
            logoutAllUseCase: container.logoutAllUseCase,
            refreshSessionUseCase: container.refreshSessionUseCase,
            stepUpUseCase: container.stepUpUseCase,
            verifyMfaChallengeUseCase: container.verifyMfaChallengeUseCase,
            cookieName: env.COOKIE_NAME,
            cookieSecret: cookieKeyRing,
            cookieDomain: env.COOKIE_DOMAIN,
            cookieSameSite: env.COOKIE_SAMESITE,
            csrfSigningKey: csrfKeyRing,
            sessionTtlDays: env.SESSION_TTL_DAYS,
            rememberMeTtlDays: env.SESSION_REMEMBER_TTL_DAYS,
            isTrustedProxy,
          }),
        )
        .use(
          createPasswordRoutes({
            requestPasswordReset: container.requestPasswordResetUseCase,
            confirmPasswordReset: container.confirmPasswordResetUseCase,
            changePassword: container.changePasswordUseCase,
            isTrustedProxy,
            cookieName: env.COOKIE_NAME,
            cookieSecret: cookieKeyRing,
            cookieDomain: env.COOKIE_DOMAIN,
            cookieSameSite: env.COOKIE_SAMESITE,
            csrfSigningKey: csrfKeyRing,
          }),
        )
        .use(
          createVerificationRoutes({
            sendEmailVerification: container.sendEmailVerificationUseCase,
            confirmEmailVerification: container.confirmEmailVerificationUseCase,
            sendPhoneVerification: container.sendPhoneVerificationUseCase,
            confirmPhoneVerification: container.confirmPhoneVerificationUseCase,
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
            cookieName: env.COOKIE_NAME,
            cookieSecret: cookieKeyRing,
            cookieDomain: env.COOKIE_DOMAIN,
            cookieSameSite: env.COOKIE_SAMESITE,
            csrfSigningKey: csrfKeyRing,
            sessionTtlDays: env.SESSION_TTL_DAYS,
            rememberMeTtlDays: env.SESSION_REMEMBER_TTL_DAYS,
            isTrustedProxy,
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
            cookieName: env.COOKIE_NAME,
            cookieSecret: cookieKeyRing,
            cookieDomain: env.COOKIE_DOMAIN,
            cookieSameSite: env.COOKIE_SAMESITE,
            csrfSigningKey: csrfKeyRing,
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
    // --- Platform admin routes (session + permission gated) ---
    .group('/api/v1', (app) => app.use(createAdminRoutes({ rbac: container.rbacService, auditRepo: container.auditRepo, isTrustedProxy })))
    // --- Not found handler ---
    .all('*', ({ set }) => {
      set.status = 404;
      return { success: false, error: { code: 'NOT_FOUND', message: 'Route not found' } };
    });

  // Log registered routes in development
  if (env.NODE_ENV === 'development') {
    logger.debug('[HTTP] Routes registered');
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return app as unknown as Elysia<any>;
}

/**
 * Legacy regression harness (decision D12).
 *
 * Boots the REAL HTTP app on an ephemeral port and the REAL gRPC server,
 * wired by the production composition root against the test Postgres and
 * test Redis. Only adapters that reach third-party networks are replaced:
 * the HIBP breach checker and the SMS sender (captured).
 *
 * Every test file creates its own harness and its own users (unique emails),
 * so files can run in any order.
 */
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import { LEGACY_AUTH_PROTO, PROTO_ROOT } from '@aethirax/proto';
import type Redis from 'ioredis';
import { validateEnv, type Env } from '../../src/infrastructure/config/env.js';
import { initRedis, disconnectRedis } from '../../src/adapters/outbound/cache/redis-client.js';
import { getPrismaClient, disconnectPrisma } from '../../src/adapters/outbound/persistence/prisma-client.js';
import { createContainer, type Container } from '../../src/infrastructure/container.js';
import { createHttpServer, createInternalServer } from '../../src/server.js';
import { createGrpcServer, shutdownGrpcServer } from '../../src/adapters/inbound/grpc/grpc-server.js';
import { createGrpcHandlers } from '../../src/adapters/inbound/grpc/grpc-handlers.js';
import { resolveKeyRing } from '../../src/shared/crypto/key-ring.js';
import { decryptOutboxSecret } from '../../src/adapters/outbound/notification/outbox-payload-crypto.js';
import { generateSync as generateTotp } from 'otplib';
import type { IOAuthProvider, OAuthUserProfile } from '../../src/ports/outbound/index.js';
import type { OAuthProvider } from '../../src/shared/types/index.js';
import { registerSecret, registerSecretsIn } from '../helpers/secret-registry.js';

/**
 * Stub social identity provider. The authorization `code` handed to the
 * callback is base64url(JSON profile), so each test decides which identity
 * the provider "returns" without any network access.
 */
export function stubOAuthProviderFactory(provider: OAuthProvider): IOAuthProvider {
  return {
    providerName: provider,
    async generateAuthorizationParams() {
      const state = crypto.randomUUID();
      const nonce = crypto.randomUUID();
      return {
        codeVerifier: 'stub-verifier',
        codeChallenge: 'stub-challenge',
        state,
        nonce,
        authUrl: `https://idp.invalid/${provider}/authorize?state=${state}`,
      };
    },
    async exchangeCode(code: string) {
      const profile = JSON.parse(Buffer.from(code, 'base64url').toString('utf8')) as OAuthUserProfile;
      return { accessToken: 'stub-access-token', refreshToken: null, expiresAt: null, verifiedIdTokenProfile: profile };
    },
    async getUserProfile(): Promise<OAuthUserProfile> {
      throw new Error('not used: the stub always returns a verified ID-token profile');
    },
  };
}

export function stubOAuthCode(profile: OAuthUserProfile): string {
  return Buffer.from(JSON.stringify(profile), 'utf8').toString('base64url');
}

export const STRONG_PASSWORD = 'correct horse battery staple 42';
export const OTHER_STRONG_PASSWORD = 'another long passphrase for tests';

export interface SentSms {
  phoneNumber: string;
  otp: string;
}

export interface HttpResponse {
  status: number;
  headers: Headers;
  body: unknown;
  setCookies: string[];
}

/** Minimal cookie jar: name → value, updated from Set-Cookie headers. */
export class CookieJar {
  private readonly cookies = new Map<string, string>();

  absorb(setCookies: string[]): void {
    for (const header of setCookies) {
      const [pair, ...attrs] = header.split(';');
      const eq = pair!.indexOf('=');
      const name = pair!.slice(0, eq).trim();
      const value = pair!.slice(eq + 1).trim();
      if (value && attrs.some((a) => a.trim().toLowerCase() === 'httponly')) registerSecret(`cookie:${name}`, value);
      const maxAgeZero = attrs.some((a) => a.trim().toLowerCase() === 'max-age=0');
      if (!value || maxAgeZero) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  get(name: string): string | undefined {
    return this.cookies.get(name);
  }

  set(name: string, value: string): void {
    this.cookies.set(name, value);
  }

  delete(name: string): void {
    this.cookies.delete(name);
  }

  header(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }

  csrfToken(): string | undefined {
    for (const [name, value] of this.cookies) {
      if (name === 'csrf' || name.endsWith('-csrf') || name.endsWith('_csrf')) return value;
    }
    return undefined;
  }
}

export interface Harness {
  env: Env;
  container: Container;
  redis: Redis;
  baseUrl: string;
  origin: string;
  sms: SentSms[];
  grpcTarget: string;
  /** Calls the private Interaction API as the hosted web app would (internal secret, forwarded cookies, trusted headers). */
  internal(method: string, path: string, opts?: { jar?: CookieJar; body?: unknown; secret?: string | null; clientIp?: string; userAgent?: string }): Promise<HttpResponse>;
  internalBaseUrl: string;
  /** Sends an HTTP request as a browser would (Origin, cookies, CSRF header on mutations). */
  http(method: string, path: string, opts?: { jar?: CookieJar; body?: unknown; headers?: Record<string, string>; csrf?: boolean; origin?: string | null }): Promise<HttpResponse>;
  /** Creates a jar with an anonymous CSRF token (GET /api/v1/auth/csrf). */
  newBrowser(): Promise<CookieJar>;
  /** Latest OTP e-mailed to `to` for `template`, decrypted from the outbox. */
  latestEmailOtp(to: string, template?: string): Promise<string>;
  /** Signs up and verifies a fresh user; returns the logged-in jar. */
  createVerifiedUser(prefix: string, password?: string): Promise<{ jar: CookieJar; email: string; userId: string }>;
  grpcCall<T = Record<string, unknown>>(method: string, request: Record<string, unknown>, opts?: { secret?: string | null }): Promise<T>;
  totpNow(secret: string): string;
  close(): Promise<void>;
}

/** Interaction responses carry the client redirect (with the code) in `step.location`. */
function registerRedirectCode(body: unknown): void {
  const location = (body as { step?: { location?: unknown } } | null)?.step?.location;
  if (typeof location === 'string' && location.includes('code=')) {
    try {
      registerSecret('authorization_code', new URL(location).searchParams.get('code'));
    } catch {
      // not a URL
    }
  }
}

function uniqueEmail(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}@regression.test`;
}

export async function startHarness(): Promise<Harness> {
  const env = validateEnv();
  const redis = initRedis(env.REDIS_URL);
  await new Promise<void>((resolve, reject) => {
    if (redis.status === 'ready') return resolve();
    redis.once('ready', () => resolve());
    redis.once('error', reject);
  });

  const sms: SentSms[] = [];
  const container = await createContainer(env, redis, {
    breachChecker: { check: async () => 'safe' },
    smsSender: { sendOtp: async (phoneNumber, otp) => { sms.push({ phoneNumber, otp }); } },
    oauthProviderFactory: stubOAuthProviderFactory,
  });
  await container.rbacService.seedAndReconcile();
  await container.oidc.signingKeys.ensureActiveKey();

  const app = createHttpServer(env, container);
  app.listen({ port: 0, hostname: '127.0.0.1' });
  const baseUrl = `http://127.0.0.1:${app.server!.port}`;
  const internalApp = createInternalServer(env, container);
  internalApp.listen({ port: 0, hostname: '127.0.0.1' });
  const internalBaseUrl = `http://127.0.0.1:${internalApp.server!.port}`;
  const origin = env.CORS_ORIGINS.split(',')[0]!.trim();

  const serviceSecret = resolveKeyRing({
    ringJson: env.SERVICE_SECRET_KEY_RING,
    currentSecret: env.SERVICE_SECRET,
    previousSecret: env.SERVICE_SECRET_PREVIOUS,
  });
  const { server: grpcServer, port: grpcPort } = await createGrpcServer(
    0,
    { serviceSecret, allowedCallerIdentities: [] },
    createGrpcHandlers(container),
  );
  const grpcTarget = `127.0.0.1:${grpcPort}`;
  const definition = protoLoader.loadSync(LEGACY_AUTH_PROTO, {
    keepCase: true, longs: String, enums: String, defaults: true, oneofs: true, includeDirs: [PROTO_ROOT],
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const pkg = grpc.loadPackageDefinition(definition) as any;
  const grpcClient = new pkg.auth.AuthService(grpcTarget, grpc.credentials.createInsecure());

  const outboxKeyRing = resolveKeyRing({
    ringJson: env.OUTBOX_PAYLOAD_KEY_RING,
    currentSecret: env.OUTBOX_PAYLOAD_ENCRYPTION_KEY ?? env.ENCRYPTION_KEY,
  });
  const prisma = getPrismaClient();

  const harness: Harness = {
    env,
    container,
    redis,
    baseUrl,
    origin,
    sms,
    grpcTarget,
    internalBaseUrl,

    async internal(method, path, opts = {}) {
      const headers: Record<string, string> = {
        'x-aethirax-client-ip': opts.clientIp ?? '198.51.100.23',
        'x-aethirax-user-agent': opts.userAgent ?? 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36',
      };
      const secret = opts.secret === undefined ? env.INTERNAL_API_SECRET : opts.secret;
      if (secret !== null) headers['authorization'] = `Bearer ${secret}`;
      const cookie = opts.jar?.header();
      if (cookie) headers['cookie'] = cookie;
      let body: string | undefined;
      if (opts.body !== undefined) {
        headers['content-type'] = 'application/json';
        body = JSON.stringify(opts.body);
      }
      const res = await fetch(`${internalBaseUrl}${path}`, { method, headers, ...(body !== undefined && { body }) });
      const setCookies = res.headers.getSetCookie();
      opts.jar?.absorb(setCookies);
      const text = await res.text();
      let parsed: unknown = text;
      try { parsed = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
      registerSecretsIn(parsed);
      registerRedirectCode(parsed);
      return { status: res.status, headers: res.headers, body: parsed, setCookies };
    },

    async http(method, path, opts = {}) {
      const headers: Record<string, string> = {
        'user-agent': 'aethirax-regression/1.0',
        ...(opts.headers ?? {}),
      };
      if (opts.origin !== null) headers['origin'] = opts.origin ?? origin;
      if (opts.jar) {
        const cookie = opts.jar.header();
        if (cookie) headers['cookie'] = cookie;
        const csrf = opts.jar.csrfToken();
        if (opts.csrf !== false && csrf && !['GET', 'HEAD'].includes(method)) headers['x-csrf-token'] = csrf;
      }
      let body: string | undefined;
      if (opts.body !== undefined) {
        headers['content-type'] = 'application/json';
        body = JSON.stringify(opts.body);
      }
      const res = await fetch(`${baseUrl}${path}`, { method, headers, redirect: 'manual', ...(body !== undefined && { body }) });
      const setCookies = res.headers.getSetCookie();
      opts.jar?.absorb(setCookies);
      const text = await res.text();
      let parsed: unknown = text;
      try { parsed = text ? JSON.parse(text) : null; } catch { /* non-JSON body */ }
      registerSecretsIn(parsed);
      const location = res.headers.get('location');
      if (location) registerSecret('authorization_code', new URL(location, baseUrl).searchParams.get('code'));
      return { status: res.status, headers: res.headers, body: parsed, setCookies };
    },

    async newBrowser() {
      const jar = new CookieJar();
      await harness.http('GET', '/api/v1/auth/csrf', { jar });
      return jar;
    },

    async latestEmailOtp(to, template) {
      for (let attempt = 0; attempt < 50; attempt++) {
        const row = await prisma.outboxEvent.findFirst({
          where: { to_address: to, ...(template && { template }) },
          orderBy: { created_at: 'desc' },
        });
        const payload = row?.payload as Record<string, unknown> | undefined;
        if (payload && 'otpEncrypted' in payload) {
          const otp = await decryptOutboxSecret(payload['otpEncrypted'], outboxKeyRing);
          if (otp) {
            registerSecret('otp', otp);
            return otp;
          }
        }
        await Bun.sleep(20);
      }
      throw new Error(`No OTP e-mail found for ${to}${template ? ` (${template})` : ''}`);
    },

    async createVerifiedUser(prefix, password = STRONG_PASSWORD) {
      const jar = await harness.newBrowser();
      const email = uniqueEmail(prefix);
      const signup = await harness.http('POST', '/api/v1/auth/signup', {
        jar,
        body: { email, password, first_name: 'Reg', last_name: 'Ression' },
      });
      if (signup.status !== 201) throw new Error(`signup failed: ${signup.status} ${JSON.stringify(signup.body)}`);
      const otp = await harness.latestEmailOtp(email, 'verification_otp');
      const confirm = await harness.http('POST', '/api/v1/auth/verify-email/confirm', { jar, body: { otp } });
      if (confirm.status !== 200) throw new Error(`verify failed: ${confirm.status} ${JSON.stringify(confirm.body)}`);
      const userId = (signup.body as { data: { user: { id: string } } }).data.user.id;
      // Like a real signed-up user: the current legal documents are accepted.
      const current = await container.legalService.current();
      if (current.length > 0) {
        await container.legalService.accept(userId, current.map((d) => d.id), { ipAddress: '127.0.0.1', userAgent: 'harness' });
      }
      return { jar, email, userId };
    },

    grpcCall(method, request, opts = {}) {
      const metadata = new grpc.Metadata();
      const secret = opts.secret === undefined ? env.SERVICE_SECRET : opts.secret;
      if (secret !== null) metadata.set('x-service-secret', secret);
      return new Promise((resolve, reject) => {
        grpcClient[method](request, metadata, { deadline: Date.now() + 5000 }, (err: grpc.ServiceError | null, res: unknown) => {
          if (err) reject(err);
          else resolve(res as never);
        });
      });
    },

    totpNow(secret) {
      return generateTotp({ secret });
    },

    async close() {
      grpcClient.close();
      await shutdownGrpcServer(grpcServer, 2000);
      await app.stop();
      await internalApp.stop();
      await disconnectRedis();
      await disconnectPrisma();
    },
  };
  return harness;
}

export { uniqueEmail };

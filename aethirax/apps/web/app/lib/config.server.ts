/**
 * Web app configuration (§20, web keys). Validated once at start-up; an
 * invalid value stops the server. Nothing here is ever sent to the browser:
 * client-visible values are copied explicitly into `publicConfig`.
 */
import { z } from 'zod';

const isLocalhost = (url: URL): boolean => ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);

const schema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    /** The one origin the browser sees (reverse proxy): pages and the server's public endpoints. */
    PUBLIC_ORIGIN: z.string().url(),
    /** Base URL of the server's private Interaction API listener. */
    SERVER_INTERNAL_URL: z.string().url(),
    /** Bearer secret for the Interaction API (the backend's INTERNAL_API_SECRET). */
    INTERNAL_API_SECRET: z.string().min(32, 'INTERNAL_API_SECRET must be at least 32 characters'),
    /** Cloudflare Turnstile site key; without it no challenge widget is ever rendered. */
    TURNSTILE_SITE_KEY: z.string().min(1).optional(),
    DEFAULT_LOCALE: z.string().min(2).max(10).default('en'),
    /** HTTPS origins client logos may load from (comma-separated). */
    LOGO_ORIGINS: z.string().default(''),
    /** Proxies whose X-Forwarded-For is trusted for the client IP (comma-separated CIDRs). */
    TRUSTED_PROXY_CIDRS: z.string().default('127.0.0.1/32,::1/128'),
  })
  .superRefine((env, ctx) => {
    const origin = new URL(env.PUBLIC_ORIGIN);
    if (env.NODE_ENV === 'production' && origin.protocol !== 'https:' && !isLocalhost(origin)) {
      ctx.addIssue({ code: 'custom', path: ['PUBLIC_ORIGIN'], message: 'PUBLIC_ORIGIN must use https in production' });
    }
    for (const entry of env.LOGO_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean)) {
      try {
        if (new URL(entry).protocol !== 'https:') throw new Error();
      } catch {
        ctx.addIssue({ code: 'custom', path: ['LOGO_ORIGINS'], message: `LOGO_ORIGINS entries must be https origins: ${entry}` });
      }
    }
  });

export type WebConfig = z.infer<typeof schema> & { publicOrigin: string; logoOrigins: string[] };

let cached: WebConfig | null = null;

export function config(): WebConfig {
  if (cached) return cached;
  const parsed = schema.safeParse(process.env);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`[web] invalid configuration: ${issues}`);
  }
  cached = {
    ...parsed.data,
    publicOrigin: new URL(parsed.data.PUBLIC_ORIGIN).origin,
    logoOrigins: parsed.data.LOGO_ORIGINS.split(',').map((s) => s.trim()).filter(Boolean).map((s) => new URL(s).origin),
  };
  return cached;
}

/** The only configuration the browser may see (§17.4: explicit allowlist). */
export function publicConfig(): { turnstileSiteKey: string | null } {
  return { turnstileSiteKey: config().TURNSTILE_SITE_KEY ?? null };
}

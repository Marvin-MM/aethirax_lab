import { createHash } from 'node:crypto';
import type { IBreachChecker, BreachCheckResult, ICacheStore } from '../../../ports/outbound/index.js';

const LOCAL_COMPROMISED_PASSWORDS = new Set([
  'password',
  'password1',
  'password123',
  '12345678',
  '123456789',
  'qwerty123',
  'letmein123',
  'admin123',
  'welcome123',
  'iloveyou',
  'hy Lab'.toLowerCase(),
]);

export class HibpBreachChecker implements IBreachChecker {
  constructor(
    private readonly cacheStore: ICacheStore,
    private readonly options: { timeoutMs: number; cacheTtlSeconds: number } = {
      timeoutMs: 1500,
      cacheTtlSeconds: 24 * 60 * 60,
    },
  ) {}

  async check(password: string): Promise<BreachCheckResult> {
    const normalized = password.normalize('NFKC');
    if (LOCAL_COMPROMISED_PASSWORDS.has(normalized.toLowerCase())) {
      return 'breached';
    }

    const sha1 = createHash('sha1').update(normalized).digest('hex').toUpperCase();
    const prefix = sha1.slice(0, 5);
    const suffix = sha1.slice(5);
    const cacheKey = `hibp:range:${prefix}`;

    let rangeBody = await this.cacheStore.get(cacheKey);
    if (!rangeBody) {
      rangeBody = await this.fetchRange(prefix);
      if (!rangeBody) return 'unavailable';
      await this.cacheStore.set(cacheKey, rangeBody, this.options.cacheTtlSeconds);
    }

    for (const line of rangeBody.split(/\r?\n/)) {
      const [candidateSuffix] = line.split(':');
      if (candidateSuffix?.toUpperCase() === suffix) return 'breached';
    }

    return 'safe';
  }

  private async fetchRange(prefix: string): Promise<string | null> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.options.timeoutMs);
    try {
      const response = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
        signal: controller.signal,
        headers: {
          'User-Agent': 'hylab-auth-service',
          'Add-Padding': 'true',
        },
      });
      if (!response.ok) return null;
      return await response.text();
    } catch {
      return null;
    } finally {
      clearTimeout(timeout);
    }
  }
}

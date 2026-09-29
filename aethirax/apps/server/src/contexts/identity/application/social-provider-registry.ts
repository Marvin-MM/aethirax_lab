/**
 * Registry of social identity providers behind the common IOAuthProvider
 * port (§6.6). Adding a provider (for example Apple, which needs a
 * form_post callback route) means registering an adapter here — the login,
 * link and step-up use cases do not change.
 *
 * `isEnabled` is the kill-switch hook (Phase 10): a disabled provider fails
 * with a clear, non-leaky error and is hidden from the hosted UI.
 */
import type { IOAuthProvider } from '../../../ports/outbound/index.js';
import { AuthError } from '../../../shared/errors/index.js';

export class SocialProviderRegistry {
  private readonly providers = new Map<string, IOAuthProvider>();

  constructor(
    providers: readonly IOAuthProvider[],
    private readonly isEnabled: (provider: string) => Promise<boolean> = async () => true,
  ) {
    for (const provider of providers) this.providers.set(provider.providerName, provider);
  }

  /** Synchronous lookup (legacy factory signature). Throws for unknown providers. */
  readonly resolve = (name: string): IOAuthProvider => {
    const provider = this.providers.get(name);
    if (!provider) throw new AuthError('Unsupported sign-in provider.', 'OAUTH_PROVIDER_UNSUPPORTED', 400);
    return provider;
  };

  /** Lookup that also enforces the provider's kill switch. */
  async resolveEnabled(name: string): Promise<IOAuthProvider> {
    const provider = this.resolve(name);
    if (!(await this.isEnabled(name))) {
      throw new AuthError('This sign-in method is temporarily unavailable.', 'FEATURE_DISABLED', 503);
    }
    return provider;
  }

  async listEnabled(): Promise<string[]> {
    const names: string[] = [];
    for (const name of this.providers.keys()) {
      if (await this.isEnabled(name)) names.push(name);
    }
    return names;
  }
}

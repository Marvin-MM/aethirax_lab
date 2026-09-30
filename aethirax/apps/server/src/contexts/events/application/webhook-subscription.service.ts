/**
 * Webhook subscriptions (§12.2). Managed through the Admin API (Phase 10).
 * Signing secrets: 256-bit, returned once, encrypted at rest; at most two
 * are active so receivers can rotate without downtime.
 */
import { randomBytes } from 'node:crypto';
import { isWebhookEventType } from '../domain/webhook.js';
import { validateOutboundUrl } from '../domain/ip-ranges.js';
import type { IWebhookSubscriptionRepository, WebhookSubscription } from '../ports/webhook.ports.js';
import { decryptWithKeyRing, encryptWithKeyRing } from '../../../shared/crypto/encryption.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { ValidationError } from '../../../shared/errors/index.js';

export class WebhookSubscriptionService {
  constructor(
    private readonly repo: IWebhookSubscriptionRepository,
    private readonly secretKey: KeyLike,
    private readonly options: { allowPrivateTargets: boolean },
  ) {}

  async create(input: { clientInternalId: string; url: string; eventTypes: string[] }): Promise<{ subscription: WebhookSubscription; secret: { kid: string; value: string } }> {
    const problems: string[] = [];
    const urlProblem = validateOutboundUrl(input.url, { allowPrivate: this.options.allowPrivateTargets });
    if (urlProblem) problems.push(`url ${urlProblem}`);
    const types = [...new Set(input.eventTypes)];
    if (types.length === 0) problems.push('at least one event type is required');
    for (const t of types) if (!isWebhookEventType(t)) problems.push(`unknown event type: ${t}`);
    if (problems.length) throw new ValidationError('Invalid webhook subscription', problems);

    const subscription = await this.repo.create({ clientInternalId: input.clientInternalId, url: input.url, eventTypes: types });
    const secret = await this.addSecret(subscription.id);
    return { subscription, secret };
  }

  /** Adds a new signing secret; the previous one stays valid, older ones expire now. */
  async rotateSecret(subscriptionId: string): Promise<{ kid: string; value: string }> {
    const current = await this.repo.activeSecrets(subscriptionId, new Date());
    const secret = await this.addSecret(subscriptionId);
    await this.repo.expireSecretsExcept(subscriptionId, [secret.kid, ...current.slice(0, 1).map((s) => s.kid)], new Date());
    return secret;
  }

  disable(subscriptionId: string): Promise<boolean> {
    return this.repo.setStatus(subscriptionId, 'disabled');
  }

  /** The newest active secret, decrypted (signing). */
  async signingSecret(subscriptionId: string): Promise<{ kid: string; value: string } | null> {
    const [newest] = await this.repo.activeSecrets(subscriptionId, new Date());
    if (!newest) return null;
    return { kid: newest.kid, value: await decryptWithKeyRing(newest.secretEncrypted, this.secretKey) };
  }

  private async addSecret(subscriptionId: string): Promise<{ kid: string; value: string }> {
    const kid = `whk_${randomBytes(6).toString('base64url')}`;
    const value = `whsec_${randomBytes(32).toString('base64url')}`;
    await this.repo.addSecret(subscriptionId, { kid, secretEncrypted: await encryptWithKeyRing(value, this.secretKey) });
    return { kid, value };
  }
}

/**
 * Interaction lifecycle (§7.4): create, load (binding-checked), save,
 * finish. Also issues and verifies the per-interaction CSRF token that the
 * hosted UI renders into its forms.
 */
import { randomBytes } from 'node:crypto';
import type { IInteractionStore } from '../ports/interaction-store.port.js';
import type { InteractionPurpose, InteractionRequirements, InteractionState } from '../domain/interaction.js';
import { sha256Hex, constantTimeEquals } from '../../../shared/crypto/hash.js';
import { generateCsrfToken, verifyCsrfToken } from '../../../shared/crypto/csrf-signer.js';
import type { KeyLike } from '../../../shared/crypto/key-ring.js';
import { AuthError } from '../../../shared/errors/index.js';

export class InteractionNotFoundError extends AuthError {
  constructor() {
    // Same error whether the id is unknown, expired, or bound to another
    // browser: never reveal which.
    super('This sign-in request has expired. Please start again.', 'INTERACTION_NOT_FOUND', 404);
  }
}

export interface StartInteractionInput {
  purpose: InteractionPurpose;
  clientId?: string | null;
  returnTo?: string | null;
  authorization?: Record<string, unknown> | null;
  requirements?: Partial<InteractionRequirements>;
  sessionHandle?: string | null;
  subject?: { userId: string; email: string } | null;
  inheritedFactors?: InteractionState['inheritedFactors'];
}

export class InteractionService {
  constructor(
    private readonly store: IInteractionStore,
    private readonly csrfKey: KeyLike,
    private readonly ttlSeconds: number,
  ) {}

  /** Creates an interaction and returns the browser-binding secret for its cookie. */
  async start(input: StartInteractionInput, now: Date = new Date()): Promise<{ state: InteractionState; bindingSecret: string }> {
    const bindingSecret = randomBytes(32).toString('base64url');
    const state: InteractionState = {
      id: `ix_${randomBytes(18).toString('base64url')}`,
      bindingHash: sha256Hex(bindingSecret),
      purpose: input.purpose,
      createdAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + this.ttlSeconds * 1000).toISOString(),
      clientId: input.clientId ?? null,
      returnTo: input.returnTo ?? null,
      authorization: input.authorization ?? null,
      requirements: { acr: null, maxAgeSeconds: null, forceLogin: false, ...input.requirements },
      rememberMe: false,
      subject: input.subject ?? null,
      factors: [],
      inheritedFactors: input.inheritedFactors ?? [],
      sessionHandle: input.sessionHandle ?? null,
      emailCodeSent: false,
    };
    await this.store.create(state, this.ttlSeconds);
    return { state, bindingSecret };
  }

  /**
   * Loads an interaction for the browser presenting `bindingSecret`. An id
   * without the matching binding cookie is rejected (interaction injection).
   */
  async load(id: string, bindingSecret: string | null | undefined): Promise<InteractionState> {
    if (!bindingSecret) throw new InteractionNotFoundError();
    const state = await this.store.get(id);
    if (!state || !constantTimeEquals(state.bindingHash, sha256Hex(bindingSecret))) {
      throw new InteractionNotFoundError();
    }
    if (Date.parse(state.expiresAt) <= Date.now()) {
      await this.store.delete(id);
      throw new InteractionNotFoundError();
    }
    return state;
  }

  async save(state: InteractionState): Promise<void> {
    if (!(await this.store.update(state))) throw new InteractionNotFoundError();
  }

  async finish(id: string): Promise<void> {
    await this.store.delete(id);
  }

  csrfToken(state: InteractionState): string {
    return generateCsrfToken(`ix:${state.id}`, this.csrfKey);
  }

  assertCsrf(state: InteractionState, token: string): void {
    if (!verifyCsrfToken(token, `ix:${state.id}`, this.csrfKey)) {
      throw new AuthError('Your form expired. Please try again.', 'CSRF_TOKEN_INVALID', 403);
    }
  }
}

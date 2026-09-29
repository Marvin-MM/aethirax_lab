import type { InteractionState } from '../domain/interaction.js';

export interface IInteractionStore {
  create(state: InteractionState, ttlSeconds: number): Promise<void>;
  get(id: string): Promise<InteractionState | null>;
  /** Replaces the state, keeping the remaining TTL. Returns false if the interaction expired. */
  update(state: InteractionState): Promise<boolean>;
  delete(id: string): Promise<void>;
}

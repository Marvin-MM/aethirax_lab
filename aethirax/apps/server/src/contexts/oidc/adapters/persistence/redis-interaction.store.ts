import type Redis from 'ioredis';
import type { InteractionState } from '../../domain/interaction.js';
import type { IInteractionStore } from '../../ports/interaction-store.port.js';

const key = (id: string): string => `ix:${id}`;

export class RedisInteractionStore implements IInteractionStore {
  constructor(private readonly redis: Redis) {}

  async create(state: InteractionState, ttlSeconds: number): Promise<void> {
    await this.redis.set(key(state.id), JSON.stringify(state), 'EX', ttlSeconds, 'NX');
  }

  async get(id: string): Promise<InteractionState | null> {
    const raw = await this.redis.get(key(id));
    if (!raw) return null;
    try {
      return JSON.parse(raw) as InteractionState;
    } catch {
      return null;
    }
  }

  async update(state: InteractionState): Promise<boolean> {
    // XX + KEEPTTL: never resurrect an expired interaction, never extend it.
    const result = await this.redis.set(key(state.id), JSON.stringify(state), 'KEEPTTL', 'XX');
    return result === 'OK';
  }

  async delete(id: string): Promise<void> {
    await this.redis.del(key(id));
  }
}

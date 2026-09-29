/**
 * ioredis client setup with reconnection configuration and event logging.
 * Circuit breaker wraps the client externally.
 */
import Redis from 'ioredis';
import { logger } from '../../../infrastructure/logger.js';

let redisInstance: Redis | null = null;

export function createRedisClient(redisUrl: string, password?: string): Redis {
  const client = new Redis(redisUrl, {
    password: password || undefined,
    // Every key this service writes lives under one namespace, so Aethirax
    // can share a Redis deployment safely and its keys are easy to audit.
    // ioredis applies the prefix to all command keys, including Lua KEYS[]
    // (no script in this codebase builds key names from ARGV).
    keyPrefix: REDIS_KEY_PREFIX,
    maxRetriesPerRequest: 3,
    enableReadyCheck: true,
    retryStrategy: (times) => {
      const delay = Math.min(times * 200, 5000);
      logger.warn({ times, delay }, '[Redis] Connection retry scheduled');
      return delay;
    },
    reconnectOnError: (err) => {
      const targetErrors = ['READONLY', 'ECONNRESET', 'ECONNREFUSED'];
      return targetErrors.some((e) => err.message.includes(e));
    },
    lazyConnect: false,
    enableOfflineQueue: true,
    connectTimeout: 10000,
    commandTimeout: 5000,
  });

  client.on('connect', () => {
    logger.info('[Redis] Connected');
  });

  client.on('ready', () => {
    logger.info('[Redis] Ready');
  });

  client.on('error', (err) => {
    logger.error({ err }, '[Redis] Connection error');
  });

  client.on('close', () => {
    logger.warn('[Redis] Connection closed');
  });

  client.on('reconnecting', (delay: number) => {
    logger.warn({ delay }, '[Redis] Reconnecting');
  });

  client.on('end', () => {
    logger.error('[Redis] Connection permanently ended');
  });

  return client;
}

export function getRedisClient(): Redis {
  if (!redisInstance) {
    throw new Error('Redis client not initialized. Call initRedis() first.');
  }
  return redisInstance;
}

/** Namespace for every Redis key written by Aethirax. */
export const REDIS_KEY_PREFIX = 'aethirax:';

export function initRedis(redisUrl: string, password?: string): Redis {
  redisInstance = createRedisClient(redisUrl, password);
  return redisInstance;
}

export async function disconnectRedis(): Promise<void> {
  if (redisInstance) {
    await redisInstance.quit();
    redisInstance = null;
  }
}

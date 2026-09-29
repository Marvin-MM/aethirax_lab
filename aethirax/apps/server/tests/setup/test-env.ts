/**
 * Test preload (bunfig.toml → [test].preload). Runs before any test file is
 * imported, so it runs before env.ts validates configuration.
 *
 * Integration tests must never touch a developer's real database or Redis.
 * This preload forces:
 *   - DATABASE_URL → TEST_DATABASE_URL, or the developer's DATABASE_URL with
 *     the database name replaced by `aethirax_test`;
 *   - REDIS_URL    → TEST_REDIS_URL, or the developer's REDIS_URL on logical
 *     database 15.
 * It then refuses to continue unless the database name ends in `_test` and
 * the Redis database index is 15, so a misconfiguration fails loudly instead
 * of wiping real data.
 */
import { resolveTestDatabaseUrl, resolveTestRedisUrl } from './test-targets.js';

process.env['NODE_ENV'] = 'test';
process.env['DATABASE_URL'] = resolveTestDatabaseUrl(process.env);
process.env['REDIS_URL'] = resolveTestRedisUrl(process.env);

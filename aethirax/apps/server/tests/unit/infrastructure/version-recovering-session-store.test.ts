import { describe, expect, test } from 'bun:test';
import { VersionRecoveringSessionStore } from '../../../src/adapters/outbound/cache/version-recovering-session.store.js';
import { createMockSessionStore } from '../../helpers/mocks.js';

describe('VersionRecoveringSessionStore', () => {
  test('a Redis miss re-seeds the revoke-all version from the durable DB copy', async () => {
    const inner = createMockSessionStore();
    let dbReads = 0;
    const store = new VersionRecoveringSessionStore(inner, async () => { dbReads += 1; return 7; });

    expect(await store.getUserSessionVersion('u1')).toBe(7);
    // Seeded into Redis: the next read does not touch the database.
    expect(await store.getUserSessionVersion('u1')).toBe(7);
    expect(dbReads).toBe(1);
  });

  test('never reads the DB when Redis has the version (hot path stays off Postgres)', async () => {
    const inner = createMockSessionStore();
    await inner.seedUserSessionVersion('u1', 3);
    let dbReads = 0;
    const store = new VersionRecoveringSessionStore(inner, async () => { dbReads += 1; return 0; });
    expect(await store.getUserSessionVersion('u1')).toBe(3);
    expect(dbReads).toBe(0);
  });

  test('unknown users stay null', async () => {
    const store = new VersionRecoveringSessionStore(createMockSessionStore(), async () => null);
    expect(await store.getUserSessionVersion('ghost')).toBeNull();
  });
});

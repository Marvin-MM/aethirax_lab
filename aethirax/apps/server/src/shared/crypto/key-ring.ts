export interface KeyRingEntry {
  secret: string;
  notAfter: Date | null;
}

export interface KeyRing {
  currentKid: string;
  keys: Record<string, KeyRingEntry>;
}

export type KeyLike = string | KeyRing;

interface RawKeyRing {
  current_kid?: unknown;
  currentKid?: unknown;
  keys?: unknown;
}

function normalizeEntry(raw: unknown): { secret: string; notAfter: Date | null } {
  if (typeof raw === 'string') {
    return { secret: raw, notAfter: null };
  }

  if (!raw || typeof raw !== 'object') {
    throw new Error('Key-ring entries must be strings or objects with a secret');
  }

  const record = raw as { secret?: unknown; not_after?: unknown; notAfter?: unknown };
  if (typeof record.secret !== 'string' || record.secret.length === 0) {
    throw new Error('Key-ring entry secret must be a non-empty string');
  }

  const notAfterRaw = record.not_after ?? record.notAfter;
  if (notAfterRaw === undefined || notAfterRaw === null || notAfterRaw === '') {
    return { secret: record.secret, notAfter: null };
  }
  if (typeof notAfterRaw !== 'string') {
    throw new Error('Key-ring entry not_after must be an ISO timestamp string');
  }

  const notAfter = new Date(notAfterRaw);
  if (Number.isNaN(notAfter.getTime())) {
    throw new Error(`Invalid key-ring not_after timestamp: ${notAfterRaw}`);
  }
  return { secret: record.secret, notAfter };
}

export function parseKeyRingJson(json: string): KeyRing {
  const parsed = JSON.parse(json) as RawKeyRing;
  const currentKid = parsed.current_kid ?? parsed.currentKid;
  if (typeof currentKid !== 'string' || currentKid.length === 0) {
    throw new Error('Key ring must include current_kid');
  }
  if (!parsed.keys || typeof parsed.keys !== 'object' || Array.isArray(parsed.keys)) {
    throw new Error('Key ring must include keys object');
  }

  const keys: Record<string, KeyRingEntry> = {};
  for (const [kid, raw] of Object.entries(parsed.keys as Record<string, unknown>)) {
    keys[kid] = normalizeEntry(raw);
  }
  if (!keys[currentKid]) {
    throw new Error(`Key ring current_kid "${currentKid}" is not present in keys`);
  }

  return { currentKid, keys };
}

export function legacyKeyRing(currentSecret: string, previousSecret?: string, currentKid = 'v1'): KeyRing {
  return {
    currentKid,
    keys: {
      [currentKid]: { secret: currentSecret, notAfter: null },
      ...(previousSecret ? { previous: { secret: previousSecret, notAfter: null } } : {}),
    },
  };
}

export function resolveKeyRing(params: {
  ringJson?: string | undefined;
  currentSecret: string;
  previousSecret?: string | undefined;
  currentKid?: string | undefined;
}): KeyRing {
  return params.ringJson
    ? parseKeyRingJson(params.ringJson)
    : legacyKeyRing(params.currentSecret, params.previousSecret, params.currentKid);
}

export function currentKey(ring: KeyRing): { kid: string; secret: string } {
  const entry = ring.keys[ring.currentKid];
  if (!entry) throw new Error(`Current key "${ring.currentKid}" missing from ring`);
  return { kid: ring.currentKid, secret: entry.secret };
}

export function activeVerificationKeys(keyLike: KeyLike, now = new Date()): Array<{ kid: string; secret: string }> {
  if (typeof keyLike === 'string') return [{ kid: 'legacy', secret: keyLike }];

  return Object.entries(keyLike.keys)
    .filter(([, entry]) => entry.notAfter === null || entry.notAfter.getTime() >= now.getTime())
    .map(([kid, entry]) => ({ kid, secret: entry.secret }));
}

export function findVerificationKey(keyLike: KeyLike, kid: string | null | undefined, now = new Date()): Array<{ kid: string; secret: string }> {
  if (!kid) return activeVerificationKeys(keyLike, now);
  if (typeof keyLike === 'string') return [{ kid: 'legacy', secret: keyLike }];

  const entry = keyLike.keys[kid];
  if (!entry) return [];
  if (entry.notAfter !== null && entry.notAfter.getTime() < now.getTime()) return [];
  return [{ kid, secret: entry.secret }];
}

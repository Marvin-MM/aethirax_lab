/**
 * Priority 6: CI benchmark for Argon2id parameters.
 * Confirms login's hash+verify cost stays within an acceptable latency
 * budget — otherwise the "deliberately expensive" hash becomes a
 * memory/CPU DoS vector at request scale. Run via `bun run bench:argon2`.
 * Exits non-zero (failing CI) if a single hash+verify cycle exceeds the
 * budget on CI hardware.
 */
import { Argon2PasswordHasher } from '../src/adapters/outbound/security/argon2.hashers.js';

const LATENCY_BUDGET_MS = 500;

async function main(): Promise<void> {
  const memoryCost = Number(process.env['ARGON2_MEMORY_COST'] ?? 65536);
  const timeCost = Number(process.env['ARGON2_TIME_COST'] ?? 3);
  const parallelism = Number(process.env['ARGON2_PARALLELISM'] ?? 4);

  const hasher = new Argon2PasswordHasher({ memoryCost, timeCost, parallelism });

  const start = performance.now();
  const hash = await hasher.hash('a-representative-test-password-15-chars');
  const hashMs = performance.now() - start;

  const verifyStart = performance.now();
  await hasher.verify(hash, 'a-representative-test-password-15-chars');
  const verifyMs = performance.now() - verifyStart;

  console.log(`[bench-argon2] memoryCost=${memoryCost}KB timeCost=${timeCost} parallelism=${parallelism}`);
  console.log(`[bench-argon2] hash: ${hashMs.toFixed(1)}ms, verify: ${verifyMs.toFixed(1)}ms`);

  if (hashMs > LATENCY_BUDGET_MS || verifyMs > LATENCY_BUDGET_MS) {
    console.error(
      `[bench-argon2] FAIL — exceeds ${LATENCY_BUDGET_MS}ms budget. ` +
        'Argon2 params are too expensive for this hardware and would be a request-time DoS vector at scale. ' +
        'Lower ARGON2_MEMORY_COST/ARGON2_TIME_COST/ARGON2_PARALLELISM.',
    );
    process.exit(1);
  }

  console.log('[bench-argon2] OK — within latency budget');
}

main().catch((err) => {
  console.error('[bench-argon2] benchmark crashed', err);
  process.exit(1);
});

/**
 * Backend Quality Gate (§16): fails when any secret reached the logs.
 *
 * Inputs (written during `bun run test:integration`):
 *   test-artifacts/logs.ndjson     every log line the suites produced
 *   test-artifacts/secrets.ndjson  every raw secret the suites observed
 *                                  (session cookies, OTPs, codes, tokens,
 *                                  client secrets, recovery codes …)
 * Checks: each registered secret (exact match; short codes only as a whole
 * JSON string or token), plus generic patterns — JWTs, bearer tokens and
 * unredacted password fields.
 */
import { existsSync, readFileSync } from 'node:fs';

const root = new URL('../test-artifacts/', import.meta.url).pathname;
const logsFile = `${root}logs.ndjson`;
const secretsFile = `${root}secrets.ndjson`;

if (!existsSync(logsFile)) {
  console.error('[scan-logs] no captured logs; run `bun run test:integration` first');
  process.exit(1);
}
const logs = readFileSync(logsFile, 'utf8');
const secrets = existsSync(secretsFile)
  ? [...new Map(readFileSync(secretsFile, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l) as { kind: string; value: string }).map((s) => [s.value, s])).values()]
  : [];

const findings: string[] = [];
const preview = (v: string) => `${v.slice(0, 4)}…(${v.length} chars)`;

for (const { kind, value } of secrets) {
  const hit = value.length >= 12
    ? logs.includes(value)
    : new RegExp(`(^|[^A-Za-z0-9])${value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^A-Za-z0-9]|$)`).test(logs.replace(/"time":\d+/g, '').replace(/"seq":"?\d+"?/g, ''))
      && logs.includes(`"${value}"`);
  if (hit) findings.push(`registered ${kind} ${preview(value)}`);
}

const patterns: [string, RegExp][] = [
  ['JWT', /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/],
  ['bearer token', /Bearer\s+[A-Za-z0-9._~+/-]{20,}/],
  ['unredacted password field', /"(password|currentPassword|newPassword|new_password|current_password)":"(?!\[REDACTED\])[^"]+"/],
];
for (const [name, re] of patterns) {
  const match = re.exec(logs);
  if (match) findings.push(`${name} pattern: ${preview(match[0])}`);
}

const lines = logs.split('\n').filter(Boolean).length;
if (findings.length) {
  console.error(`[scan-logs] FAILED — ${findings.length} finding(s) in ${lines} log lines:`);
  for (const f of findings) console.error(`  - ${f}`);
  process.exit(1);
}
console.log(`[scan-logs] OK — ${secrets.length} registered secrets, ${lines} log lines, no secret found.`);

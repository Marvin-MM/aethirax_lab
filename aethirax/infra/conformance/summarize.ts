/**
 * Turns the suite's exported plan archives into the committed record
 * (docs/conformance/results.json). Only module names, variants, results,
 * counts and the text of warnings and failures are kept: the raw logs hold
 * the run's client secrets and test password, so they stay in `.work/`.
 *
 *   bun infra/conformance/summarize.ts <results-dir> <out.json>
 */
import { readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

interface ExportedLog {
  exportedVersion: string;
  testInfo: { testName: string; variant: Record<string, string> | null; planId: string; status: string; result: string; started: string };
  results: { src?: string; msg?: string; result?: string }[];
}

const [resultsDir, outPath] = process.argv.slice(2);
if (!resultsDir || !outPath) throw new Error('usage: summarize.ts <results-dir> <out.json>');

const PLAN_NAMES = ['oidcc-basic-certification-test-plan', 'oidcc-config-certification-test-plan'];
const plans: Record<string, unknown>[] = [];
let suiteVersion = '';

for (const archive of readdirSync(resultsDir).filter((f) => f.endsWith('.zip')).sort()) {
  const plan = PLAN_NAMES.find((p) => archive.startsWith(p)) ?? archive;
  const listing = Bun.spawnSync(['unzip', '-Z1', join(resultsDir, archive)]).stdout.toString().split('\n').filter((f) => f.endsWith('.json'));
  const modules = listing.map((entry) => {
    const log = JSON.parse(Bun.spawnSync(['unzip', '-p', join(resultsDir, archive), entry]).stdout.toString()) as ExportedLog;
    suiteVersion = log.exportedVersion;
    const count = (r: string): number => log.results.filter((e) => e.result === r).length;
    const findings = log.results
      .filter((e) => e.result === 'FAILURE' || e.result === 'WARNING')
      .map((e) => ({ result: e.result, condition: e.src ?? '', message: e.msg ?? '' }));
    return {
      module: log.testInfo.testName,
      variant: log.testInfo.variant ?? {},
      status: log.testInfo.status,
      result: log.testInfo.result,
      successes: count('SUCCESS'),
      failures: count('FAILURE'),
      warnings: count('WARNING'),
      findings,
      started: log.testInfo.started,
    };
  });
  modules.sort((a, b) => a.started.localeCompare(b.started));
  plans.push({ plan, modules: modules.map(({ started: _started, ...m }) => m) });
}

const record = { suite: 'OpenID Foundation conformance suite', suiteVersion, generatedAt: new Date().toISOString(), plans };
writeFileSync(outPath, `${JSON.stringify(record, null, 2)}\n`);

for (const plan of plans as { plan: string; modules: { module: string; result: string; failures: number; warnings: number }[] }[]) {
  const tally = plan.modules.reduce<Record<string, number>>((acc, m) => ({ ...acc, [m.result]: (acc[m.result] ?? 0) + 1 }), {});
  console.log(`[conformance] ${plan.plan}: ${plan.modules.length} modules ${JSON.stringify(tally)}`);
}
console.log(`[conformance] summary written to ${outPath}`);

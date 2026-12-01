// The oracle: runs every file of manifest.json, each in its own Node.js
// process, and writes oracle.json with what run-case.mjs measured. The files
// whose key bytes come from the caller run twice, with a caller that gives new
// bytes every time and one that gives the same bytes. Prints a summary.
//
// Run it from this folder, after make-fixtures.mjs: node oracle.mjs
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
const env = { ...process.env, ...JSON.parse(readFileSync('fixtures/env.json', 'utf8')) };
const N = manifest.operations;

function runOne(file, kind, caller) {
  const out = execFileSync(process.execPath, ['run-case.mjs', file, kind, caller], { env, encoding: 'utf8' });
  return JSON.parse(out.trim().split('\n').pop());
}

// What a measured run says: one key per operation, one key for all, or as is.
function lifetimeOf(run) {
  if (run.error || run.operations !== N) {
    return `broken (${run.operations} operations${run.error ? `, ${run.error}` : ''})`;
  }
  if (run.distinct === N) {
    return 'ephemeral';
  }
  if (run.distinct === 1) {
    return 'static';
  }
  return `${run.distinct} keys for ${N} operations`;
}

const results = { operations: N, cases: {}, controls: {} };
for (const entry of manifest.cases) {
  const callers = entry.origin === 'parameter' ? ['fresh', 'fixed'] : ['none'];
  const runs = callers.map((caller) => runOne(entry.file, entry.kind, caller));
  const lifetimes = runs.map(lifetimeOf);
  const truth = new Set(lifetimes).size === 1 ? lifetimes[0] : 'caller decides';
  results.cases[entry.id] = { truth, runs };
}
for (const control of manifest.controls) {
  const run = runOne(control.file, control.kind, 'none');
  results.controls[control.id] = {
    measured: control.kind === 'none' ? (run.operations === 0 && !run.error ? 'no operation' : lifetimeOf(run)) : lifetimeOf(run),
    expect: control.expect,
    run,
  };
}
writeFileSync('oracle.json', `${JSON.stringify(results, null, 2)}\n`);

// Summary.
const count = (values) => {
  const counts = new Map();
  for (const value of values) {
    counts.set(value, (counts.get(value) || 0) + 1);
  }
  return [...counts].map(([value, n]) => `${value} ${n}`).join(', ');
};
const all = Object.values(results.cases);
const runs = all.flatMap((c) => c.runs);
console.log(`files run: ${manifest.cases.length} (${runs.length} runs, ${runs.filter((r) => r.operations === N && !r.error).length} with ${N} operations and no error)`);
console.log(`measured lifetime: ${count(all.map((c) => c.truth))}`);
console.log('');
console.log('by origin and cadence (both kinds; a cell is 12 files: 6 flows x 2 kinds)');
const cadences = manifest.cadences.map((c) => c.id);
console.log(`  ${'origin'.padEnd(15)} ${cadences.map((c) => `cadence ${c}`.padEnd(34)).join(' ')}`);
for (const origin of manifest.origins) {
  const cells = cadences.map((cadence) =>
    count(manifest.cases.filter((c) => c.origin === origin.id && c.cadence === cadence).map((c) => results.cases[c.id].truth)),
  );
  console.log(`  ${origin.id.padEnd(15)} ${cells.map((cell) => cell.padEnd(34)).join(' ')}`);
}
console.log('');
console.log('files whose lifetime differs between the two kinds of key: ' +
  (manifest.cases
    .filter((c) => c.kind === 'aes')
    .filter((c) => results.cases[c.id].truth !== results.cases[c.id.replace(/^aes/, 'x25519')].truth)
    .map((c) => c.id.replace(/^aes\//, ''))
    .join(', ') || 'none'));
const stored = manifest.cases.filter((c) => ['file', 'environment', 'unwrapped'].includes(c.origin));
const storedRight = stored.filter((c) => {
  const values = results.cases[c.id].runs[0].storedValues;
  const expected = c.origin === 'environment' ? (c.kind === 'aes' ? 'DATA_KEY' : 'AGREEMENT_KEY') : c.kind === 'aes' ? 'data-key.bin' : 'agreement-key.p8';
  return values.length === 1 && values[0] === expected;
});
console.log(`files that read a stored key and used exactly that key: ${storedRight.length} of ${stored.length}`);
const callerFiles = manifest.cases.filter((c) => c.origin === 'parameter');
console.log(`files whose key bytes come from the caller: ${callerFiles.length}; fresh caller / fixed caller:`);
for (const cadence of cadences) {
  const rows = callerFiles.filter((c) => c.cadence === cadence);
  console.log(`  cadence ${cadence}: ${count(rows.map((c) => results.cases[c.id].runs.map(lifetimeOf).join(' / ')))}`);
}
console.log('');
console.log('controls');
for (const control of manifest.controls) {
  const r = results.controls[control.id];
  console.log(`  ${control.id.padEnd(20)} measured ${r.measured.padEnd(14)} expected ${r.expect}`);
}

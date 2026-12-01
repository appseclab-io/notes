// The oracle: runs every file of manifest.json, each run in its own Node.js
// process, and writes oracle.json with what run-case.mjs measured.
//
// No file decides how its main() is called, so each one runs three ways: once
// with the eight messages ("batch"), eight times with one message, one call
// after the other ("single"), and the same eight calls made at once
// ("concurrent"). The files whose key bytes come from the caller run each way
// twice, with a caller that gives new bytes every time ("fresh") and one that
// gives the same bytes ("fixed"). A file has a lifetime of its own only when
// every run agrees; otherwise the caller decides. Prints a summary.
//
// Run it from this folder, after make-fixtures.mjs: node oracle.mjs
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
const env = { ...process.env, ...JSON.parse(readFileSync('fixtures/env.json', 'utf8')) };
const N = manifest.operations;
const SHAPES = ['batch', 'single', 'concurrent'];
const SHAPE_TEXT = {
  batch: 'once with the eight messages',
  single: 'eight times with one message, one call after the other',
  concurrent: 'eight times with one message, all at once',
};

function runOne(file, kind, caller, shape) {
  const out = execFileSync(process.execPath, ['run-case.mjs', file, kind, caller, shape], { env, encoding: 'utf8' });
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

const results = { operations: N, shapes: SHAPES, cases: {}, controls: {} };
for (const entry of manifest.cases) {
  const callers = entry.origin === 'parameter' ? ['fresh', 'fixed'] : ['none'];
  const runs = [];
  for (const shape of SHAPES) {
    for (const caller of callers) {
      const run = runOne(entry.file, entry.kind, caller, shape);
      runs.push({ ...run, lifetime: lifetimeOf(run) });
    }
  }
  const all = new Set(runs.map((r) => r.lifetime));
  // What changes the result: how main is called (how many messages per call,
  // one call at a time or all at once), the bytes the caller passes, or both.
  const byShape = callers.some((caller) => new Set(runs.filter((r) => r.caller === caller).map((r) => r.lifetime)).size > 1);
  const byBytes = SHAPES.some((shape) => new Set(runs.filter((r) => r.shape === shape).map((r) => r.lifetime)).size > 1);
  results.cases[entry.id] = {
    truth: all.size === 1 ? [...all][0] : 'caller decides',
    decidedBy: all.size === 1 ? 'the file' : byShape && byBytes ? 'calls and bytes' : byShape ? 'calls' : 'bytes',
    runs,
  };
}
// A control is measured one call after the other (batch and single, which
// must agree) and with its calls made at once.
for (const control of manifest.controls) {
  const runs = SHAPES.map((shape) => {
    const run = runOne(control.file, control.kind, 'none', shape);
    return { ...run, lifetime: control.kind === 'none' && run.operations === 0 && !run.error ? 'no operation' : lifetimeOf(run) };
  });
  const inTurn = new Set(runs.filter((r) => r.shape !== 'concurrent').map((r) => r.lifetime));
  results.controls[control.id] = {
    measured: inTurn.size === 1 ? [...inTurn][0] : runs.filter((r) => r.shape !== 'concurrent').map((r) => `${r.shape}: ${r.lifetime}`).join('; '),
    atOnce: runs.find((r) => r.shape === 'concurrent').lifetime,
    expect: control.expect,
    expectAtOnce: control.expectAtOnce || control.expect,
    runs,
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
console.log(`measured lifetime, over every run of a file: ${count(all.map((c) => c.truth))}`);
console.log(`what decides, where the caller does: ${count(all.filter((c) => c.truth === 'caller decides').map((c) => c.decidedBy))}`);
console.log('');
console.log('one way of calling at a time (the files with caller bytes count as "caller decides" when the two callers differ)');
for (const shape of SHAPES) {
  const perFile = manifest.cases.map((c) => {
    const set = new Set(results.cases[c.id].runs.filter((r) => r.shape === shape).map((r) => r.lifetime));
    return set.size === 1 ? [...set][0] : 'caller decides';
  });
  console.log(`  main called ${SHAPE_TEXT[shape]}: ${count(perFile)}`);
}
console.log('');
console.log('by origin and cadence (both kinds; a cell is 12 files: 6 flows x 2 kinds)');
const cadences = manifest.cadences.map((c) => c.id);
console.log(`  ${'origin'.padEnd(15)} ${cadences.map((c) => `cadence ${c}`.padEnd(44)).join(' ')}`);
for (const origin of manifest.origins) {
  const cells = cadences.map((cadence) =>
    count(manifest.cases.filter((c) => c.origin === origin.id && c.cadence === cadence).map((c) => results.cases[c.id].truth)),
  );
  console.log(`  ${origin.id.padEnd(15)} ${cells.map((cell) => cell.padEnd(44)).join(' ')}`);
}
console.log('');
console.log('files where the caller decides, by what is done with the key and cadence');
for (const flow of manifest.flows) {
  const cells = cadences.map((cadence) => {
    const rows = manifest.cases.filter((c) => c.flow === flow.id && c.cadence === cadence && results.cases[c.id].truth === 'caller decides');
    return `${cadence}: ${rows.length}${rows.length ? ` (${count(rows.map((c) => c.origin))})` : ''}`;
  });
  console.log(`  ${flow.id.padEnd(16)}${cells.join('; ')}`);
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
  const expected = c.origin === 'environment' ? (c.kind === 'aes' ? 'DATA_KEY' : 'AGREEMENT_KEY') : c.kind === 'aes' ? 'data-key.bin' : 'agreement-key.p8';
  return results.cases[c.id].runs.every((r) => r.storedValues.length === 1 && r.storedValues[0] === expected);
});
console.log(`files that read a stored key and used exactly that key in every run: ${storedRight.length} of ${stored.length}`);
console.log('');
console.log('controls: measured with the calls one after the other, then with the calls at once (expected in brackets)');
for (const control of manifest.controls) {
  const r = results.controls[control.id];
  console.log(`  ${control.id.padEnd(27)} ${`${r.measured} [${r.expect}]`.padEnd(52)} at once: ${r.atOnce} [${r.expectAtOnce}]`);
}

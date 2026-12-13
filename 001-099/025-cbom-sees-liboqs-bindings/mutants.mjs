// Shows the oracle catches planted mistakes: each mutant must give at least one
// problem in the case it touches (M7: in exactly the 66 cases whose set is gone),
// while the same cases unmutated give none. mutants.sh makes the mutated programs
// and runs (M1, M2, M5, M8, M9, M10); M3, M4, M6, M7, M11 and M12 edit what was
// recorded. A mutant counts as caught only by the problem it plants: a program that
// did not build or did not run fails the oracle too (exit none, not run), and that is
// not a catch.
// Writes work/mutants.txt; exit 1 when a mutant survives.
//
//   node mutants.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { checkBuild, checkRun, readBuild, readRuns, VARIANTS } from './checks.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const byId = new Map(manifest.cases.map((entry) => [entry.id, entry]));
const work = (...parts) => join(HERE, 'work', ...parts);
const runsA = readRuns(work('runs', 'A.jsonl'));
const runsP1 = readRuns(work('runs', 'P1.jsonl'));
const runsP4 = readRuns(work('runs', 'P4.jsonl'));
const mutated = new Map([...readRuns(work('mutants', 'M1-M5.jsonl')), ...readRuns(work('mutants', 'M2.jsonl'))]);
const mutatedPython = new Map([...readRuns(work('mutants', 'M8-M9.jsonl')), ...readRuns(work('mutants', 'M10.jsonl'))]);

// A recorded run with one value of its line of JSON changed.
function edited(run, from, to) {
  if (!run.stdout.includes(from)) throw new Error(`${run.id}: no ${from} to change`);
  return { ...run, stdout: run.stdout.replace(from, to) };
}
// A recorded run with the warning liboqs-python gives when its liboqs has another version.
const warned = (run) => ({ ...run, stderr: `${run.stderr}/tools028/pyoqs/oqs/oqs.py: UserWarning: ${VARIANTS.P2.importFails.warning}\n` });

// The problems among `found` that the mutation must give; a note when there is none.
const expectedOf = (found, expected) => {
  const caught = found.filter((problem) => expected.test(problem));
  return { caught, note: caught.length ? undefined : `not the expected problem: ${found[0] ?? 'nothing'}` };
};
// [mutant, what it plants, variant, case id, the run unmutated, the run mutated, the problem it must give]
const one = (mutant, what, variantId, id, before, after, expected) => {
  const variant = VARIANTS[variantId];
  return { mutant, what, cases: 1, clean: checkRun(variant, byId.get(id), before.get(id)), ...expectedOf(checkRun(variant, byId.get(id), after(before.get(id))), expected) };
};
const results = [
  one('M1', 'r026 (const, ML-KEM-768) builds MlKem512', 'A', 'r026', runsA, () => mutated.get('r026'), /public key of 800 bytes/),
  one('M2', 'r066 (env-other, ML-DSA-87) runs without SIG_ALGORITHM', 'A', 'r066', runsA, () => mutated.get('r066'), /public key of 1952 bytes/),
  one('M3', 'r095 (ffi-function, ML-DSA-65) reports a signature one byte short', 'A', 'r095', runsA, (run) => edited(run, '"sig":3309', '"sig":3308'), /signature of 3308 bytes/),
  one('M4', 'r075 (ffi-name, ML-KEM-1024) reports that the two sides disagree', 'A', 'r075', runsA, (run) => edited(run, '"agree":true', '"agree":false'), /do not agree/),
  one('M5', 'r103 (beside, ML-KEM-512) builds MlKem768', 'A', 'r103', runsA, () => mutated.get('r103'), /public key of 1184 bytes/),
  one('M8', 'p044 (parts, ML-KEM-768) joins str(1024)', 'P1', 'p044', runsP1, () => mutatedPython.get('p044'), /public key of 1568 bytes/),
  one('M9', 'p072 (enabled, ML-DSA-65) signs instead of asking', 'P1', 'p072', runsP1, () => mutatedPython.get('p072'), /made a sig/),
  one('M10', 'p001 (literal, ML-KEM-512) runs with OQS_INSTALL_PATH at liboqs 0.13.0', 'P1', 'p001', runsP1, () => mutatedPython.get('p001'), /0\.13\.0 differs from liboqs-python/),
  one('M11', 'r026 (const, ML-KEM-768) prints no name for the set', 'A', 'r026', runsA, (run) => edited(run, '"name":"ML-KEM-768"', '"name":null'), /calls it null/),
  one('M12', 'p002 (literal, ML-KEM-768) in P4: liboqs-python warns that its liboqs has another version', 'P4', 'p002', runsP4, warned, /^warns: /),
];

// M6: build A's record checked as if it were build B. It must be flagged for what
// makes A: no liboqs from pkg-config, and liboqs inside every program.
results.push({ mutant: 'M6', what: "build A's record (vendored, static) checked as build B (system liboqs)", cases: 1, clean: checkBuild('B', readBuild(work('builds', 'B'))), ...expectedOf(checkBuild('B', readBuild(work('builds', 'A'))), /pkg-config offered none|programs carry OQS_version/) });

// M7: B-min's runs checked as build B with the same file name: a liboqs that lost
// four sets but kept its version and its path.
{
  const runs = readRuns(work('runs', 'B-min.jsonl'));
  const asB = { ...VARIANTS.B, lib: VARIANTS['B-min'].lib };
  const entries = manifest.cases.filter((entry) => entry.lang === 'rust');
  const flagged = entries.filter((entry) => checkRun(asB, entry, runs.get(entry.id)).length);
  const gone = entries.filter((entry) => entry.expect !== null && !VARIANTS['B-min'].available.includes(entry.expect));
  const same = flagged.length === gone.length && flagged.every((entry) => gone.includes(entry));
  results.push({
    mutant: 'M7',
    what: 'B-min checked as B: a liboqs 0.13.0 at the same path, without four of the six sets',
    cases: gone.length,
    clean: entries.flatMap((entry) => checkRun(VARIANTS['B-min'], entry, runs.get(entry.id))),
    caught: same ? flagged.map((entry) => `${entry.id}: ${checkRun(asB, entry, runs.get(entry.id))[0]}`) : [],
    note: `${flagged.length} of ${entries.length} cases flagged, the ${gone.length} whose set is gone${same ? '' : ' — NOT THE SAME CASES'}`,
  });
}

const out = ['Mutants: each must be caught, and the same case unmutated must pass'];
let survived = 0;
for (const result of results) {
  const ok = result.clean.length === 0 && result.caught.length > 0;
  if (!ok) survived++;
  const why = result.note ?? result.caught[0] ?? 'nothing';
  out.push(`  ${result.mutant.padEnd(3)} ${ok ? 'caught' : 'SURVIVED'}  ${result.what}`);
  out.push(`      ${result.clean.length ? `unmutated has problems: ${result.clean[0]}` : why}`);
}
out.push('', survived ? `${survived} mutants survived.` : `All ${results.length} mutants caught.`);
const text = out.join('\n') + '\n';
writeFileSync(work('mutants.txt'), text);
process.stdout.write(text);
process.exitCode = survived ? 1 : 0;

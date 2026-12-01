// Calls made at once could, in principle, finish in a different order from
// run to run. This repeats the "concurrent" run of every file ten times and
// compares the count of distinct keys with the one in oracle.json.
//
// Run by extra-checks.sh, from the lab folder, inside the image.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const REPEATS = 10;
const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
const oracle = JSON.parse(readFileSync('oracle.json', 'utf8'));
const env = { ...process.env, ...JSON.parse(readFileSync('fixtures/env.json', 'utf8')) };
let runs = 0;
let equal = 0;
const differ = new Set();
for (const entry of manifest.cases) {
  for (const kept of oracle.cases[entry.id].runs.filter((run) => run.shape === 'concurrent')) {
    for (let index = 0; index < REPEATS; index++) {
      const out = execFileSync(process.execPath, ['run-case.mjs', entry.file, entry.kind, kept.caller, 'concurrent'], { env, encoding: 'utf8' });
      const again = JSON.parse(out.trim().split('\n').pop());
      runs++;
      if (again.operations === kept.operations && again.distinct === kept.distinct && !again.error) {
        equal++;
      } else {
        differ.add(`${entry.id} (${kept.caller})`);
      }
    }
  }
}
console.log(`every file with its eight calls made at once, ${REPEATS} times: ${runs} runs, the count of distinct keys equal to oracle.json in ${equal}`);
for (const id of differ) {
  console.log(`  varied: ${id}`);
}

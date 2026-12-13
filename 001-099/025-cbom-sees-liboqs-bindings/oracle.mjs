// The oracle. For each build of build.sh, it checks that oqs-sys's build.rs did what
// it says it does with the liboqs pkg-config offered; for each run of run-cases.sh,
// that every program ran the set of its manifest entry, on the liboqs the variant
// must give it, or failed the way a program fails when that liboqs lacks the set.
// It reads only what the programs printed, what readelf and nm found, and facts.mjs.
// Writes work/oracle.txt, the same text on every run; exit 1 when anything is off.
//
//   node oracle.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { BUILDS, casesOf, checkBuild, checkRun, failureOf, jsonLine, readBuild, readRuns, VARIANTS } from './checks.mjs';
import { BY_PUBLIC_KEY, SET_NAMES } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const out = [];
const problems = [];
const count = (list) => {
  const counts = new Map();
  for (const item of list) counts.set(item, (counts.get(item) ?? 0) + 1);
  return [...counts].map(([item, n]) => `${item} ${n}`).join(', ');
};

out.push('Builds (build.sh): what pkg-config offered, what build.rs linked, what the programs carry');
for (const id of Object.keys(BUILDS)) {
  const facts = readBuild(join(HERE, 'work/builds', id));
  const found = checkBuild(id, facts);
  problems.push(...found.map((problem) => `build ${id}: ${problem}`));
  const link = facts.output.filter((line) => /^cargo:rustc-link-lib=.*oqs$/.test(line)).map((line) => line.replace('cargo:rustc-link-lib=', '')).join(' ') || '-';
  const needs = facts.programs.filter((program) => program.needed.some((name) => name.startsWith('liboqs'))).length;
  const carry = facts.programs.filter((program) => program.defines === 1).length;
  const state = facts.exit === 0 ? `${facts.programs.length} programs, ${needs} need liboqs.so.7, ${carry} carry OQS_version` : 'the build failed (panic in build.rs)';
  out.push(`  ${id}  ${BUILDS[id].what}: pkg-config ${facts.offered}; linked ${link}; ${state}${found.length ? ` — ${found.length} PROBLEMS` : ''}`);
}

out.push('', 'Runs (run-cases.sh): the liboqs each program ran on and what it did');
for (const [id, variant] of Object.entries(VARIANTS)) {
  const runs = readRuns(join(HERE, 'work/runs', `${id}.jsonl`));
  const entries = casesOf(manifest, variant);
  const outcomes = [];
  const loaded = new Set();
  let bad = 0;
  for (const entry of entries) {
    const run = runs.get(entry.id);
    const found = checkRun(variant, entry, run);
    if (found.length) {
      bad++;
      problems.push(...found.map((problem) => `${id} ${entry.id} (${entry.way}, ${entry.set}): ${problem}`));
    }
    if (!run) continue;
    const line = run.exit === 0 ? jsonLine(run.stdout) : null;
    if (line) {
      loaded.add(`liboqs ${line.liboqs} ${line.lib ? `from ${line.lib}` : 'inside the program'}`);
      outcomes.push(line.op === null ? 'made nothing' : `ran ${BY_PUBLIC_KEY[line.pk] ?? `a public key of ${line.pk} bytes`}`);
    } else if (variant.importFails) outcomes.push('import oqs failed');
    else if (variant.installFails) outcomes.push('tried to install liboqs from GitHub');
    else outcomes.push(`failed: ${failureOf(entry, run)}`);
  }
  out.push(`  ${id}  ${variant.what}: ${entries.length} cases, ${[...loaded].join('; ') || 'no liboqs loaded'}`);
  const ran = SET_NAMES.map((set) => `ran ${set}`);
  const order = (a, b) => (ran.includes(a) ? ran.indexOf(a) : 99) - (ran.includes(b) ? ran.indexOf(b) : 99) || a.localeCompare(b);
  out.push(`      ${count(outcomes.sort(order))}${bad ? ` — ${bad} CASES WITH PROBLEMS` : ''}`);
}

out.push('', problems.length ? `${problems.length} problems:` : 'No problems: every build and every run did what the oracle expects.');
out.push(...problems.map((problem) => `  ${problem}`));
const text = out.join('\n') + '\n';
writeFileSync(join(HERE, 'work/oracle.txt'), text);
process.stdout.write(text);
process.exitCode = problems.length ? 1 : 0;

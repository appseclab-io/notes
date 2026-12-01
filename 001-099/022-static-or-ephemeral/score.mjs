// Scores what a CBOM says about each key against what oracle.json measured.
//
//   node score.mjs <cbom> [<cbom> ...]
//
// For every file of the grid it looks for the key entry the scanner wrote at
// the line of the call that makes the key (manifest.json, siteLine), of the
// kind's material (secret-key for AES, private-key for X25519), and reads its
// cdx:crypto:keyScope and cdx:crypto:keyOrigin. Then it turns that into a
// lifetime with four mappings and prints one confusion table per mapping:
//
//   M1  scope as lifetime: module -> static, call -> ephemeral, unknown -> unknown.
//   M2  M1, but a key that is stored or returned is static (the caveat in
//       CycloneDX Discussion 1260). Whether the key is stored or returned
//       is taken from the grid (every flow but "dropped"), so M2 is the rule
//       applied with a perfect detector: its errors are the rule's.
//   M3  the honest rule: a lifetime only where the source proves it, else
//       unknown. From facts a reader of the function that makes the key can
//       check (manifest.json: input, useInFunction):
//         the value is stored outside the program (file, environment, a
//         wrapped blob read from a file, HKDF with a fixed salt)   -> static
//         the key is made at most once by construction (at the top level
//         outside any loop, or memoized)                         -> static
//         the key stays in its function and serves a loop       -> static
//         a new value stays in its function, used once          -> ephemeral
//         anything else (the key leaves its function, or its
//         bytes come from a caller outside the file)            -> unknown
//   M4  the same honesty with only what the scanner wrote: keyOrigin file,
//       environment or literal -> static; everything else -> unknown.
//
// The first CBOM is the one the tables are printed for; the others are
// compared with it, entry by entry. Also writes verdicts.csv, one line per file.
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';

const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
const oracle = JSON.parse(readFileSync('oracle.json', 'utf8'));
const cbomPaths = process.argv.slice(2);
if (!cbomPaths.length) {
  console.error('usage: node score.mjs <cbom> [<cbom> ...]');
  process.exit(1);
}

const prop = (component, name) => (component.properties || []).filter((p) => p.name === name).map((p) => p.value);

// Key entries of a CBOM by "file:line".
function keyEntries(path) {
  const cbom = JSON.parse(readFileSync(path, 'utf8'));
  const byLine = new Map();
  let total = 0;
  for (const component of cbom.components || []) {
    if (component.cryptoProperties?.assetType !== 'related-crypto-material') {
      continue;
    }
    total++;
    for (const location of prop(component, 'cdx:crypto:sourceLocation')) {
      const [file, line] = location.split(':');
      const key = `${file}:${line}`;
      const list = byLine.get(key) || [];
      list.push({
        material: component.cryptoProperties.relatedCryptoMaterialProperties?.type,
        scope: prop(component, 'cdx:crypto:keyScope').join('+') || '(none)',
        origin: prop(component, 'cdx:crypto:keyOrigin').join('+') || '(none)',
      });
      byLine.set(key, list);
    }
  }
  return { byLine, total };
}

function readCase(entries, entry, material, line) {
  const found = (entries.byLine.get(`${entry.file}:${line}`) || []).filter((e) => e.material === material);
  if (!found.length) {
    return { scope: 'no entry', origin: 'no entry', count: 0 };
  }
  return { ...found[0], count: found.length };
}

const M = {
  M1: (c, read) => (read.scope === 'no entry' ? 'no entry' : read.scope === 'module' ? 'static' : read.scope === 'call' ? 'ephemeral' : 'unknown'),
  M2: (c, read) => {
    const m1 = M.M1(c, read);
    return m1 === 'ephemeral' && c.flow !== 'dropped' ? 'static' : m1;
  },
  M3: (c) => {
    if (c.input === 'stored' || c.input === 'once' || c.useInFunction === 'local-loop') {
      return 'static';
    }
    if (c.input === 'fresh' && c.useInFunction === 'local-single') {
      return 'ephemeral';
    }
    return 'unknown';
  },
  M4: (c, read) => {
    if (read.origin === 'no entry') {
      return 'no entry';
    }
    const origins = read.origin.split('+');
    return origins.every((o) => ['file', 'environment', 'literal'].includes(o)) ? 'static' : 'unknown';
  },
};
const LABELS = {
  M1: 'M1  keyScope as lifetime (module -> static, call -> ephemeral, unknown -> unknown)',
  M2: 'M2  M1, and a key that is stored or returned is static',
  M3: 'M3  honest: a lifetime only where the source proves it',
  M4: 'M4  honest with the scanner\'s properties only (origin file/environment/literal -> static)',
};
// M1 and M2 as a tool reading both properties would apply them: a key whose
// keyOrigin is file, environment or literal is static, whatever its scope.
const originFirst = (mapping) => (c, read) => (M.M4(c, read) === 'static' ? 'static' : mapping(c, read));
const VARIANTS = { 'M1, origin first': originFirst(M.M1), 'M2, origin first': originFirst(M.M2) };
// The grid in four parts, by what decides the lifetime.
const SUBSETS = [
  ['all', () => true],
  ['made fresh', (c) => c.input === 'fresh'],
  ['made once', (c) => c.input === 'once'],
  ['stored', (c) => c.input === 'stored'],
  ['from the caller', (c) => c.input === 'caller'],
];

const TRUTHS = ['ephemeral', 'static', 'caller decides'];
const ANSWERS = ['ephemeral', 'static', 'unknown', 'no entry'];
const verdict = (truth, answer) => {
  if (answer === 'no entry') {
    return 'no entry';
  }
  if (answer === 'unknown') {
    return truth === 'caller decides' ? 'right' : 'unknown';
  }
  return answer === truth ? 'right' : 'wrong';
};

const pad = (value, width) => String(value).padStart(width);
function confusion(rows) {
  const lines = [];
  lines.push(`  ${'measured \\ answered'.padEnd(20)}${ANSWERS.map((a) => pad(a, 11)).join('')}${pad('files', 8)}`);
  for (const truth of TRUTHS) {
    const subset = rows.filter((r) => r.truth === truth);
    lines.push(`  ${truth.padEnd(20)}${ANSWERS.map((a) => pad(subset.filter((r) => r.answer === a).length, 11)).join('')}${pad(subset.length, 8)}`);
  }
  const tally = { right: 0, wrong: 0, unknown: 0, 'no entry': 0 };
  for (const r of rows) {
    tally[verdict(r.truth, r.answer)]++;
  }
  lines.push(`  right ${tally.right}, wrong ${tally.wrong}, unknown where the code decides ${tally.unknown}, no entry ${tally['no entry']} (of ${rows.length})`);
  return { lines, tally };
}

const sets = cbomPaths.map((path) => ({ path, name: basename(path), entries: keyEntries(path) }));
const main = sets[0];
const rows = manifest.cases.map((c) => {
  const material = manifest.kinds[c.kind].material;
  const read = readCase(main.entries, c, material, c.siteLine);
  return { c, read, truth: oracle.cases[c.id].truth };
});

console.log(`CBOM: ${main.name}, ${main.entries.total} key entries in all`);
console.log(`grid files with a key entry at the line of the making call: ${rows.filter((r) => r.read.count).length} of ${rows.length}` +
  ` (more than one entry of that material there: ${rows.filter((r) => r.read.count > 1).length})`);
for (const other of sets.slice(1)) {
  const same = manifest.cases.filter((c) => {
    const material = manifest.kinds[c.kind].material;
    const a = readCase(main.entries, c, material, c.siteLine);
    const b = readCase(other.entries, c, material, c.siteLine);
    return a.scope === b.scope && a.origin === b.origin;
  }).length;
  console.log(`same keyScope and keyOrigin in ${other.name}: ${same} of ${manifest.cases.length} (${other.entries.total} key entries in all)`);
}

// What the scanner writes, by axis.
const tabulate = (title, axis, values) => {
  console.log('');
  console.log(title);
  for (const value of values) {
    const subset = rows.filter((r) => r.c[axis] === value.id);
    const counts = new Map();
    for (const r of subset) {
      const key = `scope ${r.read.scope}, origin ${r.read.origin}`;
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    console.log(`  ${value.id.padEnd(16)}${[...counts].map(([k, n]) => `${k}: ${n}`).join('; ')}`);
  }
};
tabulate('what the scanner wrote, by how the key gets its value (24 files each)', 'origin', manifest.origins);
tabulate('what the scanner wrote, by what happens to the key after (36 files each)', 'flow', manifest.flows);

const results = {};
for (const id of Object.keys(M)) {
  const scored = rows.map((r) => ({ ...r, answer: M[id](r.c, r.read) }));
  results[id] = scored;
  console.log('');
  console.log(LABELS[id]);
  const { lines } = confusion(scored);
  for (const line of lines) {
    console.log(line);
  }
}

// verdicts.csv: one line per file of the grid.
const csv = [
  'file,kind,origin,flow,cadence,measured,measured_fresh_caller,measured_fixed_caller,keyScope,keyOrigin,M1,M2,M3,M4',
  ...rows.map((r) => {
    const runs = oracle.cases[r.c.id].runs;
    const lifetime = (run) => (run.distinct === oracle.operations ? 'ephemeral' : run.distinct === 1 ? 'static' : `${run.distinct} keys`);
    const byCaller = (caller) => {
      const run = runs.find((x) => x.caller === caller);
      return run ? lifetime(run) : '';
    };
    return [
      r.c.file,
      r.c.kind,
      r.c.origin,
      r.c.flow,
      r.c.cadence,
      r.truth,
      byCaller('fresh'),
      byCaller('fixed'),
      r.read.scope,
      r.read.origin,
      ...Object.keys(M).map((id) => results[id].find((x) => x.c.id === r.c.id).answer),
    ].join(',');
  }),
];
writeFileSync('verdicts.csv', `${csv.join('\n')}\n`);

// One line per mapping: right / wrong / unknown in each part of the grid.
console.log('');
console.log('right / wrong / unknown, by part of the grid (made fresh: generated, derived-fresh; made once: module, lazy;');
console.log('stored: derived-fixed, unwrapped, file, environment; from the caller: parameter)');
const sizes = SUBSETS.map(([name, test]) => `${name} (${rows.filter((r) => test(r.c)).length})`);
console.log(`  ${'mapping'.padEnd(18)}${sizes.map((s) => s.padStart(22)).join('')}`);
const summaryOf = (id, mapping) => {
  const cells = SUBSETS.map(([, test]) => {
    const t = { right: 0, wrong: 0, unknown: 0, 'no entry': 0 };
    for (const r of rows.filter((x) => test(x.c))) {
      t[verdict(r.truth, mapping(r.c, r.read))]++;
    }
    return `${t.right} / ${t.wrong} / ${t.unknown}${t['no entry'] ? ` / ${t['no entry']} none` : ''}`;
  });
  console.log(`  ${id.padEnd(18)}${cells.map((s) => s.padStart(22)).join('')}`);
};
for (const id of Object.keys(M)) {
  summaryOf(id, M[id]);
}
for (const [id, mapping] of Object.entries(VARIANTS)) {
  summaryOf(id, mapping);
}

// Where each mapping goes wrong or says unknown, by origin and cadence.
console.log('');
console.log('wrong answers by how the key gets its value and cadence (each cell: 12 files, 6 flows x 2 kinds)');
const cadences = manifest.cadences.map((c) => c.id);
console.log(`  ${'origin'.padEnd(16)}${Object.keys(M).map((id) => cadences.map((cad) => pad(`${id} ${cad}`, 10)).join('')).join('')}`);
for (const origin of manifest.origins) {
  const cells = Object.keys(M).map((id) =>
    cadences
      .map((cad) =>
        pad(results[id].filter((r) => r.c.origin === origin.id && r.c.cadence === cad && verdict(r.truth, r.answer) === 'wrong').length, 10),
      )
      .join(''),
  );
  console.log(`  ${origin.id.padEnd(16)}${cells.join('')}`);
}
console.log('');
console.log('wrong answers by what happens to the key after and cadence (each cell: 18 files, 9 origins x 2 kinds)');
console.log(`  ${'flow'.padEnd(16)}${Object.keys(M).map((id) => cadences.map((cad) => pad(`${id} ${cad}`, 10)).join('')).join('')}`);
for (const flow of manifest.flows) {
  const cells = Object.keys(M).map((id) =>
    cadences
      .map((cad) =>
        pad(results[id].filter((r) => r.c.flow === flow.id && r.c.cadence === cad && verdict(r.truth, r.answer) === 'wrong').length, 10),
      )
      .join(''),
  );
  console.log(`  ${flow.id.padEnd(16)}${cells.join('')}`);
}
console.log('');
console.log('M3 unknown, by how the key gets its value and what happens after (both kinds and cadences)');
for (const origin of manifest.origins) {
  const unknown = results.M3.filter((r) => r.c.origin === origin.id && r.answer === 'unknown');
  if (unknown.length) {
    const flows = [...new Set(unknown.map((r) => r.c.flow))];
    const truths = new Map();
    for (const r of unknown) {
      truths.set(r.truth, (truths.get(r.truth) || 0) + 1);
    }
    console.log(`  ${origin.id.padEnd(16)}${unknown.length} files (flows: ${flows.join(', ')}); measured: ${[...truths].map(([t, n]) => `${t} ${n}`).join(', ')}`);
  }
}

// The controls: two scripts with the loop at the top level, one with no key.
console.log('');
console.log('controls (outside the grid)');
for (const control of manifest.controls) {
  const measured = oracle.controls[control.id].measured;
  if (control.kind === 'none') {
    const any = [...main.entries.byLine.keys()].filter((k) => k.startsWith(`${control.file}:`)).length;
    console.log(`  ${control.id.padEnd(20)}measured ${measured.padEnd(13)}key entries in the file: ${any}`);
    continue;
  }
  const read = readCase(main.entries, control, manifest.kinds[control.kind].material, control.siteLine);
  const m1 = M.M1(control, read);
  console.log(`  ${control.id.padEnd(20)}measured ${measured.padEnd(13)}scope ${read.scope}, origin ${read.origin}; M1 says ${m1} (${verdict(measured, m1)})`);
}

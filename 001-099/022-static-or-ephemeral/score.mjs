// Compares what a CBOM says about each key with what oracle.json measured.
//
//   node score.mjs <cbom> [<cbom> ...]
//
// For every file of the grid it looks for the key entry the scanner wrote at
// the line of the call that makes the key (manifest.json, siteLine), of the
// kind's material (secret-key for AES, private-key for X25519), and reads its
// cdx:crypto:keyScope and cdx:crypto:keyOrigin. Then it turns each entry into
// a lifetime five ways and prints one table per reading. Only M1 and M4 use
// nothing but what the scanner wrote. M2s, M2u and M3 are rules applied by
// this script to facts the generator recorded for each file (manifest.json):
// they measure the rule, as if a perfect reader had found those facts, and
// they are not the result of any tool.
//
//   M1   keyScope read as a lifetime: module -> static, call -> ephemeral,
//        unknown -> unknown. A baseline: the scanner's documentation says
//        keyScope tells where the key is held, not how long it is used.
//   M2s  M1, and a key that is stored or returned is static.
//   M2u  M1, and a key that is stored or returned is unknown.
//        The discussion says such a key "is not ephemeral" and that a tool
//        should say unknown when it cannot tell; M2s and M2u are our two
//        readings of that. "Stored or returned" is storedOrReturned in
//        manifest.json.
//   M3   only what holds without looking at the callers of the code that
//        makes the key (input and useInFunction in manifest.json):
//          the value is stored outside the program (a file, the
//          environment, a wrapped blob read from a file, HKDF
//          with a fixed salt)                                   -> static
//          the key is made at most once per load of the module,
//          by construction (at the top level outside any loop,
//          or memoized as a promise)                            -> static
//          a new value that stays in its function and serves
//          one operation there                                  -> ephemeral
//          anything else                                        -> unknown
//        Its first version also said static for a key that stays in its
//        function and serves a loop. That does not hold without the callers:
//        the loop runs once when main is called with one message. The count
//        is printed below.
//   M4   the scanner's properties only, and nothing they do not prove:
//        keyOrigin file, environment or literal -> static; else unknown.
//
// A file's measured lifetime is ephemeral or static when every run of it
// agreed (the file decides), and "caller decides" otherwise. For a file the
// caller decides, unknown is the only answer that holds for every caller, and
// any definite value is counted apart, as "definite".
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

const storedOrigin = (read) => read.origin !== 'no entry' && read.origin.split('+').every((o) => ['file', 'environment', 'literal'].includes(o));
const M = {
  M1: (c, read) => (read.scope === 'no entry' ? 'no entry' : read.scope === 'module' ? 'static' : read.scope === 'call' ? 'ephemeral' : 'unknown'),
  M2s: (c, read) => (M.M1(c, read) === 'ephemeral' && c.storedOrReturned ? 'static' : M.M1(c, read)),
  M2u: (c, read) => (M.M1(c, read) === 'ephemeral' && c.storedOrReturned ? 'unknown' : M.M1(c, read)),
  M3: (c) => {
    if (c.input === 'stored' || c.input === 'once') {
      return 'static';
    }
    return c.input === 'fresh' && c.useInFunction === 'local-single' ? 'ephemeral' : 'unknown';
  },
  M4: (c, read) => (read.origin === 'no entry' ? 'no entry' : storedOrigin(read) ? 'static' : 'unknown'),
};
const LABELS = {
  M1: 'M1   keyScope read as a lifetime (module -> static, call -> ephemeral); a baseline, not what the scanner claims',
  M2s: 'M2s  M1, and a key that is stored or returned is static (a rule on the grid\'s facts, not a tool)',
  M2u: 'M2u  M1, and a key that is stored or returned is unknown (a rule on the grid\'s facts, not a tool)',
  M3: 'M3   only what holds without the callers of the code that makes the key (a rule on the grid\'s facts, not a tool)',
  M4: 'M4   the scanner\'s properties only: keyOrigin file, environment or literal -> static, else unknown',
};
// M1 and M2s as a tool reading both properties would apply them: a key whose
// keyOrigin is file, environment or literal is static, whatever its scope.
const originFirst = (mapping) => (c, read) => (storedOrigin(read) ? 'static' : mapping(c, read));
const VARIANTS = { 'M1, origin first': originFirst(M.M1), 'M2s, origin first': originFirst(M.M2s), 'M2u, origin first': originFirst(M.M2u) };
// The grid in four parts, by what the making call gives.
const SUBSETS = [
  ['all', () => true],
  ['made fresh', (c) => c.input === 'fresh'],
  ['made once', (c) => c.input === 'once'],
  ['stored', (c) => c.input === 'stored'],
  ['caller bytes', (c) => c.input === 'caller'],
];

const TRUTHS = ['ephemeral', 'static', 'caller decides'];
const ANSWERS = ['ephemeral', 'static', 'unknown', 'no entry'];
// right, wrong or unknown where the file decides; holds or definite where the caller does.
const verdict = (truth, answer) => {
  if (answer === 'no entry') {
    return 'no entry';
  }
  if (truth === 'caller decides') {
    return answer === 'unknown' ? 'holds' : 'definite';
  }
  if (answer === 'unknown') {
    return 'unknown';
  }
  return answer === truth ? 'right' : 'wrong';
};
const tallyOf = (rows, mapping) => {
  const t = { right: 0, wrong: 0, unknown: 0, holds: 0, definite: 0, 'no entry': 0 };
  for (const r of rows) {
    t[verdict(r.truth, mapping(r.c, r.read))]++;
  }
  return t;
};

const pad = (value, width) => String(value).padStart(width);
function confusion(rows, mapping) {
  const lines = [];
  lines.push(`  ${'measured \\ answered'.padEnd(20)}${ANSWERS.map((a) => pad(a, 11)).join('')}${pad('files', 8)}`);
  for (const truth of TRUTHS) {
    const subset = rows.filter((r) => r.truth === truth);
    lines.push(`  ${truth.padEnd(20)}${ANSWERS.map((a) => pad(subset.filter((r) => mapping(r.c, r.read) === a).length, 11)).join('')}${pad(subset.length, 8)}`);
  }
  const t = tallyOf(rows, mapping);
  const decided = rows.filter((r) => r.truth !== 'caller decides').length;
  lines.push(`  the ${decided} files the file decides: right ${t.right}, wrong ${t.wrong}, unknown ${t.unknown}`);
  lines.push(`  the ${rows.length - decided} files the caller decides: unknown ${t.holds}, a definite value ${t.definite}`);
  return lines;
}

const sets = cbomPaths.map((path) => ({ path, name: basename(path), entries: keyEntries(path) }));
const main = sets[0];
const rows = manifest.cases.map((c) => {
  const material = manifest.kinds[c.kind].material;
  const read = readCase(main.entries, c, material, c.siteLine);
  return { c, read, truth: oracle.cases[c.id].truth };
});
const countBy = (values) => {
  const counts = new Map();
  for (const value of values) {
    counts.set(value, (counts.get(value) || 0) + 1);
  }
  return [...counts].map(([value, n]) => `${value} ${n}`).join(', ');
};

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
console.log(`measured (oracle.json): ${countBy(rows.map((r) => r.truth))}`);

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

for (const id of Object.keys(M)) {
  console.log('');
  console.log(LABELS[id]);
  for (const line of confusion(rows, M[id])) {
    console.log(line);
  }
  if (id === 'M3') {
    const loop = rows.filter((r) => r.c.useInFunction === 'local-loop' && (r.c.input === 'fresh' || r.c.input === 'caller'));
    console.log(`  the clause taken out of M3 (a key that stays in its function and serves a loop is static): ${loop.length} files, measured ${countBy(loop.map((r) => r.truth))}`);
  }
}

// One line per reading and part of the grid.
console.log('');
console.log('by part of the grid, by what the making call gives (made fresh: generated, derived-fresh; made once: module, lazy;');
console.log('stored: derived-fixed, unwrapped, file, environment; caller bytes: parameter).');
console.log('each cell: right / wrong / unknown where the file decides, then unknown / definite where the caller decides');
const sizes = SUBSETS.map(([name, test]) => `${name} (${rows.filter((r) => test(r.c)).length})`);
console.log(`  ${'reading'.padEnd(19)}${sizes.map((s) => s.padStart(25)).join('')}`);
const summaryOf = (id, mapping) => {
  const cells = SUBSETS.map(([, test]) => {
    const t = tallyOf(rows.filter((x) => test(x.c)), mapping);
    return `${t.right} / ${t.wrong} / ${t.unknown}, ${t.holds} / ${t.definite}`;
  });
  console.log(`  ${id.padEnd(19)}${cells.map((s) => s.padStart(25)).join('')}`);
};
for (const id of Object.keys(M)) {
  summaryOf(id, M[id]);
}
for (const [id, mapping] of Object.entries(VARIANTS)) {
  summaryOf(id, mapping);
}

// Pairs of files that get the same entry.
const twin = (c, change) => rows.find((r) => r.c.id === `${c.kind}/${change.origin ?? c.origin}/${c.flow}-${change.cadence ?? c.cadence}`);
const sameEntry = (a, b) => a.read.scope === b.read.scope && a.read.origin === b.read.origin;
const lifetimeIn = (row, shape) => {
  const set = new Set(oracle.cases[row.c.id].runs.filter((run) => run.shape === shape).map((run) => run.lifetime));
  return set.size === 1 ? [...set][0] : 'caller decides';
};
console.log('');
console.log('pairs of files that differ in one thing');
const cadencePairs = rows.filter((r) => r.c.input === 'fresh' && r.c.cadence === 'each').map((r) => [r, twin(r.c, { cadence: 'once' })]);
console.log(`  a fresh key made once per operation, and its twin made once per call of main: ${cadencePairs.length} pairs`);
console.log(`    the same keyScope and keyOrigin: ${cadencePairs.filter(([a, b]) => sameEntry(a, b)).length}`);
const SHAPE_TEXT = {
  batch: 'once with the eight messages',
  single: 'eight times with one message, one call after the other',
  concurrent: 'eight times with one message, all at once',
};
for (const shape of oracle.shapes) {
  const opposite = cadencePairs.filter(([a, b]) => lifetimeIn(a, shape) !== lifetimeIn(b, shape)).length;
  console.log(`    measured lifetimes differ, with main called ${SHAPE_TEXT[shape]}: ${opposite}`);
}
const saltPairs = rows.filter((r) => r.c.origin === 'derived-fresh').map((r) => [r, twin(r.c, { origin: 'derived-fixed' })]);
console.log(`  HKDF with a new salt, and its twin with a fixed salt: ${saltPairs.length} pairs`);
console.log(`    the same keyScope and keyOrigin: ${saltPairs.filter(([a, b]) => sameEntry(a, b)).length}`);
console.log(`    measured lifetimes differ: ${saltPairs.filter(([a, b]) => a.truth !== b.truth).length}`);

// The caveat of the discussion, measured.
console.log('');
console.log('keys made fresh, once per operation, and then stored or returned');
const perCallKept = rows.filter((r) => r.c.input === 'fresh' && r.c.cadence === 'each' && r.c.storedOrReturned);
console.log(`  files: ${perCallKept.length}; measured: ${countBy(perCallKept.map((r) => r.truth))}`);
console.log(`  where the key is after its one operation: ${countBy(perCallKept.map((r) => `${r.c.afterUse} (${r.c.flow})`))}`);
const ephemeral = rows.filter((r) => r.truth === 'ephemeral');
console.log(`  of the ${ephemeral.length} files measured ephemeral: ${countBy(ephemeral.map((r) => r.c.afterUse))}`);

// A key per call of main, and the opposite of the 20 above: storage that let a key be reused.
const runsOf = (row) => oracle.cases[row.c.id].runs;
const perCall = rows.filter((r) => r.c.input === 'fresh' && r.c.cadence === 'once');
const oneKeyPerCall = perCall.filter((r) => runsOf(r).every((run) => (run.lifetime === 'static') === (run.shape === 'batch')));
console.log('');
console.log('keys made fresh, once per call of main');
console.log(`  files: ${perCall.length}; one key per call in every run (one key when a call brings the eight messages, eight keys otherwise): ${oneKeyPerCall.length}`);
const overwritten = rows.filter((r) => {
  const life = (shape) => runsOf(r).find((run) => run.shape === shape && run.caller === 'fresh')?.lifetime;
  return r.c.input === 'caller' && life('single') === 'ephemeral' && life('concurrent') === 'static';
});
console.log('keys made from new bytes of the caller on every call, and kept where the next call overwrites them');
console.log(`  files where eight calls in turn used eight keys and eight calls at once used one: ${overwritten.length} (${countBy(overwritten.map((r) => r.c.flow))})`);

console.log('');
console.log('M3 unknown, by how the key gets its value and what happens after');
for (const origin of manifest.origins) {
  const unknown = rows.filter((r) => r.c.origin === origin.id && M.M3(r.c, r.read) === 'unknown');
  if (unknown.length) {
    console.log(`  ${origin.id.padEnd(16)}${unknown.length} files (flows: ${[...new Set(unknown.map((r) => r.c.flow))].join(', ')}); measured: ${countBy(unknown.map((r) => r.truth))}`);
  }
}
const m3Unknown = rows.filter((r) => M.M3(r.c, r.read) === 'unknown');
console.log(`  all: ${m3Unknown.length} files; measured: ${countBy(m3Unknown.map((r) => r.truth))}`);

// verdicts.csv: one line per file of the grid.
const cell = (row, shape) => oracle.cases[row.c.id].runs.filter((run) => run.shape === shape).map((run) => run.lifetime).join('|');
const csv = [
  `file,kind,origin,flow,cadence,measured,decided_by,batch,single,concurrent,keyScope,keyOrigin,${Object.keys(M).join(',')}`,
  ...rows.map((r) =>
    [
      r.c.file,
      r.c.kind,
      r.c.origin,
      r.c.flow,
      r.c.cadence,
      r.truth,
      oracle.cases[r.c.id].decidedBy,
      cell(r, 'batch'),
      cell(r, 'single'),
      cell(r, 'concurrent'),
      r.read.scope,
      r.read.origin,
      ...Object.keys(M).map((id) => M[id](r.c, r.read)),
    ].join(','),
  ),
];
writeFileSync('verdicts.csv', `${csv.join('\n')}\n`);

// The controls, outside the grid.
console.log('');
console.log('controls (outside the grid)');
for (const control of manifest.controls) {
  const measured = oracle.controls[control.id].measured;
  if (control.kind === 'none') {
    const any = [...main.entries.byLine.keys()].filter((k) => k.startsWith(`${control.file}:`)).length;
    console.log(`  ${control.id.padEnd(27)}measured ${measured.padEnd(46)}key entries in the file: ${any}`);
    continue;
  }
  const read = readCase(main.entries, control, manifest.kinds[control.kind].material, control.siteLine);
  const m1 = M.M1(control, read);
  const atOnce = oracle.controls[control.id].atOnce;
  const shown = atOnce === measured ? measured : `${measured}; at once ${atOnce}`;
  const says = atOnce !== measured ? 'the caller decides' : measured === 'ephemeral' || measured === 'static' ? (m1 === measured ? 'right' : 'wrong') : 'neither value';
  console.log(`  ${control.id.padEnd(27)}measured ${shown.padEnd(46)}scope ${read.scope}, origin ${read.origin}; M1 says ${m1} (${says})`);
}

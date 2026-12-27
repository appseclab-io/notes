// Reads the CBOMs of cboms/ against manifest.json and manifest-files.json and
// prints what each scanner release says of each case: the grid, the tables around it, the
// files, which fields carry the set, and what a policy can read. It also writes
// verdicts.csv. Run it from this folder: node read-matrix.mjs
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { keyOfFile, readCbom } from './cbom.mjs';
import { SET_NAMES, SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const files = JSON.parse(readFileSync(join(HERE, 'manifest-files.json'), 'utf8')).files;
const SCANNERS = [
  ['13.9.0', 'cdxgen 13.9.0'],
  ['cdb9f7ae7', 'cdxgen master cdb9f7a'],
  ['13.12.0', 'cdxgen 13.12.0'],
  ['theia', 'CBOMkit-theia'],
  ['theia-1.3.0', 'CBOMkit-theia 1.3.0'],
].filter(([id]) => existsSync(join(HERE, 'cboms', `cases-${id}.json`)));
const CODE = SCANNERS.filter(([id]) => !id.startsWith('theia')); // the scanners that read code
const scans = {};
for (const [id] of SCANNERS) {
  scans[id] = {};
  for (const part of ['cases', 'files']) {
    const path = join(HERE, 'cboms', `${part}-${id}.json`);
    scans[id][part] = existsSync(path) && readFileSync(path, 'utf8').trim() ? readCbom(path) : null;
  }
}
// sonar-cryptography scanned the Java project only.
const SONARS = [
  ['sonar', 'sonar-cryptography 1.7.0', 'java-sonar.json'],
  ['sonar-2.1.0', 'sonar-cryptography 2.1.0', 'java-sonar-2.1.0.json'],
].filter(([, , file]) => existsSync(join(HERE, 'cboms', file)));
for (const [id, , file] of SONARS) scans[id] = { cases: readCbom(join(HERE, 'cboms', file)), files: null };

const SYMBOL = { right: '#', more: '+', part: '~', wrong: 'x', family: '?', listed: '-', none: '.' };
const PARTS = ['hash', 'level', 'profile'];

// The verdict for a code file: what its SLH-DSA entries say against the set it runs.
function verdictOf(entries, set) {
  const own = entries.filter((entry) => entry.family || entry.set);
  if (own.length === 0) return { verdict: 'none', own };
  const truth = SETS[set];
  const wanted = { hash: truth.hash, level: truth.level, profile: truth.profile };
  const named = new Set(own.map((entry) => entry.set).filter(Boolean));
  if (named.has(set)) return { verdict: named.size === 1 ? 'right' : 'more', own };
  if (named.size) return { verdict: 'wrong', own };
  const contradicts = own.some((entry) => PARTS.some((part) => entry.parts[part] && entry.parts[part] !== wanted[part]));
  if (contradicts) return { verdict: 'wrong', own };
  return { verdict: own.some((entry) => PARTS.some((part) => entry.parts[part])) ? 'part' : 'family', own };
}
const entriesOf = (scan, file) => scan?.algorithmsOfFile.get(file) ?? [];
const count = (list) => Object.fromEntries(Object.keys(SYMBOL).map((key) => [key, list.filter((verdict) => verdict === key).length]));
const line = (counts) => Object.entries(counts).filter(([, n]) => n).map(([key, n]) => `${key} ${n}`).join(', ') || 'nothing';

const rows = [];
const verdicts = {};
for (const item of manifest.cases) {
  verdicts[item.file] = {};
  for (const [id] of SCANNERS) {
    const scan = scans[id].cases;
    const entries = entriesOf(scan, item.file);
    if (item.group === 'negative') {
      const said = [...new Set(entries.filter((entry) => entry.family || entry.set).map((entry) => entry.set ?? 'SLH-DSA, no set'))].sort();
      verdicts[item.file][id] = { verdict: said.join(' + ') || 'none', own: entries };
    } else verdicts[item.file][id] = verdictOf(entries, item.set);
  }
  if (item.group === 'java') for (const [id] of SONARS) verdicts[item.file][id] = verdictOf(entriesOf(scans[id].cases, item.file.replace(/^java\//, '')), item.set);
}

// ---------------------------------------------------------------------------
console.log('== 1. Totals: code files, by group and scanner');
for (const group of ['grid', 'more', 'unwritten', 'java', 'go', 'python']) {
  const items = manifest.cases.filter((item) => item.group === group);
  for (const [id, title] of [...SCANNERS, ...(group === 'java' ? SONARS : [])]) {
    console.log(`  ${group.padEnd(9)} ${title.padEnd(24)} of ${items.length}: ${line(count(items.map((item) => verdicts[item.file][id]?.verdict)))}`);
  }
}
console.log(`  symbols: ${Object.entries(SYMBOL).map(([key, symbol]) => `${symbol} ${key}`).join(', ')}; part = some of hash, level and profile, none wrong; family = SLH-DSA with no part; listed = a key entry with nothing that says SLH-DSA`);
console.log('  wrong, by the set the file runs and the set its entry says (grid):');
for (const [id, title] of CODE) {
  const pairs = new Map();
  for (const item of manifest.cases.filter((one) => one.group === 'grid' && verdicts[one.file][id].verdict === 'wrong')) {
    const said = verdicts[item.file][id].own.map((entry) => entry.set).filter(Boolean).map((set) => SETS[set].level).join('+');
    const key = `runs ${SETS[item.set].level} (category ${SETS[item.set].category}) -> listed as ${said}`;
    pairs.set(key, (pairs.get(key) ?? 0) + 1);
  }
  console.log(`    ${title}: ${[...pairs].map(([key, n]) => `${key}: ${n}`).join('; ')}`);
}
// Does every entry that names a set carry fields that agree with the name?
for (const [id, title] of SCANNERS) {
  for (const part of ['cases', 'files']) {
    const scan = scans[id][part];
    if (!scan) continue;
    const named = scan.algorithms.filter((entry) => entry.set);
    const disagree = named.filter((entry) => {
      const facts = SETS[entry.set];
      const psi = /^(?:(sha2|shake)[-_ ]?)?(128|192|256)([sf])?$/i.exec(String(entry.where.psi ?? ''));
      const psiBad = entry.where.psi !== null && (!psi || (psi[1] && psi[1].toUpperCase() !== facts.hash) || psi[2] !== facts.level || (psi[3] && psi[3] !== facts.profile));
      const nistBad = entry.where.nist !== null && Number(entry.where.nist) !== facts.category;
      return psiBad || nistBad;
    });
    console.log(`  fields against the name, ${title}, ${part}: ${named.length} entries name a set, ${disagree.length} carry a parameterSetIdentifier or nistQuantumSecurityLevel that disagrees`);
  }
}

console.log('\n== 2. The grid, by set (3,072 files, 256 per set)');
console.log(`  ${'set'.padEnd(20)} ${CODE.map(([, title]) => title.padEnd(48)).join(' ')}`);
for (const set of SET_NAMES) {
  const items = manifest.cases.filter((item) => item.group === 'grid' && item.set === set);
  console.log(`  ${set.padEnd(20)} ${CODE.map(([id]) => line(count(items.map((item) => verdicts[item.file][id].verdict))).padEnd(48)).join(' ')}`);
}
// Is the grid of every set the same, symbol for symbol?
for (const [id, title] of CODE) {
  const shapes = new Set(SET_NAMES.map((set) => manifest.cases.filter((item) => item.group === 'grid' && item.set === set).map((item) => SYMBOL[verdicts[item.file][id].verdict]).join('')));
  console.log(`  ${title}: ${shapes.size === 1 ? 'the 12 grids are the same, symbol for symbol' : `${shapes.size} different grids`}`);
}

console.log('\n== 3. One grid in full: SLH-DSA-SHA2-128s. A line is a way to reach the function, a column a way to write the name');
const grid = manifest.grids[0];
for (const [id, title] of CODE) {
  console.log(`  ${title}`);
  console.log(`  ${''.padEnd(16)} ${grid.values.map(([value], index) => String(index + 1).padStart(2)).join('')}`);
  for (const [access] of grid.access) {
    const marks = grid.values.map(([value]) => {
      const item = manifest.cases.find((one) => one.group === 'grid' && one.set === grid.set && one.access === access && one.value === value);
      return ` ${SYMBOL[verdicts[item.file][id].verdict]}`;
    });
    console.log(`  ${access.padEnd(16)} ${marks.join('')}`);
  }
}
console.log(`  columns: ${grid.values.map(([value], index) => `${index + 1} ${value}`).join(', ')}`);

console.log('\n== 4. By way to write the name, all 12 sets (192 files each): right / wrong / none');
for (const [value] of grid.values) {
  const items = manifest.cases.filter((item) => item.group === 'grid' && item.value === value);
  console.log(`  ${value.padEnd(26)} ${CODE.map(([id, title]) => `${title}: ${line(count(items.map((item) => verdicts[item.file][id].verdict)))}`).join(' | ')}`);
}

console.log('\n== 5. What the entries of a right or wrong code file carry (grid, more, unwritten)');
for (const [id, title] of CODE) {
  const shapes = new Map();
  for (const item of manifest.cases.filter((one) => ['grid', 'more', 'unwritten'].includes(one.group))) {
    for (const entry of verdicts[item.file][id].own ?? []) {
      const truth = SETS[entry.set ?? item.set];
      const key = `name ${entry.where.name ? 'has the set' : 'no set'}; oid ${entry.oid ? 'of the set' : 'none'}; algorithmFamily ${entry.where.familyField ?? 'none'}; parameterSetIdentifier ${entry.where.psi ?? 'none'}${entry.where.psi ? '' : ''}; nistQuantumSecurityLevel ${entry.where.nist ?? 'none'}${entry.where.nist !== null && entry.set ? (Number(entry.where.nist) === truth.category ? ' (right)' : ' (WRONG)') : ''}`;
      const generic = key.replace(/(SHA2|SHAKE)-(128|192|256)[sf]/, '<hash>-<level><profile>').replace(/nistQuantumSecurityLevel [135] \(right\)/, 'nistQuantumSecurityLevel = category (right)');
      shapes.set(generic, (shapes.get(generic) ?? 0) + 1);
    }
  }
  console.log(`  ${title}`);
  for (const [shape, n] of shapes) console.log(`    ${n} x ${shape}`);
}

console.log('\n== 6. More ways, by row: the verdict of each of the 12 sets');
const moreRows = manifest.tables.find((table) => table.group === 'more').rows;
for (const [row] of moreRows) {
  const marks = CODE.map(([id]) => SET_NAMES.map((set) => SYMBOL[verdicts[manifest.cases.find((item) => item.group === 'more' && item.set === set && item.row === row).file][id].verdict]).join('')).join('  ');
  console.log(`  ${row.padEnd(20)} ${marks}`);
}
console.log(`  (blocks: ${CODE.map(([, title]) => title).join(', ')}; sets in the order of facts.mjs)`);

console.log('\n== 7. The set only in the key the caller passes (SLH-DSA-SHA2-128s)');
for (const item of manifest.cases.filter((one) => one.group === 'unwritten')) console.log(`  ${item.file.padEnd(44)} ${SCANNERS.map(([id, title]) => `${title}: ${verdicts[item.file][id].verdict}`).join(' | ')}`);

console.log('\n== 8. Code that names a set and does not use it: what each scanner lists');
for (const item of manifest.cases.filter((one) => one.group === 'negative')) {
  console.log(`  ${item.file} runs ${item.expect.runs.join(', ') || 'no SLH-DSA'}`);
  for (const [id, title] of CODE) console.log(`    ${title.padEnd(24)} ${verdicts[item.file][id].verdict}`);
}

console.log('\n== 9. Java, Go, Python: do the CBOMs of the code list them at all?');
for (const group of ['java', 'go', 'python']) {
  const items = manifest.cases.filter((item) => item.group === group);
  for (const [id, title] of [...SCANNERS, ...(group === 'java' ? SONARS : [])]) {
    const seen = items.filter((item) => verdicts[item.file][id]?.verdict !== 'none').length;
    console.log(`  ${group.padEnd(7)} ${title.padEnd(24)} ${seen} of ${items.length} files have an SLH-DSA entry`);
  }
}
// The Java cases by way of writing: the file name starts with the way (Jca_, JcaName_, ...).
const javaItems = manifest.cases.filter((one) => one.group === 'java');
const wayOf = (item) => item.file.split('/').pop().split('_')[0];
for (const [id, title] of [...CODE, ...SONARS]) {
  console.log(`  ${title}, java by way:`);
  for (const way of new Set(javaItems.map(wayOf))) {
    const said = javaItems.filter((item) => wayOf(item) === way).map((item) => verdicts[item.file][id].verdict);
    console.log(`    ${way.padEnd(14)} of ${said.length}: ${line(count(said))}`);
  }
  const own = javaItems.flatMap((item) => verdicts[item.file][id].own ?? []);
  console.log(`    entries on java files: ${own.length}; with parameterSetIdentifier ${own.filter((entry) => entry.where.psi !== null).length}, with nistQuantumSecurityLevel ${own.filter((entry) => entry.where.nist !== null).length}; pre-hash said on ${javaItems.filter((item) => (verdicts[item.file][id].own ?? []).some((entry) => entry.prehash)).length} files`);
}
if (!SONARS.length) console.log('  sonar-cryptography: not run here; see sonar-scan.sh');
// The Java project scanned alone: what is listed, and where it points.
for (const [id, title] of CODE) {
  const path = join(HERE, 'cboms', `java-${id}.json`);
  if (!existsSync(path)) continue;
  const scan = readCbom(path);
  const located = scan.algorithms.filter((entry) => entry.files.length > 0).length;
  const withFields = scan.algorithms.filter((entry) => entry.where.psi !== null || entry.where.nist !== null).length;
  console.log(`  cases/java scanned alone, ${title}: ${scan.algorithms.length} algorithm entries (${scan.algorithms.map((entry) => entry.name).join(', ') || 'none'}); ${located} with a location, ${withFields} with parameterSetIdentifier or nistQuantumSecurityLevel`);
}
// The Node.js cases scanned without java/, go/ and python/: are the verdicts and fields the same?
for (const [id, title] of CODE) {
  const path = join(HERE, 'cboms', `cases-node-${id}.json`);
  if (!existsSync(path)) continue;
  const alone = readCbom(path);
  const nodeItems = manifest.cases.filter((item) => ['grid', 'more', 'unwritten'].includes(item.group));
  const differ = nodeItems.filter((item) => verdictOf(entriesOf(alone, item.file), item.set).verdict !== verdicts[item.file][id].verdict).length;
  const shape = (scan) => scan.algorithms.filter((entry) => entry.set).map((entry) => `${entry.name}|${entry.where.psi}|${entry.where.nist}|${entry.where.familyField}`).sort().join('\n');
  console.log(`  Node.js cases without java/, go/, python/, ${title}: ${differ} of ${nodeItems.length} verdicts differ; the fields of the SLH-DSA entries are ${shape(alone) === shape(scans[id].cases) ? 'the same' : 'NOT the same'}`);
}

console.log('\n== 10. The files of files/: what each scanner says of the key in each');
const fileRows = [];
for (const item of files) {
  const name = item.file.split('/').pop();
  const said = {};
  for (const [id] of SCANNERS) {
    const scan = scans[id].files;
    const read = scan ? keyOfFile(scan, name) : null;
    let verdict = 'none';
    if (read?.key && !read.slh) verdict = 'listed';
    else if (read?.key) {
      if (read.set === item.set) verdict = 'right';
      else if (read.set) verdict = 'wrong';
      else verdict = PARTS.some((part) => read.parts[part]) ? (PARTS.some((part) => read.parts[part] && read.parts[part] !== SETS[item.set][part]) ? 'wrong' : 'part') : 'family';
    }
    said[id] = { verdict, read };
  }
  fileRows.push({ item, said });
}
for (const kind of ['public-key', 'certificate:slh-dsa', 'certificate:hash-slh-dsa']) {
  const items = fileRows.filter(({ item }) => `${item.kind}${item.kind === 'certificate' ? `:${item.variant}` : ''}` === kind);
  console.log(`  ${kind} (${items.length} files)`);
  for (const [id, title] of SCANNERS) {
    const list = items.map(({ said }) => said[id]);
    const prehashSeen = list.filter((one) => one.read?.prehash).length;
    const nist = list.filter((one) => one.read?.nist !== null && one.read?.nist !== undefined);
    const nistRight = list.filter((one, index) => one.read?.nist !== null && one.read?.nist !== undefined && Number(one.read.nist) === SETS[items[index].item.set].category).length;
    const links = [...new Set(list.map((one) => one.read?.linked ?? 'no entry'))].join(' / ');
    console.log(`    ${title.padEnd(24)} ${line(count(list.map((one) => one.verdict))).padEnd(28)} nistQuantumSecurityLevel on ${nist.length} (${nistRight} right); pre-hash visible on ${prehashSeen}; ${links}`);
  }
}

console.log('\n== 11. Policy: can a CBOM point to the code and files that use a set of category 1?');
console.log('  The ABIN recommends SLH-DSA only at 192 and 256 (categories 3 and 5). The CNSA 2.0 FAQ approves no SLH-DSA for NSS.');
console.log('  Three rules read a CBOM: (a) nistQuantumSecurityLevel = 1; (b) parameterSetIdentifier says 128; (c) the name or OID names a 128 set.');
const SCOPES = [
  ['Node.js code', (item) => ['grid', 'more', 'unwritten', 'negative'].includes(item.group)],
  ['Java, Go, Python (FIPS 205 sets; the 12 SPHINCS+ programs left out)', (item) => ['java', 'go', 'python'].includes(item.group) && item.variant !== 'sphincs'],
  ['files of files/', (item) => item.group === 'files'],
];
const useItems = [
  ...manifest.cases.map((item) => ({ key: item.file, part: 'cases', sets: item.group === 'negative' ? item.expect.runs : [item.set], group: item.group, variant: item.variant })),
  ...files.map((item) => ({ key: item.file.split('/').pop(), part: 'files', sets: [item.set], group: 'files' })),
];
// sonar-cryptography scanned the Java project only: its one scope is the Java code.
const SONAR_SCOPES = [['Java (FIPS 205 sets; the 12 SPHINCS+ programs left out)', (item) => item.group === 'java' && item.variant !== 'sphincs']];
for (const [id, title] of [...SCANNERS, ...SONARS]) {
  console.log(`  ${title}`);
  for (const [scope, inScope] of id.startsWith('sonar') ? SONAR_SCOPES : SCOPES) {
    const tally = Object.fromEntries(['a', 'b', 'c', 'any'].map((rule) => [rule, { tp: 0, fn: 0, fp: 0 }]));
    let lowTotal = 0;
    let anyTotal = 0;
    let lowListedHigher = 0;
    for (const use of useItems.filter(inScope)) {
      const scan = scans[id][use.part];
      if (!scan) continue;
      const low = use.sets.some((set) => SETS[set].category === 1);
      const anySlh = use.sets.length > 0;
      lowTotal += low ? 1 : 0;
      anyTotal += anySlh ? 1 : 0;
      let entries;
      if (use.part === 'files') {
        const read = keyOfFile(scan, use.key);
        entries = !read.slh ? [] : read.algorithm ? [read.algorithm] : [{ family: true, set: read.set, parts: read.parts, where: { name: Boolean(read.set), psi: null, nist: null } }];
      } else entries = entriesOf(scan, id.startsWith('sonar') ? use.key.replace(/^java\//, '') : use.key).filter((entry) => entry.family || entry.set);
      const flag = {
        a: entries.some((entry) => Number(entry.where.nist) === 1),
        b: entries.some((entry) => /128/.test(String(entry.where.psi ?? ''))),
        c: entries.some((entry) => (entry.where.name || entry.where.oid || entry.set) && entry.parts.level === '128'),
        any: entries.length > 0,
      };
      if (low && !flag.c && entries.some((entry) => entry.parts.level && entry.parts.level !== '128')) lowListedHigher += 1;
      for (const rule of ['a', 'b', 'c']) {
        if (low && flag[rule]) tally[rule].tp += 1;
        else if (low) tally[rule].fn += 1;
        else if (flag[rule]) tally[rule].fp += 1;
      }
      if (anySlh && flag.any) tally.any.tp += 1;
      else if (anySlh) tally.any.fn += 1;
      else if (flag.any) tally.any.fp += 1;
    }
    console.log(`    ${scope}: ${lowTotal} use a set of category 1, ${anyTotal} use SLH-DSA`);
    for (const [rule, label] of [['a', '(a) nistQuantumSecurityLevel = 1'], ['b', '(b) parameterSetIdentifier 128'], ['c', '(c) name or OID 128'], ['any', 'CNSA 2.0: any SLH-DSA listed']]) {
      console.log(`      ${label.padEnd(34)} found ${tally[rule].tp}, missed ${tally[rule].fn}, flagged wrongly ${tally[rule].fp}`);
    }
    if (lowListedHigher) console.log(`      of the category-1 uses missed, ${lowListedHigher} are listed as a set of another level`);
  }
}
console.log('  "flagged wrongly": the file runs no set of category 1 (for CNSA: no SLH-DSA) and the rule flags it.');

// verdicts.csv: one line per code file and per file.
const csv = [`file,group,set,category,variant,${[...SCANNERS, ...SONARS].map(([, title]) => title).join(',')}`];
for (const item of manifest.cases) csv.push([item.file, item.group, item.set ?? (item.expect.runs ?? []).join(' '), item.set ? SETS[item.set].category : '', item.variant ?? item.expect.variant ?? '', ...[...SCANNERS, ...SONARS].map(([id]) => verdicts[item.file][id]?.verdict ?? '')].join(','));
for (const { item, said } of fileRows) csv.push([item.file, 'files', item.set, SETS[item.set].category, item.variant, ...SCANNERS.map(([id]) => said[id].verdict), ...SONARS.map(() => '')].join(','));
writeFileSync(join(HERE, 'verdicts.csv'), `${csv.join('\n')}\n`);
console.log(`\nverdicts.csv: ${csv.length - 1} lines`);

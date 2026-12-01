// Reads two CBOMs against the list of cases, and prints what each one says of
// every case: the grid of each level, 16 by 16, then the cases around it.
//
// usage: node read-matrix.mjs <first cbom> <second cbom> <name of the first> <name of the second> [--code | --files] [--csv | --summary]
//   --code     the CBOMs are of cases/ alone: the cases of manifest.json
//   --files    the CBOMs are of files/ alone: the cases of manifest-files.json
//   neither    the CBOMs are of both together: every case
//   --csv      one line per case instead, for a spreadsheet
//   --summary  only the totals, where the level is, and the count of entries
//
// The entries of a code file are the algorithm entries whose
// cdx:crypto:sourceLocation starts with that file. An entry says a parameter set
// in its name, in its object identifier, or in its family and
// parameterSetIdentifier. The entries of a key or certificate file are the ones
// whose internal:SrcFile is that file; what they say of the key is read from the
// key entry and from the algorithm entry it links to, never from the name of our file.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { keyOfFileEntry, namedSet, readCbom } from './cbom.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const flag = (name) => argv.includes(`--${name}`);
const [firstPath, secondPath, firstName = 'first', secondName = 'second'] = argv.filter((argument) => !argument.startsWith('--'));
if (!firstPath || !secondPath) {
  console.log('usage: node read-matrix.mjs <first cbom> <second cbom> <name of the first> <name of the second> [--code | --files] [--csv | --summary]');
  process.exit(1);
}

const grids = [];
const tables = [];
const cases = [];
for (const name of [...(flag('files') ? [] : ['manifest.json']), ...(flag('code') ? [] : ['manifest-files.json'])]) {
  if (!existsSync(join(HERE, name))) continue;
  const manifest = JSON.parse(readFileSync(join(HERE, name), 'utf8'));
  grids.push(...(manifest.grids ?? []));
  tables.push(...(manifest.tables ?? []));
  cases.push(...manifest.cases);
}
const scans = [[firstName, readCbom(firstPath)], [secondName, readCbom(secondPath)]];

// right:    the entries of the file say the set the file runs, and no other set of the family
// more:     they say the set the file runs, and another set of the family too
// wrong:    they say another set of the family, and not the one the file runs
// no level: an entry is of the family, or is the key or the certificate itself, and no set can be read from it
// none:     no entry of the file is of the family
// `where` is where the entry that is right carries the family and the level.
const WHERE = ['name', 'object identifier', 'algorithmFamily', 'parameterSetIdentifier', 'nistQuantumSecurityLevel'];
const whereOf = (algorithm, expect) => (algorithm ? [
  algorithm.inName ? 'name' : null,
  algorithm.inOid ? 'object identifier' : null,
  algorithm.familyField === expect.family ? 'algorithmFamily' : null,
  algorithm.psi === expect.level ? 'parameterSetIdentifier' : null,
  algorithm.nist === expect.category ? 'nistQuantumSecurityLevel' : null,
].filter(Boolean) : []);
function judgeCode(item, scan) {
  const { family, level } = item.expect;
  const wanted = `${family}-${level}`;
  const entries = scan.algorithmsOfFile.get(item.file) ?? [];
  const ofFamily = entries.filter((entry) => entry.family === family);
  const said = [...new Set(ofFamily.map((entry) => entry.set).filter(Boolean))].sort();
  const base = { entries, said, where: [] };
  if (ofFamily.length === 0) return { ...base, verdict: 'none' };
  if (said.length === 0) return { ...base, verdict: 'no level' };
  if (!said.includes(wanted)) return { ...base, verdict: 'wrong' };
  return { ...base, verdict: said.length === 1 ? 'right' : 'more', where: whereOf(ofFamily.find((entry) => entry.set === wanted), item.expect) };
}
function judgeFile(item, scan) {
  const wanted = `${item.expect.family}-${item.expect.level}`;
  const own = (scan.materialOfFile.get(item.file) ?? []).filter((entry) => !entry.fromCode);
  const base = { entries: own, said: [], where: [], link: 'none', key: '-' };
  if (own.length === 0) return { ...base, verdict: 'none' };
  const entry = own.find((candidate) => candidate.assetType === 'certificate') ?? own[0];
  const read = keyOfFileEntry(scan, entry);
  // The name of the key entry is the scanner's own only when it decoded the key: for a key file it is the name of our file.
  const key = read.key && read.key !== entry ? `${read.key.type} ${read.key.name}${read.key.size ? `, size ${read.key.size}` : ', no size'}` : `${entry.type}${entry.size ? `, size ${entry.size}` : ', no size'}`;
  if (!read.set) return { ...base, verdict: 'no level', link: read.link, key };
  return { ...base, said: [read.set], verdict: read.set === wanted ? 'right' : 'wrong', where: read.set === wanted ? whereOf(read.algorithm, item.expect) : [], link: read.link, key };
}
// For the cases that name a level and do not use it. clean: no entry of the file
// says a set the file does not run. false level: one does.
function judgeNegative(item, scan) {
  const runs = item.expect.runs.map((name) => namedSet(name));
  const entries = scan.algorithmsOfFile.get(item.file) ?? [];
  const said = [...new Set(entries.map((entry) => entry.set).filter(Boolean))].sort();
  const extra = said.filter((set) => !runs.includes(set));
  return { entries, said, extra, where: [], verdict: extra.length === 0 ? 'clean' : 'false level' };
}
const judge = (item, scan) => (item.expect.negative ? judgeNegative(item, scan) : item.group === 'files' ? judgeFile(item, scan) : judgeCode(item, scan));
for (const item of cases) item.read = scans.map(([, scan]) => judge(item, scan));

const describe = (entry) => (entry.assetType
  ? `${entry.assetType === 'certificate' ? 'certificate' : entry.type}`
  : `${entry.name}${entry.familyField ? ` algorithmFamily ${entry.familyField}` : ''}${entry.primitive ? ` primitive ${entry.primitive}` : ''}${entry.psi ? ` parameterSetIdentifier ${entry.psi}` : ''}${entry.nist === undefined ? '' : ` nistQuantumSecurityLevel ${entry.nist}`}`);

if (flag('csv')) {
  const quote = (value) => `"${String(value ?? '').replaceAll('"', '""')}"`;
  console.log(['file', 'group', 'what the file runs', 'way to reach', 'way to write', 'also named in the code', firstName, secondName, `where the level is, ${firstName}`, `where the level is, ${secondName}`, `entries of the file, ${secondName}`].map(quote).join(','));
  for (const item of cases) {
    const runs = item.expect.negative ? item.expect.runs.join(' ') || 'neither ML-KEM nor ML-DSA' : `${item.expect.family}-${item.expect.level}`;
    console.log([
      item.file, item.group, runs, item.access ?? item.row ?? '', item.value ?? '', (item.alsoNames ?? []).join(' '),
      item.read[0].verdict, item.read[1].verdict, item.read[0].where.join('; '), item.read[1].where.join('; '), item.read[1].entries.map(describe).join('; '),
    ].map(quote).join(','));
  }
  process.exit(0);
}

const pad = (text, width) => String(text).padEnd(width);
function printTable(header, rows) {
  const widths = header.map((_, column) => Math.max(...[header, ...rows].map((row) => String(row[column]).length)));
  for (const row of [header, ...rows]) console.log(row.map((cell, column) => pad(cell, widths[column])).join('  ').trimEnd());
}
const count = (list, scan, verdict) => list.filter((item) => item.read[scan].verdict === verdict).length;
const VERDICTS = ['right', 'more', 'wrong', 'no level', 'none'];
const tally = (list) => scans.flatMap((_, scan) => VERDICTS.map((verdict) => count(list, scan, verdict)));
const tallyHeader = scans.flatMap(([name]) => [`${name}: right`, 'more', 'wrong', 'no level', 'none']);
const SYMBOL = { right: '#', more: '+', wrong: 'x', 'no level': '?', none: '.' };
const LETTERS = 'abcdefghijklmnop';

const positive = cases.filter((item) => !item.expect.negative);
const negative = cases.filter((item) => item.expect.negative);
const inGrid = positive.filter((item) => item.group === 'grid');
const around = positive.filter((item) => item.group !== 'grid');

// The key and certificate files, one scan after the other: the entry of the file,
// the key it holds or links to, whether that key links to an algorithm entry that
// is in the CBOM, and where that entry carries the level.
function printFiles() {
  const files = positive.filter((item) => item.group === 'files');
  scans.forEach(([name], scan) => {
    console.log(`\n-- The files, entry by entry, ${name}`);
    printTable(['file', 'holds', 'verdict', 'entry of the file', 'the key', 'its link to an algorithm entry', 'where that entry has the level'], files.map((item) => {
      const read = item.read[scan];
      return [item.file, `${item.expect.family}-${item.expect.level}`, read.verdict, read.entries.map(describe).join('; ') || '-', read.key, read.link, read.where.join(', ') || '-'];
    }));
  });
}
function printTotals() {
  console.log('\n-- Totals: every file that uses ML-KEM or ML-DSA');
  const groups = [...(inGrid.length ? ['grid'] : []), ...tables.map((table) => table.group), ...(positive.some((item) => item.group === 'unwritten') ? ['unwritten'] : [])];
  printTable(['group', 'files', ...tallyHeader], [...groups.map((group) => [group, positive.filter((item) => item.group === group).length, ...tally(positive.filter((item) => item.group === group))]), ['all', positive.length, ...tally(positive)]]);
}
// Where the family and the level are, in the entries that say the level the file runs.
function printWhere() {
  const code = positive.filter((item) => item.group !== 'files');
  console.log('\n-- Where the level is, in the code files whose entries say the level they run');
  printTable(['', firstName, secondName], [
    ['code files whose entries say the level they run (right or more)', ...scans.map((_, scan) => count(code, scan, 'right') + count(code, scan, 'more'))],
    ...WHERE.map((place) => [`  in ${place === 'name' ? 'the name of the entry' : place === 'object identifier' ? 'its object identifier' : place}`, ...scans.map((_, scan) => code.filter((item) => item.read[scan].where.includes(place)).length)]),
  ]);
}
// What the CBOMs hold besides: entries that point to a file that is no case, the
// places of each entry in the scanner's own property and in the field of the
// standard, and the key entries written at a call, with the algorithm entry each links to.
function printEntries() {
  const known = new Set(cases.map((item) => item.file));
  console.log('\n== The entries, counted');
  for (const [name, scan] of scans) {
    const strays = [...new Set(scan.algorithms.flatMap((entry) => entry.files))].filter((file) => !known.has(file));
    const atCalls = scan.material.filter((entry) => entry.fromCode);
    const links = atCalls.flatMap((entry) => entry.algorithmRefs);
    const dangling = links.filter((ref) => !scan.byRef.has(ref));
    console.log(`${name}: ${scan.algorithms.length} algorithm entries; files they point to that are no case: ${strays.length}${strays.length ? ` (${strays.join(', ')})` : ''}`);
    for (const entry of scan.algorithms.filter((candidate) => candidate.family)) {
      console.log(`${name}: ${entry.name} points to ${entry.files.length} files in cdx:crypto:sourceLocation, and to ${entry.occurrences.length} in evidence.occurrences`);
    }
    console.log(`${name}: ${atCalls.length} key entries written at a call; ${links.length} of them link to an algorithm entry, and ${dangling.length} of those links name an entry that is not in the CBOM${dangling.length ? ` (${[...new Set(dangling)].sort().join(', ')})` : ''}`);
  }
}

if (flag('files')) {
  for (const [name, scan] of scans) console.log(`${name}: ${scan.algorithms.length} algorithm entries${scan.algorithms.length ? `: ${scan.algorithms.map(describe).join('; ')}` : ''}`);
  printFiles();
  process.exit(0);
}
if (flag('summary')) {
  printTotals();
  printWhere();
  if (positive.some((item) => item.group === 'files')) printFiles();
  console.log(`\ncode that names a level and does not use it: ${firstName} ${count(negative, 0, 'clean')} of ${negative.length} clean, ${secondName} ${count(negative, 1, 'clean')} of ${negative.length} clean`);
  printEntries();
  process.exit(0);
}

console.log(`== The grid: ${grids.length} levels of ML-KEM, each with 16 ways to reach the key generator by 16 ways to write the name, ${inGrid.length} files`);
console.log(`Each line is one way to reach the function. The first block of 16 is ${firstName}, the second is ${secondName}, one letter per way to write.`);
console.log('#  right: the entries of the file say the level the file runs, and no other');
console.log('+  more: they say the level the file runs, and another level too');
console.log('x  wrong: they say another level, and not the one the file runs');
console.log('?  no level: an entry says ML-KEM, with no level');
console.log('.  none: no entry of the file says ML-KEM');

const unexplained = [];
for (const grid of grids) {
  const list = inGrid.filter((item) => item.set === grid.set);
  const cell = (access, value) => list.find((item) => item.access === access && item.value === value);
  console.log(`\n-- ${grid.title}`);
  const width = Math.max(...grid.access.map(([, how]) => how.length));
  console.log(`${pad('', width)}  ${LETTERS}  ${LETTERS}  right, of 16`);
  for (const [access, how] of grid.access) {
    const line = scans.map((_, scan) => grid.values.map(([value]) => SYMBOL[cell(access, value).read[scan].verdict]).join(''));
    const right = scans.map((_, scan) => grid.values.filter(([value]) => cell(access, value).read[scan].verdict === 'right').length);
    console.log(`${pad(how, width)}  ${line.join('  ')}  ${right.join(' / ')}`);
  }
  console.log(`${pad('right, of 16, by way to write', width)}  ${scans.map((_, scan) => grid.values.map(([value]) => grid.access.filter(([access]) => cell(access, value).read[scan].verdict === 'right').length.toString(17)).join('')).join('  ')}  (g is 16)`);

  // A cell is expected to be what its two control lines say: where the way to reach
  // is read with the name written in the call, the verdict of its way to write with
  // the control way to reach; where it is not, none.
  const [controlAccess] = grid.access[0];
  const [controlValue] = grid.values[0];
  for (const item of list) {
    for (const scan of [0, 1]) {
      const expected = cell(item.access, controlValue).read[scan].verdict === 'right' ? cell(controlAccess, item.value).read[scan].verdict : 'none';
      if (expected !== item.read[scan].verdict) unexplained.push({ grid, item, expected, scan });
    }
  }
}
console.log('\nthe ways to write:');
grids[0].values.forEach(([, how], index) => console.log(`  ${LETTERS[index]}  ${how}`));

console.log('\n-- The grid by level');
printTable(['level', 'files', ...tallyHeader], [...grids.map((grid) => [grid.set.toUpperCase(), 256, ...tally(inGrid.filter((item) => item.set === grid.set))]), ['all', inGrid.length, ...tally(inGrid)]]);

console.log('\n-- The grid by way to write, all three levels together: 48 files each');
printTable(['', 'the name is', ...tallyHeader], grids[0].values.map(([value, how], index) => [LETTERS[index], how, ...tally(inGrid.filter((item) => item.value === value))]));

console.log('\n-- The grid by way to reach, all three levels together: 48 files each');
printTable(['way to reach the function', ...tallyHeader], grids[0].access.map(([access, how]) => [how, ...tally(inGrid.filter((item) => item.access === access))]));

console.log('\n-- The grid by its two control lines');
console.log('A file is expected to be what its two control lines say: the verdict of its way to write with the control way to reach, where its way to reach is read with the name written in the call, and none where it is not.');
scans.forEach(([name], scan) => {
  const off = unexplained.filter((entry) => entry.scan === scan);
  console.log(`${name}: files that are what the two control lines say: ${inGrid.length - off.length} of ${inGrid.length}`);
  for (const { grid, item, expected } of off) console.log(`  ${grid.set.toUpperCase()} | ${item.access} | ${item.value} | expected ${expected}, is ${item.read[scan].verdict}`);
});

printWhere();

console.log(`\n== Around the grid: ${around.length} more files that use ML-KEM or ML-DSA`);
console.log(`Each cell: what ${firstName} says / what ${secondName} says.`);
for (const table of tables) {
  const list = around.filter((item) => item.group === table.group);
  console.log(`\n-- ${table.title} (${list.length} cases)`);
  printTable(['how the code is written', ...table.columns.map(([, title]) => title)], table.rows.map(([row, how]) => [
    how,
    ...table.columns.map(([set]) => {
      const item = list.find((candidate) => candidate.row === row && candidate.set === set);
      return item ? item.read.map((read) => read.verdict).join(' / ') : '-';
    }),
  ]));
}
if (positive.some((item) => item.group === 'files')) printFiles();

const unwritten = around.filter((item) => item.group === 'unwritten');
console.log(`\n-- The level is not in the code (${unwritten.length} cases)`);
console.log('What the file ran is what the oracle saw, with our keys and the Node.js of the image. Nothing in the text of the file says it.');
printTable(['file', 'what the file does', 'ran', firstName, secondName, `entries of the file, ${secondName}`], unwritten.map((item) => [
  item.file,
  item.how,
  item.expect.tlsGroup ?? `${item.expect.family}-${item.expect.level}`,
  item.read[0].verdict,
  item.read[1].verdict,
  item.read[1].entries.map(describe).join('; ') || '-',
]));

printTotals();

console.log(`\n== Code that names a level and does not use it (${negative.length} cases)`);
console.log('clean: no entry of the file says a set the file does not run.  false level: one does');
printTable(['file', 'what the file does', firstName, secondName, `entries of the file, ${secondName}`], negative.map((item) => [
  item.file,
  item.how,
  item.read[0].verdict,
  item.read[1].verdict,
  item.read[1].entries.map(describe).join('; ') || '-',
]));
console.log(`\n${firstName}: ${count(negative, 0, 'clean')} of ${negative.length} clean.  ${secondName}: ${count(negative, 1, 'clean')} of ${negative.length} clean.`);

printEntries();

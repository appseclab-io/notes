// Reads two CBOMs of cases/ against the list of cases, and prints what each one
// says of every case: the grid of each use, 16 by 16, then the cases around it.
//
// usage: node read-matrix.mjs <first cbom> <second cbom> <name of the first> <name of the second> [--csv]
// With --csv it prints one line per case instead, for a spreadsheet.
//
// The entries of a file are the algorithm entries whose cdx:crypto:sourceLocation
// starts with that file. "Says RSA" is the reading of note 017's lab: the
// name has "rsa" in it, or the OID is under PKCS #1 or is the X.500 rsa, or the
// family starts with RSA.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const csv = argv.includes('--csv');
const [firstPath, secondPath, firstName = 'first', secondName = 'second'] = argv.filter((argument) => argument !== '--csv');
if (!firstPath || !secondPath) {
  console.log('usage: node read-matrix.mjs <first cbom> <second cbom> <name of the first> <name of the second> [--csv]');
  process.exit(1);
}

const grids = [];
const tables = [];
const cases = [];
for (const name of ['manifest.json', 'manifest-built.json']) {
  if (!existsSync(join(HERE, name))) continue;
  const manifest = JSON.parse(readFileSync(join(HERE, name), 'utf8'));
  grids.push(...(manifest.grids ?? []));
  tables.push(...(manifest.tables ?? []));
  cases.push(...manifest.cases);
}

// file -> the algorithm entries that point to it
function entriesByFile(path) {
  const byFile = new Map();
  for (const component of JSON.parse(readFileSync(path, 'utf8')).components ?? []) {
    if (component.type !== 'cryptographic-asset' || component.cryptoProperties?.assetType !== 'algorithm') continue;
    const algorithm = component.cryptoProperties.algorithmProperties ?? {};
    const entry = {
      name: component.name,
      oid: component.cryptoProperties.oid ?? '',
      family: algorithm.algorithmFamily ?? '',
      bits: algorithm.parameterSetIdentifier ?? '',
    };
    for (const property of component.properties ?? []) {
      if (property.name !== 'cdx:crypto:sourceLocation') continue;
      const file = property.value.replace(/^\.\//, '').replace(/:\d+:\d+$/, '');
      if (!byFile.has(file)) byFile.set(file, []);
      if (!byFile.get(file).includes(entry)) byFile.get(file).push(entry);
    }
  }
  return byFile;
}

const saysRsa = (entry) => /rsa/i.test(entry.name) || /^1\.2\.840\.113549\.1\.1\./.test(entry.oid) || entry.oid === '2.5.8.1.1' || /^RSA/.test(entry.family);
const isOaep = (entry) => entry.family === 'RSAES-OAEP' || /oaep/i.test(entry.name);
const SCHEMES = {
  oaep: (entries) => entries.some(isOaep),
  'not-oaep': (entries) => !entries.some(isOaep),
  'pkcs1-sign': (entries) => entries.some((entry) => entry.family === 'RSASSA-PKCS1' || /with-?rsa/i.test(entry.name)),
  pss: (entries) => entries.some((entry) => entry.family === 'RSASSA-PSS' || /pss/i.test(entry.name)),
  keygen: () => true,
};

// right: an entry of the file says RSA, with the scheme, the size and the digest the case has.
// partly: an entry says RSA, and the scheme, the size or the digest is another or is missing.
// other: the file has entries, and none says RSA.  none: the file has no entry.
// For the cases that do not use RSA: clean, or RSA when an entry of the file says RSA.
function judge(item, entries) {
  const rsa = entries.filter(saysRsa);
  if (!item.expect.rsa) return { verdict: rsa.length === 0 ? 'clean' : 'RSA', missing: [] };
  if (entries.length === 0) return { verdict: 'none', missing: [] };
  if (rsa.length === 0) return { verdict: 'other', missing: [] };
  const missing = [];
  if (!SCHEMES[item.expect.scheme](rsa)) missing.push('scheme');
  if (item.expect.bits && !rsa.some((entry) => entry.bits === item.expect.bits)) missing.push('size');
  if (item.expect.digest && !entries.some((entry) => entry.name === item.expect.digest)) missing.push('digest');
  return { verdict: missing.length === 0 ? 'right' : 'partly', missing };
}

const describe = (entry) => `${entry.name}${entry.family ? ` (${entry.family})` : ''}${entry.bits ? ` ${entry.bits}` : ''}`;
const scans = [[firstName, entriesByFile(firstPath)], [secondName, entriesByFile(secondPath)]];
for (const item of cases) {
  item.read = scans.map(([, byFile]) => {
    const entries = byFile.get(item.file) ?? [];
    return { ...judge(item, entries), entries };
  });
}

if (csv) {
  const quote = (value) => `"${String(value ?? '').replaceAll('"', '""')}"`;
  console.log(['file', 'group', 'use', 'way to reach', 'way to write', firstName, secondName, `missing, ${secondName}`, `entries of the file, ${secondName}`].map(quote).join(','));
  for (const item of cases) {
    console.log([item.file, item.group, item.op, item.access ?? item.row ?? '', item.value ?? '', item.read[0].verdict, item.read[1].verdict, item.read[1].missing.join(' '), item.read[1].entries.map(describe).join('; ')].map(quote).join(','));
  }
  process.exit(0);
}

const pad = (text, width) => String(text).padEnd(width);
function printTable(header, rows) {
  const widths = header.map((_, column) => Math.max(...[header, ...rows].map((row) => String(row[column]).length)));
  for (const row of [header, ...rows]) console.log(row.map((cell, column) => pad(cell, widths[column])).join('  ').trimEnd());
}
const count = (list, scan, verdict) => list.filter((item) => item.read[scan].verdict === verdict).length;
const VERDICTS = ['right', 'partly', 'other', 'none'];
const tally = (list) => scans.flatMap((_, scan) => VERDICTS.map((verdict) => count(list, scan, verdict)));
const tallyHeader = scans.flatMap(([name]) => [`${name}: right`, 'partly', 'other', 'none']);
const SYMBOL = { right: '#', partly: '+', other: 'o', none: '.' };
const LETTERS = 'abcdefghijklmnop';

const positive = cases.filter((item) => item.expect.rsa);
const inGrid = positive.filter((item) => item.group === 'grid');

console.log(`== The grid: ${grids.length} uses, each with 16 ways to reach the function by 16 ways to write the name, ${inGrid.length} files`);
console.log(`Each line is one way to reach the function. The first block of 16 is ${firstName}, the second is ${secondName}, one letter per way to write.`);
console.log('#  right: an entry of the file says RSA, with the scheme, the size and the digest of the case');
console.log('+  partly: an entry says RSA, and the scheme, the size or the digest is another or is missing');
console.log('o  other: the file has entries, and none says RSA');
console.log('.  none: the file has no algorithm entry');

const unexplained = [];
for (const grid of grids) {
  const list = inGrid.filter((item) => item.op === grid.op);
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
  console.log('the ways to write:');
  grid.values.forEach(([, how], index) => console.log(`  ${LETTERS[index]}  ${how}`));

  // A cell is expected right when its line is right with the name in the call and its
  // column is right with the control way to reach. The cells that are not what that says.
  const [controlAccess] = grid.access[0];
  const [controlValue] = grid.values[0];
  for (const item of list) {
    const expected = cell(item.access, controlValue).read[1].verdict === 'right' && cell(controlAccess, item.value).read[1].verdict === 'right';
    const actual = item.read[1].verdict === 'right';
    if (expected !== actual) unexplained.push({ grid, item, expected });
  }
}

console.log('\n-- The grid by use');
printTable(['use', 'files', ...tallyHeader], [...grids.map((grid) => [grid.title, 256, ...tally(inGrid.filter((item) => item.op === grid.op))]), ['all', inGrid.length, ...tally(inGrid)]]);

console.log(`\n-- The grid by its two control lines, ${secondName}`);
console.log('A file is expected right when its way to reach is read with the name written in the call, and its way to write is read with the control way to reach.');
console.log(`files that are what the two control lines say: ${inGrid.length - unexplained.length} of ${inGrid.length}`);
for (const [label, wanted] of [['right, where one of the two control lines is not', false], ['not right, where both control lines are', true]]) {
  const group = unexplained.filter((entry) => entry.expected === wanted);
  console.log(`${label}: ${group.length}`);
  const byUse = new Map();
  for (const { grid, item } of group) {
    const key = `${grid.title} | ${item.value}`;
    if (!byUse.has(key)) byUse.set(key, []);
    byUse.get(key).push(`${item.access} (${item.read[1].verdict}${item.read[1].missing.length ? `: ${item.read[1].missing.join(', ')}` : ''})`);
  }
  for (const [key, ways] of byUse) console.log(`  ${key}: ${ways.join(', ')}`);
}

const around = positive.filter((item) => item.group !== 'grid');
console.log(`\n== Around the grid: ${around.length} more files that use RSA`);
console.log(`Each cell: what ${firstName} says / what ${secondName} says. A dash: the row does not apply to that use.`);
for (const table of tables) {
  const list = around.filter((item) => item.group === table.group);
  console.log(`\n-- ${table.title} (${list.length} cases)`);
  printTable(['row', 'how the code is written', ...table.columns.map(([, title]) => title)], table.rows.map(([row, how]) => [
    row,
    how,
    ...table.columns.map(([op]) => {
      const item = list.find((candidate) => candidate.row === row && candidate.op === op);
      return item ? item.read.map((read) => read.verdict).join(' / ') : '-';
    }),
  ]));
}
const more = around.filter((item) => item.group === 'more');
console.log(`\n-- More ways, one at a time: what did not fit the 16 of the grid (${more.length} cases)`);
printTable(['file', 'what the file does', firstName, secondName], more.map((item) => [item.file, item.how, item.read[0].verdict, item.read[1].verdict]));

console.log('\n-- Totals: every file that uses RSA');
const groups = ['grid', 'more', ...tables.map((table) => table.group)];
printTable(['group', 'files', ...tallyHeader], [...groups.map((group) => [group, positive.filter((item) => item.group === group).length, ...tally(positive.filter((item) => item.group === group))]), ['all', positive.length, ...tally(positive)]]);

const negative = cases.filter((item) => !item.expect.rsa);
console.log(`\n== Code that names RSA and does not use it (${negative.length} cases)`);
console.log('clean: no entry of the file says RSA.  RSA: an entry of the file says RSA');
printTable(['file', 'what the file does', firstName, secondName, `entries of the file, ${secondName}`], negative.map((item) => [
  item.file,
  item.how,
  item.read[0].verdict,
  item.read[1].verdict,
  item.read[1].entries.map(describe).join('; ') || '-',
]));
console.log(`\n${firstName}: ${count(negative, 0, 'clean')} of ${negative.length} clean.  ${secondName}: ${count(negative, 1, 'clean')} of ${negative.length} clean.`);

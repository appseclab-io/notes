// Reads the CBOMs of the retest against the lab's list of cases and prints the tables of README.md.
//
// usage: node tables.mjs <folder of the CBOMs> <csv to write> <version> [<version> ...]
//
// It reads an entry with the lab's own ../cbom.mjs, with one difference: the files of an algorithm entry are those of
// cdx:crypto:sourceLocation AND those of evidence.occurrences. When the retested releases merge entries, the property
// keeps one place and the standard field keeps them all. For 13.9.0 the two ways to read give the same verdicts.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { namedSet, readCbom } from '../cbom.mjs';

const [folder, csv, ...versions] = process.argv.slice(2);
const cases = JSON.parse(readFileSync(new URL('../manifest.json', import.meta.url), 'utf8')).cases;
const plain = (place) => place.replace(/^\.\//, '').replace(/(:\d+){1,2}$/, '');
const wantedOf = (item) => `${item.expect.family}-${item.expect.level}`;
const highest = (set) => set === 'ML-KEM-1024' || set === 'ML-DSA-87';
const count = (list, test) => list.filter(test).length;

function table(title, header, rows) {
  const lines = [header, ...rows].map((row) => row.map(String));
  const widths = header.map((_, column) => Math.max(...lines.map((row) => row[column].length)));
  console.log(`\n-- ${title}`);
  for (const row of lines) console.log(row.map((cell, column) => cell.padEnd(widths[column])).join('  ').trimEnd());
}

function read(path) {
  const scan = readCbom(path);
  const ofFile = new Map();
  for (const entry of scan.algorithms) {
    for (const file of new Set([...entry.files, ...entry.occurrences].map(plain))) {
      if (!ofFile.has(file)) ofFile.set(file, []);
      ofFile.get(file).push(entry);
    }
  }
  const verdicts = new Map();
  for (const item of cases) {
    const entries = (ofFile.get(item.file) ?? []).filter((entry) => entry.family);
    const sets = new Set(entries.map((entry) => entry.set).filter(Boolean));
    let verdict = 'none';
    if (item.expect.negative) {
      const runs = item.expect.runs.map(namedSet);
      verdict = [...sets].every((set) => runs.includes(set)) ? 'clean' : 'listed';
    } else if (sets.has(wantedOf(item))) verdict = sets.size === 1 ? 'right' : 'more';
    else if (sets.size > 0) verdict = 'wrong';
    else if (entries.length > 0) verdict = 'no level';
    verdicts.set(item.file, { verdict, entries });
  }
  return { ...scan, raw: JSON.parse(readFileSync(path, 'utf8')), ofFile, verdicts };
}

const code = new Map(versions.map((version) => [version, read(join(folder, `code-${version}.json`))]));
const together = new Map(versions.map((version) => [version, read(join(folder, `together-${version}.json`))]));
const verdict = (version, item, scans = code) => scans.get(version).verdicts.get(item.file).verdict;
const KINDS = ['right', 'more', 'wrong', 'no level', 'none'];
const grid = cases.filter((item) => item.group === 'grid');
const outside = cases.filter((item) => !['grid', 'tls', 'negative'].includes(item.group));

table('The grid, the code scanned alone', ['version', 'files', ...KINDS], versions.map((version) => [version, grid.length, ...KINDS.map((kind) => count(grid, (item) => verdict(version, item) === kind))]));
table('The grid, by level: right / more / wrong / none', ['level', ...versions], ['512', '768', '1024'].map((level) => [
  `ML-KEM-${level}`,
  ...versions.map((version) => ['right', 'more', 'wrong', 'none'].map((kind) => count(grid, (item) => item.expect.level === level && verdict(version, item) === kind)).join(' / ')),
]));
for (const [title, key] of [['way to write the name', 'value'], ['way to reach the function', 'access']]) {
  table(`The grid, by ${title}: right / more / wrong / none, of 48`, [title, ...versions], [...new Set(grid.map((item) => item[key]))].map((way) => [
    way,
    ...versions.map((version) => ['right', 'more', 'wrong', 'none'].map((kind) => count(grid, (item) => item[key] === way && verdict(version, item) === kind)).join(' / ')),
  ]));
}
table('Around the grid, TLS aside: right / more / wrong / none', ['group', 'files', ...versions], [...new Set(outside.map((item) => item.group))].map((group) => {
  const own = outside.filter((item) => item.group === group);
  return [group, own.length, ...versions.map((version) => ['right', 'more', 'wrong', 'none'].map((kind) => count(own, (item) => verdict(version, item) === kind)).join(' / '))];
}));
const negative = cases.filter((item) => item.expect.negative);
console.log(`\nfiles that name a level and do not use it, with no entry for a level they do not run, of ${negative.length}: ${versions.map((version) => `${version} ${count(negative, (item) => verdict(version, item) === 'clean')}`).join(', ')}`);
for (const version of versions) for (const item of negative) if (verdict(version, item) === 'listed') console.log(`  ${version} lists ${item.file}: ${code.get(version).verdicts.get(item.file).entries.map((entry) => entry.name).join(', ')}`);

const calls = [...grid, ...outside];
table('Where the level is, in the files whose entries say the level they run (right or more), TLS aside', ['version', 'files', 'name', 'object identifier', 'parameterSetIdentifier', 'nistQuantumSecurityLevel'], versions.map((version) => {
  const own = calls.filter((item) => ['right', 'more'].includes(verdict(version, item)));
  const has = (test) => count(own, (item) => code.get(version).verdicts.get(item.file).entries.some((entry) => entry.set === wantedOf(item) && test(entry, item)));
  return [version, own.length, has((entry) => entry.inName), has((entry) => entry.inOid), has((entry, item) => entry.psi === item.expect.level), has((entry, item) => entry.nist === item.expect.category)];
}));

const marks = (version, item) => code.get(version).raw.components
  .filter((component) => component.cryptoProperties?.assetType === 'algorithm' && namedSet(component.name))
  .flatMap((component) => component.evidence?.occurrences ?? [])
  .filter((occurrence) => plain(occurrence.location ?? '') === item.file)
  .map((occurrence) => String(occurrence.additionalContext ?? ''));
const isDefault = (text) => /(^|; )nameSource=default(;|$)/.test(text) && /nameSourceDetail=process\.env\./.test(text);
table('A default from an environment variable: files with an entry, and those whose every place is marked nameSource=default with the variable', ['files', 'version', 'files', 'with an entry', 'marked'], [['the default is another level', 'environment-other-default'], ['the default is the level that runs', 'environment']].flatMap(([label, value]) => versions.map((version) => {
  const own = cases.filter((item) => item.value === value);
  const listed = own.filter((item) => verdict(version, item) !== 'none');
  return [label, version, own.length, listed.length, count(listed, (item) => marks(version, item).length > 0 && marks(version, item).every(isDefault))];
})));

const tls = cases.filter((item) => item.group === 'tls');
const property = (component, name) => (component.properties ?? []).find((one) => one.name === name)?.value ?? '';
table(`TLS: the ${tls.length} files that name a group with ML-KEM, each checked on the wire`, ['version', 'protocol entry', 'its group property is the group', 'links to an algorithm entry in the CBOM', 'that entry names the group or its set', 'the set is reached with parameterSetIdentifier'], versions.map((version) => {
  const { raw, byRef } = code.get(version);
  const protocols = raw.components.filter((component) => component.cryptoProperties?.assetType === 'protocol');
  const dependsOn = new Map((raw.dependencies ?? []).map((one) => [one.ref, one.dependsOn ?? []]));
  const totals = [0, 0, 0, 0, 0];
  for (const item of tls) {
    const entry = protocols.find((component) => property(component, 'internal:SrcFile') === item.file);
    if (!entry) continue;
    totals[0] += 1;
    if (property(entry, 'cdx:crypto:tls:configuredGroups') === item.expect.tlsGroup) totals[1] += 1;
    const linked = (entry.cryptoProperties.protocolProperties?.relatedCryptographicAssets ?? []).filter((one) => one.type === 'algorithm').map((one) => byRef.get(one.ref)).filter(Boolean);
    if (linked.length === 0) continue;
    totals[2] += 1;
    // A hybrid group must be named whole. A group of ML-KEM alone is linked to the entry of its parameter set.
    const hybrid = !/^MLKEM/.test(item.expect.tlsGroup);
    if (linked.length === 1 && linked[0].name === (hybrid ? item.expect.tlsGroup : wantedOf(item))) totals[3] += 1;
    // For a hybrid group, one step more: the entries the group depends on.
    const reached = hybrid ? linked.flatMap((one) => dependsOn.get(one['bom-ref']) ?? []).map((ref) => byRef.get(ref)).filter(Boolean) : linked;
    const kem = reached.filter((one) => one.cryptoProperties.algorithmProperties?.algorithmFamily === 'ML-KEM');
    if (kem.length === 1 && String(kem[0].cryptoProperties.algorithmProperties.parameterSetIdentifier) === item.expect.level) totals[4] += 1;
  }
  return [version, ...totals];
}));

const below = calls.filter((item) => !highest(wantedOf(item)));
const ask = { name: (entry) => namedSet(entry.name) && !highest(namedSet(entry.name)), fields: (entry) => ['ML-KEM', 'ML-DSA'].includes(entry.familyField) && entry.psi !== '' && !highest(`${entry.familyField}-${entry.psi}`) };
table(`"Is anything below the highest level?", asked of the ${calls.length} files that are not TLS and use ML-KEM or ML-DSA; ${below.length} run a lower level`, ['version', 'asked by', 'below, flagged', 'below, not flagged', 'at the highest, flagged'], versions.flatMap((version) => Object.entries(ask).map(([name, test]) => {
  const flagged = calls.filter((item) => code.get(version).verdicts.get(item.file).entries.some(test));
  const hit = count(flagged, (item) => below.includes(item));
  return [version, name === 'name' ? 'the name' : 'algorithmFamily and parameterSetIdentifier', hit, below.length - hit, flagged.length - hit];
})));

console.log('\n-- The code scanned with the six certificates beside it');
for (const version of versions) {
  const changed = count(cases, (item) => verdict(version, item) !== verdict(version, item, together));
  const shape = (scans) => scans.get(version).algorithms.filter((entry) => entry.family && entry.oid).map((entry) => [entry.name, entry.familyField, entry.psi, entry.nist].join('|')).sort().join(' ');
  const calledKeys = together.get(version).material.filter((entry) => entry.fromCode);
  const dangling = count(calledKeys, (entry) => entry.algorithmRefs.some((ref) => !together.get(version).byRef.has(ref)));
  console.log(`${version}: verdicts that change: ${changed}; the entries of the parameter sets have the same name and fields as in the code alone: ${shape(code) === shape(together) ? 'yes' : 'no'}; key entries of calls that link to an entry not in the CBOM: ${dangling} of ${calledKeys.length}`);
}

const quote = (cell) => `"${String(cell).replaceAll('"', '""')}"`;
writeFileSync(csv, `${[['file', 'group', 'what the file runs', 'way to reach', 'way to write', ...versions], ...cases.map((item) => [item.file, item.group, item.expect.negative ? '' : item.expect.tlsGroup ?? wantedOf(item), item.access ?? '', item.value ?? '', ...versions.map((version) => verdict(version, item))])].map((row) => row.map(quote).join(',')).join('\n')}\n`);

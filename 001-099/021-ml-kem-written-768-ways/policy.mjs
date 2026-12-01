// Asks a CBOM one question, "is anything below the highest level?", four ways,
// and compares each answer with what the files run.
//
// usage: node policy.mjs <cbom> <name> [--code]
//   --code  the CBOM is of cases/ alone: the cases of manifest.json. Without it,
//           the CBOM is of cases/ and files/ together: every case.
//
// The highest level is ML-KEM-1024 for ML-KEM and ML-DSA-87 for ML-DSA, NIST
// category 5. The four ways to ask, each over the algorithm entries:
//   name               the name of the entry is a set below the highest
//   object identifier  the object identifier of the entry is of a set below the highest
//   parameter set      algorithmFamily is ML-KEM or ML-DSA, and parameterSetIdentifier is there and is not the highest
//   category           nistQuantumSecurityLevel is from 1 to 4
// The files an answer flags are the files its entries point to, and the
// certificate or key files whose key links to one of those entries. Where an
// entry points to is read twice: from cdx:crypto:sourceLocation, a property of
// the scanner's own, and from evidence.occurrences, the field of the standard.
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { namedSet, readCbom } from './cbom.mjs';
import { HIGHEST, HIGHEST_CATEGORY, SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const [path, name = 'the CBOM'] = process.argv.slice(2).filter((argument) => !argument.startsWith('--'));
if (!path) {
  console.log('usage: node policy.mjs <cbom> <name> [--code]');
  process.exit(1);
}

const cases = [];
for (const manifest of process.argv.includes('--code') ? ['manifest.json'] : ['manifest.json', 'manifest-files.json']) {
  if (existsSync(join(HERE, manifest))) cases.push(...JSON.parse(readFileSync(join(HERE, manifest), 'utf8')).cases);
}
const scan = readCbom(path);

const highest = (set) => set === `ML-KEM-${HIGHEST['ML-KEM']}` || set === `ML-DSA-${HIGHEST['ML-DSA']}`;
const OIDS = new Map(Object.entries(SETS).map(([set, facts]) => [facts.oid, facts]));
const QUESTIONS = [
  ['name', (entry) => {
    const set = namedSet(entry.name);
    return set !== null && !highest(set);
  }],
  ['object identifier', (entry) => OIDS.has(entry.oid) && OIDS.get(entry.oid).level !== HIGHEST[OIDS.get(entry.oid).family]],
  ['parameter set', (entry) => HIGHEST[entry.familyField] !== undefined && entry.psi !== '' && entry.psi !== HIGHEST[entry.familyField]],
  ['category', (entry) => Number.isInteger(entry.nist) && entry.nist >= 1 && entry.nist < HIGHEST_CATEGORY],
];

// What each file runs, from the list of cases, and whether any of it is below the highest level.
const runs = new Map(cases.map((item) => [item.file, item.expect.negative ? item.expect.runs.map((set) => namedSet(set)) : [`${item.expect.family}-${item.expect.level}`]]));
const groupOf = new Map(cases.map((item) => [item.file, item.group]));
const below = new Set([...runs].filter(([, sets]) => sets.some((set) => !highest(set))).map(([file]) => file));
const lowest = new Set([...runs].filter(([, sets]) => sets.some((set) => set === 'ML-KEM-512' || set === 'ML-DSA-44')).map(([file]) => file));
const byGroup = (files) => {
  const counts = {};
  for (const file of files) counts[groupOf.get(file) ?? 'no case'] = (counts[groupOf.get(file) ?? 'no case'] ?? 0) + 1;
  return Object.entries(counts).map(([group, count]) => `${group} ${count}`).join(', ') || '-';
};

console.log(`== "Is anything below the highest level?", asked of ${name}`);
console.log(`files that run, or hold a key of, a set below the highest of its family: ${below.size} of ${cases.length} (${byGroup(below)})`);
console.log(`algorithm entries of ML-KEM or ML-DSA: ${scan.algorithms.filter((entry) => entry.family).length}; with the level in the name: ${scan.algorithms.filter((entry) => entry.family && entry.inName).length}; with the object identifier of the set: ${scan.algorithms.filter((entry) => entry.family && entry.inOid).length}; with algorithmFamily: ${scan.algorithms.filter((entry) => entry.family && entry.familyField).length}; with parameterSetIdentifier: ${scan.algorithms.filter((entry) => entry.family && entry.psi).length}; with nistQuantumSecurityLevel: ${scan.algorithms.filter((entry) => entry.family && entry.nist !== undefined).length}`);

const rows = [];
const details = [];
for (const [question, matches] of QUESTIONS) {
  const entries = scan.algorithms.filter(matches);
  const refs = new Set(entries.map((entry) => entry.ref));
  const flagged = new Set(entries.flatMap((entry) => entry.files));
  // A certificate or a key file whose key links to one of the entries.
  for (const entry of scan.material.filter((candidate) => !candidate.fromCode)) {
    const key = entry.assetType === 'certificate' ? scan.materialByRef.get(entry.publicKeyRefs[0]) : entry;
    if (key?.algorithmRefs.some((ref) => refs.has(ref))) for (const file of entry.files) flagged.add(file);
  }
  const found = [...flagged].filter((file) => below.has(file));
  const missed = [...below].filter((file) => !flagged.has(file));
  const falseAlarms = [...flagged].filter((file) => !below.has(file));
  const byStandardField = new Set(entries.flatMap((entry) => entry.occurrences));
  rows.push([question, entries.map((entry) => entry.name).join(', ') || 'none', flagged.size, found.length, missed.length, falseAlarms.length, byStandardField.size]);
  details.push({ question, flagged, missed, falseAlarms });
}
const header = ['asked by', 'entries that answer', 'files flagged', `below and flagged, of ${below.size}`, 'below and not flagged', 'flagged and not below', 'files in evidence.occurrences of those entries'];
const widths = header.map((_, column) => Math.max(...[header, ...rows].map((row) => String(row[column]).length)));
for (const row of [header, ...rows]) console.log(row.map((cell, column) => String(cell).padEnd(widths[column])).join('  ').trimEnd());

for (const { question, flagged, missed, falseAlarms } of details) {
  console.log(`\nasked by ${question}`);
  console.log(`  below and not flagged, by group: ${byGroup(missed)}`);
  console.log(`  flagged and not below, by group: ${byGroup(falseAlarms)}`);
  if (falseAlarms.length > 0) console.log(`  the first of them: ${falseAlarms.sort().slice(0, 3).join(', ')}`);
  const hidden = [...lowest].filter((file) => !flagged.has(file) && (scan.algorithmsOfFile.get(file) ?? []).some((entry) => entry.set && highest(entry.set)));
  console.log(`  files that run the lowest level, are not flagged, and have an entry of the highest level: ${hidden.length}${hidden.length ? ` (the first: ${hidden.sort()[0]})` : ''}`);
}

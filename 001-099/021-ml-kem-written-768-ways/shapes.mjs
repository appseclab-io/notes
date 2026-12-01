// Prints how each CBOM writes the algorithm entry of each of the six parameter
// sets: its name, its bom-ref, the four fields of the standard that can carry the
// family and the level, and how many files it points to. One line per set and CBOM.
//
// usage: node shapes.mjs <label>=<cbom> [<label>=<cbom> ...]
import { readCbom } from './cbom.mjs';
import { SETS } from './facts.mjs';

const scans = process.argv.slice(2).map((argument) => {
  const at = argument.indexOf('=');
  return [argument.slice(0, at), readCbom(argument.slice(at + 1))];
});
if (scans.length === 0) {
  console.log('usage: node shapes.mjs <label>=<cbom> [<label>=<cbom> ...]');
  process.exit(1);
}

const show = (value) => (value === undefined || value === '' ? '-' : String(value));
const rows = [];
for (const [set, facts] of Object.entries(SETS)) {
  for (const [label, scan] of scans) {
    // The entries of the set: the ones with its object identifier, or with its name.
    const entries = scan.algorithms.filter((entry) => entry.oid === facts.oid || entry.name.toLowerCase() === set);
    if (entries.length === 0) rows.push([set.toUpperCase(), label, 'no entry', '-', '-', '-', '-', '-', '-']);
    for (const entry of entries) {
      rows.push([set.toUpperCase(), label, entry.name, entry.ref, show(entry.familyField), show(entry.primitive), show(entry.psi), show(entry.nist), entry.files.length]);
    }
  }
}
const header = ['set', 'scan', 'name of the entry', 'bom-ref', 'algorithmFamily', 'primitive', 'parameterSetIdentifier', 'nistQuantumSecurityLevel', 'code files it points to'];
const widths = header.map((_, column) => Math.max(...[header, ...rows].map((row) => String(row[column]).length)));
for (const row of [header, ...rows]) console.log(row.map((cell, column) => String(cell).padEnd(widths[column])).join('  ').trimEnd());

// The shapes, set and places aside: how many different ones each scan writes.
for (const [label, scan] of scans) {
  const shapes = new Set(scan.algorithms.filter((entry) => entry.family).map((entry) => [
    entry.inName ? (entry.name === entry.name.toLowerCase() ? 'name in lower case' : 'name in upper case') : 'no set in the name',
    entry.familyField ? 'algorithmFamily' : 'no algorithmFamily',
    entry.primitive ? 'primitive' : 'no primitive',
    entry.psi ? 'parameterSetIdentifier' : 'no parameterSetIdentifier',
    entry.nist === undefined ? 'no nistQuantumSecurityLevel' : 'nistQuantumSecurityLevel',
  ].join(', ')));
  console.log(`${label}: ${[...shapes].join(' | ') || 'no entry of ML-KEM or ML-DSA'}`);
}

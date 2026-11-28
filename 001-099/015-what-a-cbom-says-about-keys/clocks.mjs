// Sorts the cases of the lab onto the two clocks, using only the `primitive` field
// of the entries the scanner wrote for each file. A key agreement belongs on the
// confidentiality clock (key-agree, kem, pke), a signature on the signature clock.
//
// usage: node clocks.mjs CASES_JSON CBOM
import { readFileSync } from 'node:fs';

const [casesPath, cbomPath] = process.argv.slice(2);
const cases = JSON.parse(readFileSync(casesPath, 'utf8'));
const bom = JSON.parse(readFileSync(cbomPath, 'utf8'));

const byFile = new Map();
for (const component of bom.components ?? []) {
  if (component.type !== 'cryptographic-asset') continue;
  const primitive = component.cryptoProperties?.algorithmProperties?.primitive ?? 'no primitive';
  for (const property of component.properties ?? []) {
    if (property.name !== 'cdx:crypto:sourceLocation') continue;
    const file = property.value.split(':')[0];
    byFile.set(file, [...(byFile.get(file) ?? []), `${component.name} (${primitive})`]);
  }
}

const confidentiality = ['(key-agree)', '(kem)', '(pke)'];
const count = { 'key agreement': [0, 0], signature: [0, 0] };
console.log(['file', 'what the file does', 'on its clock', 'entries of the scanner'].join('\t'));
for (const item of cases) {
  const entries = byFile.get(item.file) ?? [];
  const placed =
    item.use === 'signature'
      ? entries.some((entry) => entry.endsWith('(signature)'))
      : entries.some((entry) => confidentiality.some((suffix) => entry.endsWith(suffix)));
  count[item.use][0] += placed ? 1 : 0;
  count[item.use][1] += 1;
  console.log([item.file, item.use, placed ? 'yes' : 'no', entries.join(', ') || 'no entry'].join('\t'));
}
for (const [use, [placed, total]] of Object.entries(count)) console.log(`${use}: ${placed} of ${total} on its clock`);

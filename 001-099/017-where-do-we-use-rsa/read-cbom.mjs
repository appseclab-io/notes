// Reads a CBOM written for uses/ and answers, case by case, what a team asks on the
// day a rumour says RSA is broken: is this use listed as RSA, with which key size,
// in which role, and with which key.
//
// usage: node read-cbom.mjs cases.json cbom.json
import { readFileSync } from 'node:fs';

const [casesPath, cbomPath] = process.argv.slice(2);
const cases = JSON.parse(readFileSync(casesPath, 'utf8'));
const cbom = JSON.parse(readFileSync(cbomPath, 'utf8'));
const assets = cbom.components.filter((component) => component.type === 'cryptographic-asset');
const byRef = new Map(assets.map((component) => [component['bom-ref'], component]));

const values = (component, name) => (component.properties ?? []).filter((property) => property.name === name).map((property) => property.value);
const locations = (component) => values(component, 'cdx:crypto:sourceLocation');
const files = (component) => (component.evidence?.occurrences ?? []).map((occurrence) => occurrence.location.replace(/^\/(app\/)?/, ''));
const algorithm = (component) => component.cryptoProperties.algorithmProperties ?? {};
const material = (component) => component.cryptoProperties.relatedCryptoMaterialProperties ?? {};
const kind = (component) => component.cryptoProperties.assetType;
const isAlgorithm = (component) => kind(component) === 'algorithm';
const row = (...cells) => console.log(cells.join('\t'));
const ids = (list) => (list.length ? list.map((entry) => entry.id).join(' ') : 'none');
const counted = (list) => [...new Set(list)].map((value) => `${value} ${list.filter((item) => item === value).length}`).join(', ') || 'none';

// The three fields of an entry that can say RSA
const PKCS1 = '1.2.840.113549.1.1.';
const X500_RSA = '2.5.8.1.1';
const byName = (component) => /rsa/i.test(component.name);
const byOid = (component) => (component.cryptoProperties.oid ?? '').startsWith(PKCS1) || component.cryptoProperties.oid === X500_RSA;
const byFamily = (component) => /^RSA/.test(algorithm(component).algorithmFamily ?? '');
const saysRsa = (component) => byName(component) || byOid(component) || byFamily(component);

// What an entry of key material points to: the algorithm of the key, the other half of a pair
function linked(component) {
  const certificate = component.cryptoProperties.certificateProperties;
  const refs = [
    ...(certificate?.relatedCryptographicAssets ?? []).map((related) => related.ref),
    ...(material(component).relatedCryptographicAssets ?? []).map((related) => related.ref),
    material(component).algorithmRef,
  ];
  return refs.map((ref) => byRef.get(ref)).filter(Boolean);
}
const keyAlgorithms = (component) => linked(component).filter(isAlgorithm);
const origin = (component) => values(component, 'cdx:crypto:keyOrigin').join('+');

const atCall = (entry) => assets.filter((component) => locations(component).some((location) => location.startsWith(`${entry.file}:`)));
const atFile = (entry) => assets.filter((component) => files(component).some((file) => (entry.reads ?? []).includes(file)));
const label = (component) => {
  if (isAlgorithm(component)) {
    const size = algorithm(component).parameterSetIdentifier;
    return `${component.name}${size ? ` ${size}` : ''} [${algorithm(component).primitive ?? 'no primitive'}]`;
  }
  const about = [material(component).type ?? kind(component), material(component).size, origin(component) && `origin ${origin(component)}`, keyAlgorithms(component).length && `of ${keyAlgorithms(component).map((linkedTo) => linkedTo.name).join(', ')}`];
  // A key entry written at a call is named after its place in the code; the place is the case's own file
  return locations(component).length ? about.filter(Boolean).join(' ') : `${component.name} (${about.filter(Boolean).join(' ')})`;
};

// The value of `primitive` that says the role, and the family that says it
const PRIMITIVE = { signature: ['signature'], encryption: ['pke'], 'key transport': ['pke', 'key-wrap'] };
const FAMILY = { signature: /^RSASSA/, encryption: /^RSAES/, 'key transport': /^RSAES/ };

function judge(entry) {
  const found = atCall(entry);
  const algorithms = found.filter(isAlgorithm);
  const keys = found.filter((component) => !isAlgorithm(component));
  const rsa = algorithms.filter(saysRsa);
  const listed = rsa.length ? 'as RSA' : algorithms.length ? 'under another name' : 'no';
  const sizes = [...rsa.map((component) => algorithm(component).parameterSetIdentifier), ...keys.filter((component) => keyAlgorithms(component).some(saysRsa)).map((component) => material(component).size)].map(Number).filter(Boolean);
  const size = !rsa.length ? '' : !sizes.length ? 'none' : sizes.includes(entry.bits) ? 'right' : 'WRONG';
  let role = '';
  let family = '';
  if (rsa.length && PRIMITIVE[entry.role]) {
    const primitives = rsa.map((component) => algorithm(component).primitive).filter(Boolean);
    role = !primitives.length ? 'none' : primitives.some((value) => PRIMITIVE[entry.role].includes(value)) ? 'right' : 'WRONG';
    const families = rsa.map((component) => algorithm(component).algorithmFamily).filter(Boolean);
    family = !families.length ? 'none' : families.some((value) => FAMILY[entry.role].test(value)) ? 'right' : 'WRONG';
  }
  const inFile = atFile(entry);
  return { algorithms, keys, rsa, listed, size, inPrimitive: role, inFamily: family, inFile, fileSaysRsa: inFile.some(saysRsa) };
}

const judged = cases.map((entry) => ({ ...entry, ...judge(entry) }));
const tools = cbom.metadata.tools.components.map((tool) => `${tool.name} ${tool.version}`).join(', ');
console.log(`CycloneDX ${cbom.specVersion}, written by ${tools}: ${assets.length} cryptographic entries (${counted(assets.map(kind))}), ${cbom.components.length - assets.length} libraries`);

console.log('\n-- Each case: what the CBOM has at its call, and for the file it reads');
row('case', 'what RSA does', 'bits as run', 'listed', 'algorithm entries at the call', 'key entries at the call', 'size', 'role in primitive', 'role in family', 'entries for the file it reads');
for (const entry of judged) {
  const asked = entry.role in PRIMITIVE;
  row(entry.id, `${entry.role}: ${entry.does}`, entry.bits, entry.listed, entry.algorithms.map(label).join('; ') || '-', entry.keys.map(label).join('; ') || '-', entry.size || '-', asked ? entry.inPrimitive || '-' : 'not asked', asked ? entry.inFamily || '-' : 'not asked', entry.reads ? entry.inFile.map(label).join('; ') || 'none' : '-');
}

console.log('\n-- Counted by group');
row('group', 'cases', 'listed as RSA', 'under another name', 'not listed', 'with a key entry at the call', 'size right', 'size none', 'size WRONG', 'role in primitive: right / none / WRONG', 'role in family: right / none / WRONG');
const tally = (list, field) => ['right', 'none', 'WRONG'].map((state) => list.filter((entry) => entry[field] === state).length).join(' / ');
const groups = [...new Set(cases.map((entry) => entry.group))];
for (const group of [...groups, 'all']) {
  const list = judged.filter((entry) => group === 'all' || entry.group === group);
  const count = (state) => list.filter((entry) => entry.listed === state).length;
  const asked = list.filter((entry) => entry.rsa.length && PRIMITIVE[entry.role]);
  row(group, list.length, count('as RSA'), count('under another name'), count('no'), list.filter((entry) => entry.keys.length).length, list.filter((entry) => entry.size === 'right').length, list.filter((entry) => entry.size === 'none').length, list.filter((entry) => entry.size === 'WRONG').length, tally(asked, 'inPrimitive'), tally(asked, 'inFamily'));
}
const named = (state) => ids(judged.filter((entry) => entry.listed === state));
console.log(`listed as RSA: ${named('as RSA')}`);
console.log(`under another name: ${named('under another name')}`);
console.log(`not listed: ${named('no')}`);

console.log('\n-- The entries that say RSA, and which field says it');
row('name', 'asset type', 'OID', 'family', 'primitive', 'size', 'name says RSA', 'OID says RSA', 'family says RSA', 'cases');
const rsaEntries = assets.filter(saysRsa);
const casesOf = (component) => judged.filter((entry) => entry.algorithms.includes(component) || entry.keys.includes(component) || entry.inFile.includes(component));
for (const component of rsaEntries) {
  row(component.name, kind(component), component.cryptoProperties.oid ?? '-', algorithm(component).algorithmFamily ?? '-', algorithm(component).primitive ?? '-', algorithm(component).parameterSetIdentifier ?? material(component).size ?? '-', byName(component) ? 'yes' : 'no', byOid(component) ? 'yes' : 'no', byFamily(component) ? 'yes' : 'no', ids(casesOf(component)));
}
const distinct = (pick) => [...new Set(rsaEntries.map(pick).filter(Boolean))];
console.log(`${rsaEntries.length} entries, ${distinct((c) => c.name).length} names (${distinct((c) => c.name).join(', ')}), ${distinct((c) => c.cryptoProperties.oid).length} OIDs (${distinct((c) => c.cryptoProperties.oid).join(', ')}), ${distinct((c) => algorithm(c).algorithmFamily).length} families (${distinct((c) => algorithm(c).algorithmFamily).join(', ')})`);

console.log('\n-- Four searches for RSA, and the cases each one reaches through an algorithm entry at the call');
const searches = [
  ['name is rsa, in any case', (component) => /^rsa$/i.test(component.name)],
  ['OID under 1.2.840.113549.1.1 (PKCS #1)', (component) => (component.cryptoProperties.oid ?? '').startsWith(PKCS1)],
  ['algorithmFamily starts with RSA', byFamily],
  ['any of the three: name contains rsa, OID under PKCS #1 or 2.5.8.1.1, family starts with RSA', saysRsa],
];
for (const [name, test] of searches) {
  const reached = judged.filter((entry) => entry.algorithms.some(test));
  console.log(`${name}: ${assets.filter(test).length} entries, ${reached.length} of ${cases.length} cases (${ids(reached)})`);
}

console.log('\n-- Keys and certificates read from files');
row('name', 'asset type', 'type', 'format', 'size', 'points to', 'where', 'cases that read the file');
const fromFiles = assets.filter((component) => !isAlgorithm(component) && !locations(component).length);
for (const component of fromFiles) {
  const certificate = component.cryptoProperties.certificateProperties;
  row(component.name, kind(component), material(component).type ?? '-', material(component).format ?? certificate?.certificateFormat ?? '-', material(component).size ?? '-', linked(component).map((linkedTo) => linkedTo.name).join(', ') || '-', files(component).join(', ') || '-', ids(judged.filter((entry) => entry.inFile.includes(component))));
}
const privateFiles = fromFiles.filter((component) => material(component).type === 'private-key');
console.log(`private keys in files: ${privateFiles.length}, with a size: ${privateFiles.filter((c) => material(c).size).length}, with an algorithm: ${privateFiles.filter((c) => keyAlgorithms(c).length).length}`);
const withFile = judged.filter((entry) => entry.reads);
console.log(`cases that read a key or a certificate from a file: ${withFile.length} (${ids(withFile)}); the file has an entry that says RSA in ${withFile.filter((entry) => entry.fileSaysRsa).length} (${ids(withFile.filter((entry) => entry.fileSaysRsa))})`);

console.log('\n-- Key entries written at a call');
const atCalls = assets.filter((component) => !isAlgorithm(component) && locations(component).length);
console.log(`entries: ${atCalls.length}; by type: ${counted(atCalls.map((c) => material(c).type))}; by origin: ${counted(atCalls.map((c) => origin(c) || 'not said'))}`);
if (atCalls.length) {
  row('case', 'type', 'size', 'origin', 'the algorithm it points to', 'other entries it points to', 'call');
  for (const component of atCalls) {
    const others = linked(component).filter((linkedTo) => !isAlgorithm(linkedTo)).map((linkedTo) => material(linkedTo).type ?? kind(linkedTo));
    row(ids(casesOf(component)), material(component).type, material(component).size ?? '-', origin(component) || '-', keyAlgorithms(component).map((linkedTo) => label(linkedTo)).join(', ') || '-', others.join(', ') || '-', values(component, 'cdx:crypto:sourceType').join(', '));
  }
  const rsaKeys = atCalls.filter((component) => keyAlgorithms(component).some(saysRsa));
  console.log(`that point to an algorithm that says RSA: ${rsaKeys.length}, with a size: ${rsaKeys.filter((c) => material(c).size).length}; that point to no algorithm: ${atCalls.filter((c) => !keyAlgorithms(c).length).length}`);
  console.log(`that have both a place in the code and a file: ${atCalls.filter((c) => values(c, 'cdx:crypto:keyPath').length).length}`);
}
const dependencies = (cbom.dependencies ?? []).filter((dependency) => byRef.has(dependency.ref) || [...(dependency.dependsOn ?? []), ...(dependency.provides ?? [])].some((ref) => byRef.has(ref)));
console.log(`links in dependencies that touch a cryptographic entry: ${dependencies.length}`);

console.log('\n-- The libraries, and the cases that import them');
for (const component of cbom.components.filter((c) => values(c, 'internal:ImportedModules').length)) {
  const importing = judged.filter((entry) => (component.evidence?.occurrences ?? []).some((occurrence) => occurrence.location.startsWith(`${entry.file}`)));
  console.log(`${component.name} ${component.version}: imported by ${ids(importing)}; listed as RSA at the call: ${ids(importing.filter((entry) => entry.listed === 'as RSA'))}`);
}

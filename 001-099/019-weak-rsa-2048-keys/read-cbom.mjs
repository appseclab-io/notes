// Reads one CBOM key by key. Each of our keys is in the scanned folder twice: as a
// public key in a file of its own (.pub) and inside a certificate (.crt). For each
// one it prints what the CBOM records, and then whether any record sets one key
// apart from another. A decoded key is matched to our key by the SHA-256 of its
// SubjectPublicKeyInfo, which this script computes from the .pub file itself.
//
// usage: node read-cbom.mjs <cbom.json> [<folder of the .pub files>]
import { createHash, createPublicKey } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const cbom = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const folder = process.argv[3] ?? 'uses/keys';
const entries = (cbom.components ?? []).filter((c) => c.type === 'cryptographic-asset');
const prop = (c, name) => (c.properties ?? []).find((p) => p.name === name)?.value;
const show = (value) => (value === undefined || value === null ? '-' : String(value));

const names = readdirSync(folder).filter((f) => f.endsWith('.pub')).map((f) => f.slice(0, -4)).sort();
const spkiOf = new Map(names.map((name) => {
  const der = createPublicKey(readFileSync(join(folder, `${name}.pub`))).export({ type: 'spki', format: 'der' });
  return [name, createHash('sha256').update(der).digest('hex')];
}));

const material = (c) => c.cryptoProperties?.relatedCryptoMaterialProperties ?? {};
const keyFiles = entries.filter((c) => c.cryptoProperties?.assetType === 'related-crypto-material' && prop(c, 'cdx:crypto:sourceType') === 'generic');
const decoded = entries.filter((c) => c.cryptoProperties?.assetType === 'related-crypto-material' && prop(c, 'cdx:crypto:sourceType') === 'certificate');
const certificates = entries.filter((c) => c.cryptoProperties?.assetType === 'certificate');
const algorithms = entries.filter((c) => c.cryptoProperties?.assetType === 'algorithm');

console.log('A. The public key in a file of its own');
console.log('key\tentry\ttype\tsize\tlink to an algorithm');
for (const name of names) {
  const entry = keyFiles.find((c) => c.name === `${name}.pub`);
  const m = entry ? material(entry) : {};
  console.log(`${name}\t${entry ? 'yes' : 'NONE'}\t${show(m.type)}\t${show(m.size)}\t${show(m.relatedCryptographicAssets ?? m.algorithmRef)}`);
}

console.log('\nB. The same public key inside a certificate');
console.log('key\tcertificate\tkeyStrength\tdecoded key\tsize\tlink to an algorithm');
for (const name of names) {
  const certificate = certificates.find((c) => c.name === `lab 019 ${name}`);
  const key = decoded.find((c) => prop(c, 'cdx:crypto:spkiSha256') === spkiOf.get(name));
  const m = key ? material(key) : {};
  console.log(`${name}\t${certificate ? 'yes' : 'NONE'}\t${show(certificate && prop(certificate, 'cdx:crypto:keyStrength'))}\t${key ? key.name : 'NONE'}\t${show(m.size)}\t${show(m.algorithmRef)}`);
}

// What an entry records, without what names that one key or file: its name, its
// hashes, its place and its serial number.
const shape = (c) => {
  const cp = structuredClone(c.cryptoProperties ?? {});
  delete cp.relatedCryptoMaterialProperties?.fingerprint;
  if (cp.certificateProperties) {
    for (const field of ['serialNumber', 'subjectName', 'notValidBefore', 'notValidAfter', 'fingerprint', 'relatedCryptographicAssets']) {
      delete cp.certificateProperties[field];
    }
  }
  const kept = (c.properties ?? []).filter((p) => !/spkiSha256|fingerprint|SrcFile|sourceLocation|occurrences/.test(p.name));
  return JSON.stringify({ cp, kept });
};
const distinct = (list) => new Set(list.map(shape)).size;
console.log(`\ndifferent records, what names the key or file aside: key files ${distinct(keyFiles)} of ${keyFiles.length}, certificates ${distinct(certificates)} of ${certificates.length}, decoded keys ${distinct(decoded)} of ${decoded.length}`);

// What does tell the decoded keys apart, and whether any key entry carries the key itself.
const fingerprints = new Set(decoded.map((c) => material(c).fingerprint?.content).filter(Boolean));
const withValue = [...keyFiles, ...decoded].filter((c) => material(c).value !== undefined).length;
console.log(`what names each decoded key: a fingerprint, the SHA-256 of the key, ${fingerprints.size} different of ${decoded.length}`);
console.log(`key entries that carry the key itself in "value": ${withValue} of ${keyFiles.length + decoded.length}`);

console.log('\nalgorithm entry\tOID\tfamily\tsize\tfiles it points to');
if (algorithms.length === 0) console.log('none');
for (const a of algorithms) {
  const p = a.cryptoProperties.algorithmProperties ?? {};
  const files = (a.properties ?? []).filter((x) => x.name === 'internal:SrcFile').length;
  console.log(`${a.name}\t${show(a.cryptoProperties.oid)}\t${show(p.algorithmFamily)}\t${show(p.parameterSetIdentifier)}\t${files}`);
}

const numbers = [];
const walk = (value) => {
  if (typeof value === 'number') numbers.push(value);
  else if (typeof value === 'string' && /^\d+$/.test(value)) numbers.push(Number(value));
  else if (value && typeof value === 'object') Object.values(value).forEach(walk);
};
walk(cbom);
const count = (n) => numbers.filter((x) => x === n).length;
console.log(`\nin the whole file, as a number or a string of digits: 2048 (a size) ${count(2048)} times; 3 and 65537 (the exponents of our keys) ${count(3) + count(65537)} times`);

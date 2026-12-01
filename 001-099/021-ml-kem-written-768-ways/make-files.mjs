// Writes files/: for each of the six parameter sets, a public key in a file
// of its own (.pub) and a certificate that carries the same key (.crt), and the
// list of them in manifest-files.json.
//
// An ML-DSA certificate is signed with its own key. An ML-KEM key cannot sign, so
// its certificate is signed with the ML-DSA key of the level beside it: 512 with
// 44, 768 with 65, 1024 with 87. The key pairs are made here, in memory. No
// private key is written anywhere.
//
// Run it from this folder, with a Node.js that has ML-KEM and ML-DSA. Ours was the
// one in the image of the scanner: node make-files.mjs
// The keys are new on every run, so the files and their hashes change with it.
import crypto from 'node:crypto';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { certificate, EXTENSIONS, pem } from './der.mjs';
import { SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'files');
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });

const SIGNED_BY = { 'ml-kem-512': 'ml-dsa-44', 'ml-kem-768': 'ml-dsa-65', 'ml-kem-1024': 'ml-dsa-87' };
const pairs = Object.fromEntries(Object.keys(SETS).map((set) => [set, crypto.generateKeyPairSync(set)]));
const subjectOf = (set) => `AppSecLab lab 021 ${set}`;
const cases = [];

for (const [set, facts] of Object.entries(SETS)) {
  const issuer = SIGNED_BY[set] ?? set;
  const text = certificate({
    subject: subjectOf(set),
    issuer: subjectOf(issuer),
    subjectKey: pairs[set].publicKey,
    issuerKey: pairs[issuer].privateKey,
    signature: { oid: SETS[issuer].oid, digest: null },
    extensions: issuer === set ? [EXTENSIONS.authority, EXTENSIONS.signsCertificates] : [EXTENSIONS.keyEncipherment],
  });
  // A certificate that Node.js does not read back, or that does not verify, is not written.
  const parsed = new crypto.X509Certificate(text);
  if (!parsed.verify(pairs[issuer].publicKey) || parsed.publicKey.asymmetricKeyType !== set) throw new Error(`${set}: the certificate does not read back`);
  writeFileSync(join(OUT, `${set}.pub`), pem('PUBLIC KEY', pairs[set].publicKey.export({ type: 'spki', format: 'der' })));
  writeFileSync(join(OUT, `${set}.crt`), text);
  const expect = { family: facts.family, level: facts.level, category: facts.category };
  cases.push({ file: `files/${set}.pub`, group: 'files', op: 'file-public-key', set, row: 'public-key', expect });
  cases.push({ file: `files/${set}.crt`, group: 'files', op: 'file-certificate', set, row: 'certificate', issuer: `files/${issuer}.crt`, expect });
}

const tables = [{
  group: 'files',
  title: 'Files: a public key in a file of its own, and a certificate that carries the same key',
  columns: Object.keys(SETS).map((set) => [set, set.toUpperCase()]),
  rows: [['public-key', 'The public key in a .pub file, PEM'], ['certificate', 'A certificate with that key, in a .crt file, PEM']],
}];
writeFileSync(join(HERE, 'manifest-files.json'), `${JSON.stringify({ tables, cases })}\n`);
console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}: ${cases.length} files written to files/, no private key among them`);

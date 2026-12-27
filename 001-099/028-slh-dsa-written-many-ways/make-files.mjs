// The second half of make-files.sh, which first made with OpenSSL the public key
// and a self-signed certificate of each set. This adds, for each set, a certificate
// whose key is written with the pre-hash identifier of RFC 9909 (id-hash-slh-dsa-…):
// OpenSSL makes no HashSLH-DSA key, so it is written in DER by der.mjs and signed,
// with pure SLH-DSA, by a separate CA key of the same set. Keys are never written to disk. Then
// it writes manifest-files.json. It needs Node.js 24.8.0 or later.
import crypto from 'node:crypto';
import { existsSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { certificate, EXTENSIONS, readSpki, spki } from './der.mjs';
import { SET_NAMES, SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'files');
const files = [];
for (const set of SET_NAMES) {
  {
    const facts = SETS[set];
    for (const name of [`${set}.pub.pem`, `${set}.crt`]) if (!existsSync(join(OUT, name))) throw new Error(`files/${name} is not there: run make-files.sh`);
    files.push({ file: `files/${set}.pub.pem`, kind: 'public-key', set, variant: 'slh-dsa', expect: { family: 'SLH-DSA', set, category: facts.category } });
    files.push({ file: `files/${set}.crt`, kind: 'certificate', set, variant: 'slh-dsa', expect: { family: 'SLH-DSA', set, category: facts.category } });

    // The pre-hash certificate: the key of the subject under id-hash-slh-dsa-…
    // RFC 9909 section 8: a key under one identifier must not verify signatures under
    // the other. So the subject key (pre-hash) is a key of its own, and the
    // certificate is signed by a separate CA key under the pure identifier.
    const ca = crypto.generateKeyPairSync(set);
    const subject = crypto.generateKeyPairSync(set);
    const der = subject.publicKey.export({ type: 'spki', format: 'der' });
    const raw = der.subarray(der.length - facts.publicKey);
    if (readSpki(der).oid !== facts.oid) throw new Error(`${set}: the key Node.js made is not of the set`);
    const text = certificate({
      subject: `release signing ${set} with ${facts.prehashDigest}`,
      issuer: `release CA ${set}`,
      subjectSpki: spki(facts.prehashOid, raw),
      issuerKey: ca.privateKey,
      signature: { oid: facts.oid, digest: null },
      extensions: [EXTENSIONS.signsCertificates],
    });
    writeFileSync(join(OUT, `${set}-prehash.crt`), text);
    files.push({ file: `files/${set}-prehash.crt`, kind: 'certificate', set, variant: 'hash-slh-dsa', expect: { family: 'SLH-DSA', set, category: facts.category, variant: 'hash-slh-dsa' } });
  }
}
writeFileSync(join(HERE, 'manifest-files.json'), `${JSON.stringify({ files })}\n`);
console.log(`${files.length} files in manifest-files.json`);

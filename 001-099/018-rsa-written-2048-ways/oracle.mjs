// Runs every case of manifest.json (and of manifest-built.json, when it is there)
// once, and checks with code of our own that the case did what it says: the
// padding, the digest, the key size, the algorithm of a token. A case that does not
// pass is not a case: the scanner is asked only about code that runs.
//
// Run it from this folder, after `npm ci --ignore-scripts` in cases/: node oracle.mjs
// Keys are made here and never written to disk.
import crypto from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const { RSA_NO_PADDING, RSA_PKCS1_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PSS_PADDING } = crypto.constants;

const cases = [];
for (const name of ['manifest.json', 'manifest-built.json']) {
  if (existsSync(join(HERE, name))) cases.push(...JSON.parse(readFileSync(join(HERE, name), 'utf8')).cases);
}

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const data = Buffer.from('a release to sign');
const secret = crypto.randomBytes(32);
// With no padding the block has the size of the modulus and must be below it.
const block = Buffer.concat([Buffer.alloc(1), crypto.randomBytes(255)]);
const sharedSecret = crypto.randomBytes(32);

const b64 = (value) => Buffer.from(value).toString('base64url');
const unsigned = (alg) => `${b64(JSON.stringify({ alg, typ: 'JWT' }))}.${b64(JSON.stringify({ sub: 'user-1' }))}`;
const rs256 = unsigned('RS256');
const es256 = unsigned('ES256');

const input = {
  publicKey: rsa.publicKey,
  privateKey: rsa.privateKey,
  publicKeyPem: rsa.publicKey.export({ type: 'spki', format: 'pem' }),
  privateKeyPem: rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  data,
  secret,
  block,
  sharedSecret,
  // Tokens made here with node:crypto, so the cases that check a token do not depend on the library that signs.
  token: `${rs256}.${b64(crypto.sign('sha256', Buffer.from(rs256), rsa.privateKey))}`,
  ecToken: `${es256}.${b64(crypto.sign('sha256', Buffer.from(es256), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' }))}`,
  ecPublicKeyPem: ec.publicKey.export({ type: 'spki', format: 'pem' }),
  signingKey: await crypto.subtle.importKey('pkcs8', rsa.privateKey.export({ type: 'pkcs8', format: 'der' }), { name: 'RSA-PSS', hash: 'SHA-256' }, false, ['sign']),
  encryptionKey: await crypto.subtle.importKey('spki', rsa.publicKey.export({ type: 'spki', format: 'der' }), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']),
};

function opens(sealed, options, expected) {
  try {
    return crypto.privateDecrypt({ key: rsa.privateKey, ...options }, Buffer.from(sealed)).equals(expected);
  } catch {
    return false;
  }
}
const asPss = (key) => ({ key, padding: RSA_PKCS1_PSS_PADDING, saltLength: 32 });
const parts = (token) => token.split('.');
const header = (token) => JSON.parse(Buffer.from(parts(token)[0], 'base64url'));
const signed = (token) => Buffer.from(parts(token).slice(0, 2).join('.'));
const signatureOf = (token) => Buffer.from(parts(token)[2], 'base64url');

// What each kind of case must have done. The value is what run() returned.
const CHECKS = {
  enc: (out) => opens(out, { oaepHash: 'sha256' }, secret) && !opens(out, { oaepHash: 'sha1' }, secret),
  sig: (out) => crypto.verify('sha256', data, rsa.publicKey, out) && !crypto.verify('sha256', data, asPss(rsa.publicKey), out),
  gen: (out) => out.privateKey.asymmetricKeyType === 'rsa' && out.privateKey.asymmetricKeyDetails.modulusLength === 3072,
  pkcs1: (out) => opens(out, { padding: RSA_PKCS1_PADDING }, secret) && !opens(out, { padding: RSA_PKCS1_OAEP_PADDING }, secret),
  oaep: (out) => opens(out, { padding: RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }, secret),
  none: (out) => opens(out, { padding: RSA_NO_PADDING }, block) && !opens(out, { padding: RSA_PKCS1_OAEP_PADDING }, block),
  wsign: (out) => crypto.verify('sha256', data, asPss(rsa.publicKey), Buffer.from(out)) && !crypto.verify('sha256', data, rsa.publicKey, Buffer.from(out)),
  wenc: (out) => opens(out, { oaepHash: 'sha256' }, secret),
  wgen: (out) => out.privateKey.algorithm.name === 'RSASSA-PKCS1-v1_5' && out.privateKey.algorithm.modulusLength === 3072,
  jwt: (out) => header(out).alg === 'RS256' && crypto.verify('sha256', signed(out), rsa.publicKey, signatureOf(out)),
  jwtv: (out) => out.sub === 'user-1',
  jose: (out) => header(out).alg === 'PS256' && crypto.verify('sha256', signed(out), asPss(rsa.publicKey), signatureOf(out)),
  jwe: (out) => header(out).alg === 'RSA-OAEP-256' && crypto.privateDecrypt({ key: rsa.privateKey, oaepHash: 'sha256' }, Buffer.from(parts(out)[1], 'base64url')).length === 32,
  // The cases that name RSA and do not use it: each did its own job, with no RSA key.
  n01: (out) => out === crypto.createHash('sha256').update(data).digest('hex'),
  n02: (out) => out.includes('no longer accepted'),
  n03: (out) => out.sub === 'user-1',
  n04: (out) => out.includes('release robot'),
  n05: (out) => out === 'RSA with SHA256',
  n06: (out) => out.publicKey.asymmetricKeyType === 'ec' && crypto.verify('sha256', data, out.publicKey, out.signature),
  n07: (out) => header(out).alg === 'HS256' && crypto.createHmac('sha256', sharedSecret).update(signed(out)).digest().equals(signatureOf(out)),
  n08: (out) => out.startsWith('Replace this call'),
  n09: (out) => out.length === 3,
  n10: (out) => out.publicKey.asymmetricKeyType === 'ed25519' && crypto.verify(null, data, out.publicKey, out.signature),
  n11: (out) => out.sub === 'user-1',
  n12: (out) => out.payload.sub === 'user-1' && out.note.includes('RS256'),
  n13: (out) => out.note.includes('RS256') && header(out.token).alg === 'HS256' && crypto.createHmac('sha256', sharedSecret).update(signed(out.token)).digest().equals(signatureOf(out.token)),
  n14: (out) => out.includes('RS256'),
  n15: (out) => out.was === 'RSA-SHA256' && out.digest === crypto.createHash('sha256').update(data).digest('hex'),
  n16: (out) => out.sub === 'user-1',
  n17: (out) => out.was === 'RS256' && out.digest === crypto.createHash('sha256').update(data).digest('hex'),
};

const counts = new Map();
const failures = [];
for (const item of cases) {
  const count = counts.get(item.group) ?? { ran: 0, passed: 0 };
  counts.set(item.group, count);
  count.ran += 1;
  try {
    const loaded = await import(pathToFileURL(join(HERE, 'cases', item.file)));
    const run = loaded.run ?? loaded.default?.run;
    const out = await run(input);
    if (CHECKS[item.op](out) !== true) throw new Error('ran, and did not do what the case says');
    count.passed += 1;
  } catch (error) {
    failures.push(`${item.file}: ${error.code ?? ''} ${error.message}`.replace(/\s+/g, ' '));
  }
}

console.log(`Node.js ${process.version}, OpenSSL ${process.versions.openssl}`);
for (const [group, count] of counts) console.log(`${group.padEnd(22)} ${count.passed} of ${count.ran} ran and did what the case says`);
for (const failure of failures) console.log(`FAILED ${failure}`);
const total = [...counts.values()].reduce((sum, count) => sum + count.ran, 0);
console.log(failures.length === 0 ? `all ${total} cases passed` : `${failures.length} of ${total} cases FAILED`);
process.exitCode = failures.length === 0 ? 0 : 1;

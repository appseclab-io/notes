// Writes the cases of the lab and manifest.json. Each case is one file, cases/cNN/case.js,
// that exports run(): it uses one or two elliptic curves for a known role, authentication
// (sign or verify) or key exchange (derive a shared secret), and returns what it made, so
// the oracle can check the role and the curve from the result, never from the code.
// Folders are numbered: no file or folder name says a curve or a role.
//
// Run it from this folder: node generate.mjs
// The key, certificate, SSH and JWK files of files/ are made by make-files.sh.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'cases');
rmSync(OUT, { recursive: true, force: true });

// The four 256-bit curves of the question, and P-384 as a control.
const SMALL = new Set(['P-256', 'secp256k1', 'X25519', 'Ed25519']);
// How each call spells each curve.
const NODE_EC = { 'P-256': 'prime256v1', secp256k1: 'secp256k1', 'P-384': 'secp384r1' };
const WEB = { 'P-256': 'P-256', 'P-384': 'P-384' };
const JWS = { 'P-256': ['ES256', 'sha256'], secp256k1: ['ES256K', 'sha256'], 'P-384': ['ES384', 'sha384'], Ed25519: ['EdDSA', null] };

// files/ (made by make-files.sh). `role` is what the key is for, from the certificate's
// key usage, the SSH or JWK field, or the code that uses it.
export const FILES = {
  f1: { curve: 'P-256', role: 'auth', what: 'CA certificate (CA:TRUE, keyCertSign) and its key' },
  f2: { curve: 'P-256', role: 'auth', what: 'server certificate signed by f1 (digitalSignature, serverAuth) and its key' },
  f3: { curve: 'P-256', role: 'kex', what: 'certificate signed by f1 with keyAgreement only (static ECDH) and its key' },
  f4: { curve: 'Ed25519', role: 'auth', what: 'CA certificate (CA:TRUE) and its key' },
  f5: { curve: 'X25519', role: 'kex', what: 'X25519 certificate signed by f4 (keyAgreement) and its key' },
  f6: { curve: 'secp256k1', role: 'auth', what: 'code-signing certificate (codeSigning) and its key' },
  f7: { curve: 'P-384', role: 'auth', what: 'CA certificate (control) and its key' },
  f8: { curve: 'P-256', role: 'auth', what: 'SSH host key, ecdsa-sha2-nistp256 (OpenSSH format) and .pub' },
  f9: { curve: 'Ed25519', role: 'auth', what: 'SSH host key, ssh-ed25519 (OpenSSH format) and .pub' },
  f10: { curve: 'P-256', role: 'auth', what: 'code-signing certificate (codeSigning), made as f6 (control)' },
  f11: { curve: 'P-256', role: 'auth', what: 'JWK, "use": "sig", "alg": "ES256"' },
  f12: { curve: 'P-256', role: 'kex', what: 'JWK, "use": "enc", "alg": "ECDH-ES"' },
  f13: { curve: 'X25519', role: 'kex', what: 'JWK, "use": "enc", "alg": "ECDH-ES"' },
  f14: { curve: 'Ed25519', role: 'auth', what: 'JWK, "use": "sig", "alg": "EdDSA"' },
};
// sshd_config: two roles, two curves each.
export const SSHD = [
  { curve: 'X25519', role: 'kex', line: 'KexAlgorithms curve25519-sha256' },
  { curve: 'P-256', role: 'kex', line: 'KexAlgorithms ecdh-sha2-nistp256' },
  { curve: 'Ed25519', role: 'auth', line: 'HostKeyAlgorithms ssh-ed25519' },
  { curve: 'P-256', role: 'auth', line: 'HostKeyAlgorithms ecdsa-sha2-nistp256' },
];

const cases = [];
let n = 0;
function add(api, roles, body, extra = {}) {
  n += 1;
  const id = `c${String(n).padStart(2, '0')}`;
  const file = `${id}/case.js`;
  const full = join(OUT, file);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, `const crypto = require('node:crypto');\n${extra.head ?? ''}\nasync function run() {\n${body.trim().replace(/^/gm, '  ')}\n}\n\nmodule.exports = { run };\n`);
  cases.push({ file, api, group: extra.group ?? 'grid', roles, needs: extra.needs ?? [], small: roles.some((r) => SMALL.has(r.curve)) });
}
const auth = (curve, from = 'code') => ({ curve, role: 'auth', from });
const kex = (curve, from = 'code') => ({ curve, role: 'kex', from });
const pem = `const fs = require('node:fs');\nconst path = require('node:path');\nconst read = (f) => fs.readFileSync(path.join(__dirname, f));`;

// The results: { sign: [publicKey, data, signature, options] } or { derive: [secret, secret, key] }.
// ---------------------------------------------------------------------------- authentication
for (const c of ['P-256', 'secp256k1', 'P-384', 'Ed25519']) {
  const gen = c === 'Ed25519' ? `crypto.generateKeyPairSync('ed25519')` : `crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' })`;
  const hash = c === 'Ed25519' ? 'null' : `'sha256'`;
  add('crypto.sign', [auth(c)], `
const { privateKey, publicKey } = ${gen};
const data = Buffer.from('release 1.0');
const signature = crypto.sign(${hash}, data, privateKey);
return { sign: [publicKey, data, signature, ${hash}] };`);
}
for (const c of ['P-256', 'secp256k1', 'P-384']) {
  add('createSign', [auth(c)], `
const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' });
const data = Buffer.from('release 1.0');
const signature = crypto.createSign('SHA256').update(data).sign(privateKey);
return { sign: [publicKey, data, signature, 'sha256'] };`);
}
for (const c of ['P-256', 'P-384', 'Ed25519']) {
  const alg = c === 'Ed25519' ? `{ name: 'Ed25519' }` : `{ name: 'ECDSA', namedCurve: '${WEB[c]}' }`;
  const signAlg = c === 'Ed25519' ? `{ name: 'Ed25519' }` : `{ name: 'ECDSA', hash: 'SHA-256' }`;
  add('subtle.sign', [auth(c)], `
const pair = await crypto.subtle.generateKey(${alg}, true, ['sign', 'verify']);
const data = Buffer.from('release 1.0');
const signature = Buffer.from(await crypto.subtle.sign(${signAlg}, pair.privateKey, data));
const publicKey = crypto.KeyObject.from(pair.publicKey);
return { sign: [publicKey, data, signature, ${c === 'Ed25519' ? 'null' : `{ hash: 'sha256', dsaEncoding: 'ieee-p1363' }`}] };`);
}
// A JSON Web Token signed by hand (JWS compact): the token's alg names the curve.
for (const c of ['P-256', 'secp256k1', 'P-384', 'Ed25519']) {
  const [alg, hash] = JWS[c];
  const gen = c === 'Ed25519' ? `crypto.generateKeyPairSync('ed25519')` : `crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' })`;
  const opts = hash ? `{ hash: '${hash}', dsaEncoding: 'ieee-p1363' }` : 'null';
  add('jwt', [auth(c)], `
const { privateKey, publicKey } = ${gen};
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const input = b64({ alg: '${alg}', typ: 'JWT' }) + '.' + b64({ sub: 'lab', iat: 0 });
const signature = crypto.sign(${hash ? `'${hash}'` : 'null'}, Buffer.from(input), ${hash ? `{ key: privateKey, dsaEncoding: 'ieee-p1363' }` : 'privateKey'});
const token = input + '.' + signature.toString('base64url');
return { sign: [publicKey, Buffer.from(input), Buffer.from(token.split('.')[2], 'base64url'), ${opts}] };`);
}
// Signing with a key read from a file: the curve is in the file, not in the code.
for (const [f, c] of [['f1', 'P-256'], ['f6', 'secp256k1'], ['f7', 'P-384'], ['f4', 'Ed25519']]) {
  const hash = c === 'Ed25519' ? 'null' : `'sha256'`;
  add('sign-key-file', [auth(c, 'file')], `
const privateKey = crypto.createPrivateKey(read('${f}.key'));
const publicKey = crypto.createPublicKey(privateKey);
const data = Buffer.from('release 1.0');
return { sign: [publicKey, data, crypto.sign(${hash}, data, privateKey), ${hash}] };`, { head: pem, needs: [`${f}.key`] });
}
// Code signing, the verifier's side: a public key in the code's folder checks a signature.
for (const [f, c] of [['f1', 'P-256'], ['f6', 'secp256k1'], ['f4', 'Ed25519']]) {
  const hash = c === 'Ed25519' ? 'null' : `'sha256'`;
  add('verify-cert-file', [auth(c, 'file')], `
const cert = new crypto.X509Certificate(read('${f}.crt'));
const data = Buffer.from('release 1.0');
const signature = crypto.sign(${hash}, data, crypto.createPrivateKey(read('${f}.key')));
if (!crypto.verify(${hash}, data, cert.publicKey, signature)) throw new Error('bad signature');
return { sign: [cert.publicKey, data, signature, ${hash}] };`, { head: pem, needs: [`${f}.crt`, `${f}.key`] });
}

// ---------------------------------------------------------------------------- key exchange
for (const c of ['P-256', 'secp256k1', 'P-384']) {
  add('createECDH', [kex(c)], `
const alice = crypto.createECDH('${NODE_EC[c]}');
const bob = crypto.createECDH('${NODE_EC[c]}');
const a = alice.generateKeys();
const b = bob.generateKeys();
return { derive: [alice.computeSecret(b), bob.computeSecret(a), alice] };`);
}
for (const c of ['P-256', 'secp256k1', 'P-384', 'X25519']) {
  const gen = c === 'X25519' ? `crypto.generateKeyPairSync('x25519')` : `crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' })`;
  add('diffieHellman', [kex(c)], `
const alice = ${gen};
const bob = ${gen};
const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
return { derive: [s1, s2, alice.publicKey] };`);
}
for (const c of ['P-256', 'P-384', 'X25519']) {
  const alg = c === 'X25519' ? `{ name: 'X25519' }` : `{ name: 'ECDH', namedCurve: '${WEB[c]}' }`;
  const bits = c === 'P-384' ? 384 : 256;
  add('subtle.deriveBits', [kex(c)], `
const alice = await crypto.subtle.generateKey(${alg}, true, ['deriveBits']);
const bob = await crypto.subtle.generateKey(${alg}, true, ['deriveBits']);
const s1 = await crypto.subtle.deriveBits({ name: '${c === 'X25519' ? 'X25519' : 'ECDH'}', public: bob.publicKey }, alice.privateKey, ${bits});
const s2 = await crypto.subtle.deriveBits({ name: '${c === 'X25519' ? 'X25519' : 'ECDH'}', public: alice.publicKey }, bob.privateKey, ${bits});
return { derive: [Buffer.from(s1), Buffer.from(s2), crypto.KeyObject.from(alice.publicKey)] };`);
}
// ECIES-style: ECDH to a static key read from a file, then HKDF and AES-GCM.
for (const [f, c] of [['f3', 'P-256'], ['f5', 'X25519']]) {
  add('ecies-key-file', [kex(c, 'file')], `
const recipient = crypto.createPrivateKey(read('${f}.key'));
const ephemeral = crypto.generateKeyPairSync(${c === 'X25519' ? `'x25519'` : `'ec', { namedCurve: 'prime256v1' }`});
const s1 = crypto.diffieHellman({ privateKey: ephemeral.privateKey, publicKey: crypto.createPublicKey(recipient) });
const s2 = crypto.diffieHellman({ privateKey: recipient, publicKey: ephemeral.publicKey });
const key = Buffer.from(crypto.hkdfSync('sha256', s1, Buffer.alloc(0), 'lab', 32));
const iv = crypto.randomBytes(12);
crypto.createCipheriv('aes-256-gcm', key, iv).update('secret');
return { derive: [s1, s2, ephemeral.publicKey] };`, { head: pem, needs: [`${f}.key`] });
}

// ---------------------------------------------------------------------------- TLS, both roles
// A TLS 1.3 server and client on the loopback: the certificate's key authenticates the server
// (its curve is in the certificate file), ecdhCurve names the key exchange (its curve is in the code).
for (const [f, certCurve, group, groupCurve] of [
  ['f2', 'P-256', 'X25519', 'X25519'],
  ['f2', 'P-256', 'prime256v1', 'P-256'],
  ['f4', 'Ed25519', 'prime256v1', 'P-256'],
  ['f4', 'Ed25519', 'X25519', 'X25519'],
  ['f7', 'P-384', 'secp384r1', 'P-384'],
]) {
  add('tls', [auth(certCurve, 'file'), kex(groupCurve)], `
const server = tls.createServer({ key: read('${f}.key'), cert: read('${f}.crt'), ecdhCurve: '${group}', minVersion: 'TLSv1.3' }, (s) => s.end());
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
const socket = tls.connect({ port: server.address().port, host: '127.0.0.1', rejectUnauthorized: false, ecdhCurve: '${group}' });
await new Promise((ok, fail) => { socket.once('secureConnect', ok); socket.once('error', fail); });
const result = { tls: [socket.getEphemeralKeyInfo(), new crypto.X509Certificate(socket.getPeerCertificate(true).raw).publicKey] };
socket.destroy();
server.close();
return result;`, { head: `${pem}\nconst tls = require('node:tls');`, needs: [`${f}.key`, `${f}.crt`], group: 'tls' });
}

// ---------------------------------------------------------------------------- both in one file
add('mixed', [auth('Ed25519'), kex('X25519')], `
const id = crypto.generateKeyPairSync('ed25519');
const alice = crypto.generateKeyPairSync('x25519');
const bob = crypto.generateKeyPairSync('x25519');
const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
const data = alice.publicKey.export({ type: 'spki', format: 'der' });
return { sign: [id.publicKey, data, crypto.sign(null, data, id.privateKey), null], derive: [s1, s2, alice.publicKey] };`, { group: 'mixed' });
for (const c of ['P-256', 'secp256k1']) {
  add('mixed', [auth(c), kex(c)], `
const alice = crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' });
const bob = crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' });
const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
const data = Buffer.from('handshake');
return { sign: [alice.publicKey, data, crypto.sign('sha256', data, alice.privateKey), 'sha256'], derive: [s1, s2, alice.publicKey] };`, { group: 'mixed' });
}
// P-256 signs, X25519 exchanges: two curves, two roles.
add('mixed', [auth('P-256'), kex('X25519')], `
const id = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const alice = crypto.generateKeyPairSync('x25519');
const bob = crypto.generateKeyPairSync('x25519');
const s1 = crypto.diffieHellman({ privateKey: alice.privateKey, publicKey: bob.publicKey });
const s2 = crypto.diffieHellman({ privateKey: bob.privateKey, publicKey: alice.publicKey });
const data = Buffer.from('handshake');
return { sign: [id.publicKey, data, crypto.sign('sha256', data, id.privateKey), 'sha256'], derive: [s1, s2, alice.publicKey] };`, { group: 'mixed' });

// ---------------------------------------------------------------------------- controls
// A key made and never used: the code gives it no role. A CBOM that names a role for it
// takes the role from the algorithm's name or from elsewhere.
for (const c of ['P-256', 'secp256k1']) {
  add('keygen-only', [{ curve: c, role: 'none', from: 'code' }], `
return crypto.generateKeyPairSync('ec', { namedCurve: '${NODE_EC[c]}' });`, { group: 'control' });
}
for (const c of ['X25519', 'Ed25519']) {
  add('keygen-only', [{ curve: c, role: 'none', from: 'code' }], `
return crypto.generateKeyPairSync('${c.toLowerCase()}');`, { group: 'control' });
}
// Negatives: the names of the roles and curves in strings, and no key at all.
const NEG = [
  `return { alg: 'ES256', crv: 'P-256', use: 'sig' };`,
  `return { kex: 'curve25519-sha256', hostKey: 'ssh-ed25519' };`,
  `return ['ECDH-ES', 'X25519', 'ecdsa-sha2-nistp256'].join(',');`,
  `const docs = 'crypto.createECDH(\\'prime256v1\\') and crypto.sign(null, data, ed25519Key)';\nreturn docs.length;`,
];
for (const body of NEG) add('negative', [], body, { group: 'negative' });

writeFileSync(join(OUT, 'package.json'), `${JSON.stringify({ name: 'sign-or-exchange', version: '1.0.0', private: true, description: 'Cases of the lab of note 027', license: 'Apache-2.0' }, null, 2)}\n`);
writeFileSync(join(HERE, 'manifest.json'), `${JSON.stringify({ cases, files: FILES, sshd: SSHD }, null, 2)}\n`);
console.log(`${cases.length} cases`);

// Runs every case once and finds, from what the run made, each (curve, role) it used:
//   sign   the signature is verified with the public key it returns: role auth, curve of that key
//   derive both sides got the same secret: role kex, curve of the key it returns
//   tls    the handshake's ephemeral key (kex) and the server certificate's key (auth)
// It reads the keys, never the code. It also checks the curve and the stated use of every
// file of files/ (certificate key usage from work/usage.txt, written by make-files.sh).
//
// Run it from this folder: node oracle.mjs   (exit 0 only when every case and file passes)
//   --mutate  swaps the first expected role of every case (auth <-> kex, none -> auth); the
//             oracle must then fail them all
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const MUTATE = process.argv.includes('--mutate');
const SWAP = { auth: 'kex', kex: 'auth', none: 'auth' };
if (MUTATE) for (const c of manifest.cases) if (c.roles.length) c.roles[0].role = SWAP[c.roles[0].role];

const NAMES = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521', secp256k1: 'secp256k1', x25519: 'X25519', x448: 'X448', ed25519: 'Ed25519', ed448: 'Ed448', X25519: 'X25519', 'P-256': 'P-256', 'P-384': 'P-384' };
function curveOfKey(key) {
  if (key?.publicKey) return curveOfKey(key.publicKey);
  if (key instanceof crypto.KeyObject) return NAMES[key.asymmetricKeyType === 'ec' ? key.asymmetricKeyDetails.namedCurve : key.asymmetricKeyType];
  return null;
}
const ECDH = ['prime256v1', 'secp384r1', 'secp521r1', 'secp256k1'];
const peers = Object.fromEntries(ECDH.map((c) => [c, crypto.createECDH(c).generateKeys()]));
function curveOfEcdh(ecdh) {
  const fits = ECDH.filter((c) => { try { ecdh.computeSecret(peers[c]); return true; } catch { return false; } });
  return fits.length === 1 ? NAMES[fits[0]] : null;
}

function used(result) {
  const out = [];
  if (result?.sign) {
    const [pub, data, sig, opts] = result.sign;
    const ok = opts && typeof opts === 'object' ? crypto.verify(opts.hash, data, { key: pub, dsaEncoding: opts.dsaEncoding }, sig) : crypto.verify(opts, data, pub, sig);
    if (ok) out.push({ curve: curveOfKey(pub), role: 'auth' });
  }
  if (result?.derive) {
    const [s1, s2, key] = result.derive;
    if (s1.length && s1.equals(s2)) out.push({ curve: key instanceof crypto.ECDH ? curveOfEcdh(key) : curveOfKey(key), role: 'kex' });
  }
  if (result?.tls) {
    const [eph, certKey] = result.tls;
    out.push({ curve: NAMES[eph.name], role: 'kex' });
    out.push({ curve: curveOfKey(certKey), role: 'auth' });
  }
  if (!out.length && curveOfKey(result)) out.push({ curve: curveOfKey(result), role: 'none' });
  return out;
}
const key = (r) => `${r.curve}/${r.role}`;

let fail = 0;
const counts = {};
for (const c of manifest.cases) {
  let got = [];
  let error;
  try {
    got = used(await require(join(HERE, 'cases', c.file)).run());
  } catch (e) {
    error = e.message.split('\n')[0];
  }
  const want = c.roles.map(key).sort().join(' ');
  const have = got.map(key).sort().join(' ');
  const ok = want === have;
  (counts[c.group] ??= { pass: 0, fail: 0 })[ok ? 'pass' : 'fail'] += 1;
  if (!ok) {
    fail += 1;
    if (!MUTATE) console.log(`FAIL ${c.file} (${c.api}): expected [${want}], got [${have}]${error ? ` (${error})` : ''}`);
  }
}

// files/: curve of every key, certificate and JWK; certificate use from its extensions.
const usage = Object.fromEntries(readFileSync(join(HERE, 'work', 'usage.txt'), 'utf8').trim().split('\n').map((l) => [l.split(' ')[0], l]));
const USE = { auth: /Digital Signature|Certificate Sign/, kex: /Key Agreement/ };
let files = 0;
for (const [id, f] of Object.entries(manifest.files)) {
  const p = (ext) => join(HERE, 'files', id + ext);
  const curves = [];
  if (f.what.startsWith('JWK')) {
    const jwk = JSON.parse(readFileSync(p('.jwk.json'), 'utf8'));
    curves.push(curveOfKey(crypto.createPublicKey({ key: jwk, format: 'jwk' })));
    if ((jwk.use === 'sig' ? 'auth' : 'kex') !== (MUTATE ? SWAP[f.role] : f.role)) curves.push('use differs');
  } else if (f.what.startsWith('SSH')) {
    const type = readFileSync(p('.pub'), 'utf8').split(' ')[0];
    curves.push({ 'ecdsa-sha2-nistp256': 'P-256', 'ssh-ed25519': 'Ed25519' }[type]);
  } else {
    curves.push(curveOfKey(crypto.createPrivateKey(readFileSync(p('.key')))));
    curves.push(curveOfKey(new crypto.X509Certificate(readFileSync(p('.crt'))).publicKey));
    const line = usage[`${id}.crt`] ?? '';
    const role = MUTATE ? SWAP[f.role] : f.role;
    if (!USE[role].test(line) || USE[role === 'auth' ? 'kex' : 'auth'].test(line)) curves.push('use differs');
  }
  files += 1;
  if (curves.some((x) => x !== f.curve)) {
    fail += 1;
    if (!MUTATE) console.log(`FAIL files/${id}: ${f.curve}/${f.role}, got ${curves.join(', ')}`);
  }
}

for (const [group, k] of Object.entries(counts)) console.log(`${group}: ${k.pass} pass, ${k.fail} fail`);
console.log(`files: ${files} checked`);
if (MUTATE) {
  const withRole = manifest.cases.filter((c) => c.roles.length).length;
  const caught = Object.values(counts).reduce((s, k) => s + k.fail, 0);
  console.log(`mutated: ${caught} of ${withRole} cases with swapped roles caught; ${fail - caught} of ${Object.values(manifest.files).filter((f) => !f.what.startsWith('SSH')).length} files with a stated use caught`);
  process.exit(caught === withRole ? 0 : 1);
}
console.log(fail ? `${fail} FAILED` : 'every case and file used the curve and role the manifest says');
process.exit(fail ? 1 : 0);

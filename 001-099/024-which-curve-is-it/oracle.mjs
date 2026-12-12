// Runs every case of manifest.json once and finds out, from what the run made, which
// curve it used. That is the oracle the CBOMs are scored against: it reads the key,
// never the code. A case passes when its run made a key of the curve the manifest
// says; a negative passes when it made no key. It also checks the files of files/.
//
// Run it from this folder: node oracle.mjs   (exit code 0 only when every case passes)
import { createRequire } from 'node:module';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';

const HERE = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const { cases } = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
// --mutate: every expected curve is swapped for another one. The oracle must then fail
// every case that makes a key: that is the proof it reads the key and not the manifest.
const MUTATE = process.argv.includes('--mutate');
const SWAP = { 'P-256': 'secp256k1', secp256k1: 'P-256', 'P-384': 'P-521', 'P-521': 'P-384', X25519: 'X448', X448: 'X25519', Ed25519: 'Ed448', Ed448: 'Ed25519' };
if (MUTATE) for (const c of cases) if (c.expect.curve) c.expect.curve = SWAP[c.expect.curve];

// The curve of a KeyObject, a CryptoKey or a key pair of either, by the canonical names of manifest.json.
const NODE_NAMES = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521', secp256k1: 'secp256k1', x25519: 'X25519', x448: 'X448', ed25519: 'Ed25519', ed448: 'Ed448' };
function curveOfKey(key) {
  if (!key) return null;
  if (key.publicKey) return curveOfKey(key.publicKey);
  if (key instanceof crypto.KeyObject) {
    if (key.asymmetricKeyType === 'ec') return NODE_NAMES[key.asymmetricKeyDetails.namedCurve] ?? `unknown ${key.asymmetricKeyDetails.namedCurve}`;
    return NODE_NAMES[key.asymmetricKeyType] ?? `unknown ${key.asymmetricKeyType}`;
  }
  if (key.algorithm) return key.algorithm.namedCurve ?? key.algorithm.name; // CryptoKey: WebCrypto names are the canonical ones
  return null;
}

// An ECDH object says nothing of its curve: try its key against a public key of each curve.
const ECDH_CURVES = ['prime256v1', 'secp384r1', 'secp521r1', 'secp256k1'];
const peers = Object.fromEntries(ECDH_CURVES.map((c) => [c, crypto.createECDH(c).generateKeys()]));
function curveOfEcdh(ecdh) {
  ecdh.generateKeys();
  const fits = ECDH_CURVES.filter((c) => {
    try {
      ecdh.computeSecret(peers[c]);
      return true;
    } catch {
      return false;
    }
  });
  return fits.length === 1 ? NODE_NAMES[fits[0]] : `ambiguous ${fits.join('/')}`;
}

async function curveOf(result) {
  if (result instanceof crypto.ECDH) return curveOfEcdh(result);
  if (Buffer.isBuffer(result)) return 'signature'; // checked below by the key file
  return curveOfKey(result);
}

let fail = 0;
const counts = {};
for (const c of cases) {
  const file = join(HERE, 'cases', c.file);
  const saved = {};
  for (const [k, v] of Object.entries(c.expect.env ?? {})) {
    saved[k] = process.env[k];
    process.env[k] = v;
  }
  let got;
  let error;
  try {
    const result = await require(file).run(c.input);
    got = await curveOf(result);
    if (got === 'signature') {
      // sign-with-key-file: the signature was made; the curve is that of the key it read
      const keyFile = join(dirname(file), c.needs[0]);
      got = curveOfKey(crypto.createPrivateKey(readFileSync(keyFile)));
    }
  } catch (e) {
    error = e.message.split('\n')[0];
  }
  for (const [k, v] of Object.entries(saved)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  let ok;
  if (c.expect.negative) ok = !got || got === 'signature' || typeof got !== 'string' || !Object.values(NODE_NAMES).includes(got);
  else ok = got === c.expect.curve;
  if (c.expect.negative && error) ok = true; // error-message throws on purpose
  counts[c.group] = counts[c.group] ?? { pass: 0, fail: 0 };
  counts[c.group][ok ? 'pass' : 'fail'] += 1;
  if (!ok) {
    fail += 1;
    if (!MUTATE) console.log(`FAIL ${c.file}: expected ${c.expect.curve ?? 'no key'}, got ${got ?? 'nothing'}${error ? ` (${error})` : ''}`);
  }
}

// files/: the curve of each key, public key, certificate and JWK is the one its name says
const FILE_CURVE = Object.fromEntries(Object.entries(JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8')).files).map(([curve, id]) => [id, curve]));
let files = 0;
for (const name of readdirSync(join(HERE, 'files')).sort()) {
  const base = name.split('.')[0];
  const body = readFileSync(join(HERE, 'files', name));
  let key;
  if (name.endsWith('.key')) key = crypto.createPrivateKey(body);
  else if (name.endsWith('.pub')) key = crypto.createPublicKey(body);
  else if (name.endsWith('.crt')) key = new crypto.X509Certificate(body).publicKey;
  else if (name.endsWith('.jwk.json')) key = crypto.createPublicKey({ key: JSON.parse(body), format: 'jwk' });
  const got = curveOfKey(key);
  files += 1;
  if (got !== FILE_CURVE[base]) {
    fail += 1;
    console.log(`FAIL files/${name}: expected ${FILE_CURVE[base]}, got ${got}`);
  }
}

for (const [group, n] of Object.entries(counts)) console.log(`${group}: ${n.pass} pass, ${n.fail} fail`);
console.log(`files: ${files} checked`);
if (MUTATE) {
  const keyCases = cases.filter((c) => c.expect.curve).length;
  const caught = Object.values(counts).reduce((s, n) => s + n.fail, 0);
  console.log(`mutated: ${caught} of ${keyCases} swapped curves caught`);
  process.exit(caught === keyCases ? 0 : 1);
}
console.log(fail ? `${fail} FAILED` : 'every case and file made the curve the manifest says');
process.exit(fail ? 1 : 0);

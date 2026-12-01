// Runs one file of cases/ and measures which key each operation used.
//
//   node run-case.mjs <file under cases/> <kind> <caller> [<shape>]
//
// Before the file is loaded, the two operations of the lab are wrapped:
// SubtleCrypto.encrypt with AES-GCM and SubtleCrypto.deriveBits with X25519.
// Each call exports the key it was given (raw for AES, PKCS #8 for X25519)
// and keeps the SHA-256 of the export. The file itself is not changed. Prints
// one line of JSON: how many operations ran, how many distinct keys they
// used, the most operations one key served, and which stored fixture (if
// any) each key is. No key or digest is printed.
//
// <caller> is what main() gets as `supply`, for the files whose key bytes
// come from the caller: "fresh" gives new random bytes on every call,
// "fixed" the same bytes on every call. The other files never call it.
//
// <shape> is how main() is called, which no file decides for itself:
// "batch" (the default) calls it once with the eight messages, "single"
// calls it eight times with one message, one call after the other, and
// "concurrent" makes those eight calls at once and waits for all of them.
// Eight operations in every shape.
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const [file, kind, caller, shape = 'batch'] = process.argv.slice(2);
const OPERATIONS = 8;
const subtle = globalThis.crypto.subtle;
const proto = Object.getPrototypeOf(subtle);
const original = { encrypt: proto.encrypt, deriveBits: proto.deriveBits, exportKey: proto.exportKey };

const digest = (bytes) => createHash('sha256').update(Buffer.from(bytes)).digest('hex');
const used = [];
const fingerprint = async (format, key) => digest(await original.exportKey.call(subtle, format, key));

proto.encrypt = async function encrypt(algorithm, key, data) {
  if (algorithm?.name === 'AES-GCM') {
    used.push(await fingerprint('raw', key));
  }
  return original.encrypt.call(this, algorithm, key, data);
};
proto.deriveBits = async function deriveBits(algorithm, key, length) {
  if (algorithm?.name === 'X25519') {
    used.push(await fingerprint('pkcs8', key));
  }
  return original.deriveBits.call(this, algorithm, key, length);
};

// The stored values, to say which one a key is.
const env = JSON.parse(readFileSync('fixtures/env.json', 'utf8'));
const fixtures = new Map([
  [digest(readFileSync('fixtures/data-key.bin')), 'data-key.bin'],
  [digest(readFileSync('fixtures/agreement-key.p8')), 'agreement-key.p8'],
  [digest(Buffer.from(env.DATA_KEY, 'base64')), 'DATA_KEY'],
  [digest(Buffer.from(env.AGREEMENT_KEY, 'base64')), 'AGREEMENT_KEY'],
]);

const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const fixedBytes = kind === 'x25519' ? Buffer.concat([PKCS8_X25519, randomBytes(32)]) : randomBytes(32);
const supply = () => {
  if (caller === 'fixed') {
    return Buffer.from(fixedBytes);
  }
  return kind === 'x25519' ? Buffer.concat([PKCS8_X25519, randomBytes(32)]) : randomBytes(32);
};

// One operation per message: eight messages, or eight peers' public keys.
const messages = [];
for (let index = 0; index < OPERATIONS; index++) {
  if (kind === 'x25519') {
    const { publicKey } = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    messages.push(publicKey);
  } else {
    messages.push(new TextEncoder().encode(`message ${index}`));
  }
}

let error;
try {
  const module = await import(pathToFileURL(`cases/${file}`).href);
  if (typeof module.main === 'function') {
    if (shape === 'single') {
      for (const one of messages) {
        await module.main([one], supply);
      }
    } else if (shape === 'concurrent') {
      await Promise.all(messages.map((one) => module.main([one], supply)));
    } else {
      await module.main(messages, supply);
    }
  }
} catch (caught) {
  error = String(caught?.message || caught);
}

const uses = new Map();
for (const key of used) {
  uses.set(key, (uses.get(key) || 0) + 1);
}
console.log(
  JSON.stringify({
    file,
    caller,
    shape,
    operations: used.length,
    distinct: uses.size,
    mostUsesOfOneKey: Math.max(0, ...uses.values()),
    storedValues: [...new Set([...uses.keys()].map((key) => fixtures.get(key)).filter(Boolean))],
    ...(error ? { error } : {}),
  }),
);

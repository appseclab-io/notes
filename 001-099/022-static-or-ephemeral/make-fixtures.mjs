// Writes fixtures/: the stored values some cases read (a data key, an X25519
// private key, their wrapped forms, the HKDF master secret, the key-wrapping
// key) and env.json, the two environment variables. New random values on every
// run; the folder is git-ignored, so no key is ever committed.
//
// Run it from this folder: node make-fixtures.mjs
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { randomBytes } from 'node:crypto';

const HERE = dirname(new URL(import.meta.url).pathname);
const OUT = join(HERE, 'fixtures');
const { subtle } = globalThis.crypto;

async function x25519Pkcs8() {
  const { privateKey } = await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return Buffer.from(await subtle.exportKey('pkcs8', privateKey));
}

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT);

const kekBytes = randomBytes(32);
const kek = await subtle.importKey('raw', kekBytes, 'AES-KW', false, ['wrapKey']);
const dataKeyBytes = randomBytes(32);
const dataKey = await subtle.importKey('raw', dataKeyBytes, { name: 'AES-GCM' }, true, ['encrypt']);
const agreementBytes = await x25519Pkcs8();
const agreementKey = await subtle.importKey('pkcs8', agreementBytes, { name: 'X25519' }, true, ['deriveBits']);

writeFileSync(join(OUT, 'master.bin'), randomBytes(32));
writeFileSync(join(OUT, 'kek.bin'), kekBytes);
writeFileSync(join(OUT, 'data-key.bin'), dataKeyBytes);
writeFileSync(join(OUT, 'data-key.wrapped'), Buffer.from(await subtle.wrapKey('raw', dataKey, kek, 'AES-KW')));
writeFileSync(join(OUT, 'agreement-key.p8'), agreementBytes);
writeFileSync(join(OUT, 'agreement-key.wrapped'), Buffer.from(await subtle.wrapKey('pkcs8', agreementKey, kek, 'AES-KW')));
writeFileSync(
  join(OUT, 'env.json'),
  `${JSON.stringify({ DATA_KEY: randomBytes(32).toString('base64'), AGREEMENT_KEY: (await x25519Pkcs8()).toString('base64') }, null, 2)}\n`,
);
console.log('fixtures written: master.bin, kek.bin, data-key.bin, data-key.wrapped, agreement-key.p8, agreement-key.wrapped, env.json');

import { readFileSync } from 'node:fs';

const kek = await crypto.subtle.importKey('raw', readFileSync('fixtures/kek.bin'), 'AES-KW', false, ['unwrapKey']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

const keys = new Map();

async function keyFor(name) {
  if (!keys.has(name)) {
    keys.set(name, await crypto.subtle.unwrapKey('pkcs8', readFileSync('fixtures/agreement-key.wrapped'), kek, 'AES-KW', { name: 'X25519' }, true, ['deriveBits']));
  }
  return keys.get(name);
}

export async function main(messages) {
  for (const [index, peer] of messages.entries()) {
    await agree(await keyFor(`peer-${index}`), peer);
  }
}

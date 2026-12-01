import { readFileSync } from 'node:fs';

const kek = await crypto.subtle.importKey('raw', readFileSync('fixtures/kek.bin'), 'AES-KW', false, ['unwrapKey']);

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function sendAll(messages) {
  const key = await crypto.subtle.unwrapKey('pkcs8', readFileSync('fixtures/agreement-key.wrapped'), kek, 'AES-KW', { name: 'X25519' }, true, ['deriveBits']);
  for (const peer of messages) {
    await agree(key, peer);
  }
}

export async function main(messages) {
  await sendAll(messages);
}

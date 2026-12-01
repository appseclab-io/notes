import { readFileSync } from 'node:fs';
import { keep, agreeWithKept } from '../../lib/vault-x25519.mjs';

const kek = await crypto.subtle.importKey('raw', readFileSync('fixtures/kek.bin'), 'AES-KW', false, ['unwrapKey']);

async function store() {
  keep(await crypto.subtle.unwrapKey('pkcs8', readFileSync('fixtures/agreement-key.wrapped'), kek, 'AES-KW', { name: 'X25519' }, true, ['deriveBits']));
}

export async function main(messages) {
  for (const peer of messages) {
    await store();
    await agreeWithKept(peer);
  }
}

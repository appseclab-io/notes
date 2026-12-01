import { readFileSync } from 'node:fs';
import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

const kek = await crypto.subtle.importKey('raw', readFileSync('fixtures/kek.bin'), 'AES-KW', false, ['unwrapKey']);

async function store() {
  keep(await crypto.subtle.unwrapKey('raw', readFileSync('fixtures/data-key.wrapped'), kek, 'AES-KW', { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']));
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

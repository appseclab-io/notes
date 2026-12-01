import { readFileSync } from 'node:fs';
import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

async function store() {
  keep(await crypto.subtle.importKey('raw', readFileSync('fixtures/data-key.bin'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']));
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

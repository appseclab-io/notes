import { readFileSync } from 'node:fs';
import { keep, agreeWithKept } from '../../lib/vault-x25519.mjs';

async function store() {
  keep(await crypto.subtle.importKey('pkcs8', readFileSync('fixtures/agreement-key.p8'), { name: 'X25519' }, true, ['deriveBits']));
}

export async function main(messages) {
  for (const peer of messages) {
    await store();
    await agreeWithKept(peer);
  }
}

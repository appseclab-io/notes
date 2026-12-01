import { keep, agreeWithKept } from '../../lib/vault-x25519.mjs';

async function store(keyBytes) {
  keep(await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits']));
}

export async function main(messages, supply) {
  await store(supply());
  for (const peer of messages) {
    await agreeWithKept(peer);
  }
}

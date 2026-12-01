import { keep, agreeWithKept } from '../../lib/vault-x25519.mjs';

async function store() {
  keep((await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])).privateKey);
}

export async function main(messages) {
  await store();
  for (const peer of messages) {
    await agreeWithKept(peer);
  }
}

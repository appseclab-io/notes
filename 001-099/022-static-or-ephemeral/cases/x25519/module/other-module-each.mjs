import { keep, agreeWithKept } from '../../lib/vault-x25519.mjs';

const { privateKey: moduleKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);

async function store() {
  keep(moduleKey);
}

export async function main(messages) {
  for (const peer of messages) {
    await store();
    await agreeWithKept(peer);
  }
}

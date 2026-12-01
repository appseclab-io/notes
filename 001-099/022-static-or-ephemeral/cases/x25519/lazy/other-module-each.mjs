import { keep, agreeWithKept } from '../../lib/vault-x25519.mjs';

let pending;

async function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  return (await pending).privateKey;
}

async function store() {
  keep(await lazyKey());
}

export async function main(messages) {
  for (const peer of messages) {
    await store();
    await agreeWithKept(peer);
  }
}

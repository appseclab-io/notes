import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

let pending;

function lazyKey() {
  pending ??= crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  return pending;
}

async function store() {
  keep(await lazyKey());
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

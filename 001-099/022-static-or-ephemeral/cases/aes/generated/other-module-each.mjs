import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

async function store() {
  keep(await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']));
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

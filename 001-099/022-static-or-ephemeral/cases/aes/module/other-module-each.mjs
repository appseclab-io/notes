import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

const moduleKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);

async function store() {
  keep(moduleKey);
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

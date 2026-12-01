import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

async function store(keyBytes) {
  keep(await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']));
}

export async function main(messages, supply) {
  for (const message of messages) {
    await store(supply());
    await sealWithKept(message);
  }
}

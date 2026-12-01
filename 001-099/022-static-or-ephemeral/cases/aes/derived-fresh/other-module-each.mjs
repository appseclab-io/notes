import { readFileSync } from 'node:fs';
import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

const master = await crypto.subtle.importKey('raw', readFileSync('fixtures/master.bin'), 'HKDF', false, ['deriveKey']);
const info = new TextEncoder().encode('data protection');

async function store() {
  keep(await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: crypto.getRandomValues(new Uint8Array(16)), info }, master, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']));
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

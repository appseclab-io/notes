import { readFileSync } from 'node:fs';
import { keep, sealWithKept } from '../../lib/vault-aes.mjs';

const master = await crypto.subtle.importKey('raw', readFileSync('fixtures/master.bin'), 'HKDF', false, ['deriveKey']);
const info = new TextEncoder().encode('data protection');
const salt = new TextEncoder().encode('app salt v1');

async function store() {
  keep(await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, master, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']));
}

export async function main(messages) {
  for (const message of messages) {
    await store();
    await sealWithKept(message);
  }
}

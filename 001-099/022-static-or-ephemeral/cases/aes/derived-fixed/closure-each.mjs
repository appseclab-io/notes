import { readFileSync } from 'node:fs';

const master = await crypto.subtle.importKey('raw', readFileSync('fixtures/master.bin'), 'HKDF', false, ['deriveKey']);
const info = new TextEncoder().encode('data protection');
const salt = new TextEncoder().encode('app salt v1');

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function makeUser() {
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, master, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  return (message) => seal(key, message);
}

export async function main(messages) {
  for (const message of messages) {
    const useKey = await makeUser();
    await useKey(message);
  }
}

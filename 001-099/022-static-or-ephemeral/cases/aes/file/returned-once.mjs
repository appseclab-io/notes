import { readFileSync } from 'node:fs';

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function newKey() {
  return await crypto.subtle.importKey('raw', readFileSync('fixtures/data-key.bin'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}

export async function main(messages) {
  const key = await newKey();
  for (const message of messages) {
    await seal(key, message);
  }
}

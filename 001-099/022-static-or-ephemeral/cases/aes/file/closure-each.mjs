import { readFileSync } from 'node:fs';

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function makeUser() {
  const key = await crypto.subtle.importKey('raw', readFileSync('fixtures/data-key.bin'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  return (message) => seal(key, message);
}

export async function main(messages) {
  for (const message of messages) {
    const useKey = await makeUser();
    await useKey(message);
  }
}

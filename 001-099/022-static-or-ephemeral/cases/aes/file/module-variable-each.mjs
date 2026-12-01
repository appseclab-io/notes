import { readFileSync } from 'node:fs';

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

let current;

async function send(message) {
  current = await crypto.subtle.importKey('raw', readFileSync('fixtures/data-key.bin'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
  return seal(current, message);
}

export async function main(messages) {
  for (const message of messages) {
    await send(message);
  }
}

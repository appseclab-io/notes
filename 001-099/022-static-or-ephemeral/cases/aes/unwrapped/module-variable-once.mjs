import { readFileSync } from 'node:fs';

const kek = await crypto.subtle.importKey('raw', readFileSync('fixtures/kek.bin'), 'AES-KW', false, ['unwrapKey']);

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

let current;

async function setUp() {
  current = await crypto.subtle.unwrapKey('raw', readFileSync('fixtures/data-key.wrapped'), kek, 'AES-KW', { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

async function send(message) {
  return seal(current, message);
}

export async function main(messages) {
  await setUp();
  for (const message of messages) {
    await send(message);
  }
}

import { readFileSync } from 'node:fs';

async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

const keys = new Map();
let sent = 0;

async function keyFor(name) {
  if (!keys.has(name)) {
    keys.set(name, await crypto.subtle.importKey('raw', readFileSync('fixtures/data-key.bin'), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']));
  }
  return keys.get(name);
}

export async function main(messages) {
  for (const message of messages) {
    sent += 1;
    await seal(await keyFor(`message-${sent}`), message);
  }
}

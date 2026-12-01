import { readFileSync } from 'node:fs';

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function setUp() {
  current = await crypto.subtle.importKey('pkcs8', readFileSync('fixtures/agreement-key.p8'), { name: 'X25519' }, true, ['deriveBits']);
}

async function send(peer) {
  return agree(current, peer);
}

export async function main(messages) {
  await setUp();
  for (const peer of messages) {
    await send(peer);
  }
}

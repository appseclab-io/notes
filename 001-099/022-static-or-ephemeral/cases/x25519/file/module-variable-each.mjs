import { readFileSync } from 'node:fs';

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

let current;

async function send(peer) {
  current = await crypto.subtle.importKey('pkcs8', readFileSync('fixtures/agreement-key.p8'), { name: 'X25519' }, true, ['deriveBits']);
  return agree(current, peer);
}

export async function main(messages) {
  for (const peer of messages) {
    await send(peer);
  }
}

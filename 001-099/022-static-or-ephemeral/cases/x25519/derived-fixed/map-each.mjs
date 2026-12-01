import { readFileSync } from 'node:fs';

const master = await crypto.subtle.importKey('raw', readFileSync('fixtures/master.bin'), 'HKDF', false, ['deriveBits']);
const info = new TextEncoder().encode('data protection');
const salt = new TextEncoder().encode('app salt v1');

const PKCS8_X25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);

function pkcs8(bits) {
  const der = new Uint8Array(48);
  der.set(PKCS8_X25519);
  der.set(new Uint8Array(bits), 16);
  return der;
}

async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

const keys = new Map();
let sent = 0;

async function keyFor(name) {
  if (!keys.has(name)) {
    keys.set(name, await crypto.subtle.importKey('pkcs8', pkcs8(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, master, 256)), { name: 'X25519' }, true, ['deriveBits']));
  }
  return keys.get(name);
}

export async function main(messages) {
  for (const peer of messages) {
    sent += 1;
    await agree(await keyFor(`peer-${sent}`), peer);
  }
}

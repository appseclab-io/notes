import { webcrypto } from 'node:crypto';

// Make an RSA key pair of 3,072 bits through WebCrypto. ES module, webcrypto imported by name. The object spread from a base.
const BASE = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };

export function run() {
  return webcrypto.subtle.generateKey({ ...BASE, modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]) }, false, ['sign', 'verify']);
}

import { webcrypto } from 'node:crypto';

// Make an RSA key pair of 3,072 bits through WebCrypto. ES module, webcrypto imported by name. The object in a parameter with a default value.
export function run(_input, algorithm = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }) {
  return webcrypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
}

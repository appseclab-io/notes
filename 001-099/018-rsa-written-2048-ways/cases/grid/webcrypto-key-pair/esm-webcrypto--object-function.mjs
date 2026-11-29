import { webcrypto } from 'node:crypto';

// Make an RSA key pair of 3,072 bits through WebCrypto. ES module, webcrypto imported by name. The object returned by a function.
function keyAlgorithm() {
  return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
}

export function run() {
  return webcrypto.subtle.generateKey(keyAlgorithm(), false, ['sign', 'verify']);
}

import { webcrypto } from 'node:crypto';

// Make an RSA key pair of 3,072 bits through WebCrypto. ES module, webcrypto imported by name. The object in a field of the class.
class KeyMaker {
  constructor() {
    this.algorithm = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
  }

  run() {
    return webcrypto.subtle.generateKey(this.algorithm, false, ['sign', 'verify']);
  }
}

export function run(...args) {
  return new KeyMaker().run(...args);
}

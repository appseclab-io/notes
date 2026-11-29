// Make an RSA key pair of 3,072 bits through WebCrypto. TypeScript, the global, with types. The object in a field of the class.
class KeyMaker {
  algorithm: RsaHashedKeyGenParams;

  constructor() {
    this.algorithm = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };
  }

  run() {
    return crypto.subtle.generateKey(this.algorithm, false, ['sign', 'verify']);
  }
}

export function run(...args: unknown[]) {
  return new KeyMaker().run(...args);
}

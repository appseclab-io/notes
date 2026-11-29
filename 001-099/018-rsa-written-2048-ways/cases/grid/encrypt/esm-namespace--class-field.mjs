import * as crypto from 'node:crypto';

// Encrypt with RSA: OAEP and SHA-256. ES module, namespace import. The name in a field of the class.
class Vault {
  constructor() {
    this.hash = 'sha256';
  }

  run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: this.hash }, secret);
  }
}

export function run(...args) {
  return new Vault().run(...args);
}

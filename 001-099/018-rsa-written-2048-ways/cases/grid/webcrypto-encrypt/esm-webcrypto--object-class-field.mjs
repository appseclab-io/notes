import { webcrypto } from 'node:crypto';

// Encrypt with RSA through WebCrypto: RSA-OAEP. ES module, webcrypto imported by name. The object in a field of the class.
class Vault {
  constructor() {
    this.algorithm = { name: 'RSA-OAEP' };
  }

  run({ encryptionKey, secret }) {
    return webcrypto.subtle.encrypt(this.algorithm, encryptionKey, secret);
  }
}

export function run(...args) {
  return new Vault().run(...args);
}

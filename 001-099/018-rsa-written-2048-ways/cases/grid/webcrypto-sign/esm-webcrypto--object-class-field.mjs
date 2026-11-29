import { webcrypto } from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, webcrypto imported by name. The object in a field of the class.
class Signer {
  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }) {
    return webcrypto.subtle.sign(this.algorithm, signingKey, data);
  }
}

export function run(...args) {
  return new Signer().run(...args);
}

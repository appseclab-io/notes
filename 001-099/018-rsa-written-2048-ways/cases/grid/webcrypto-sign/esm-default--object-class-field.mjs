import crypto from 'node:crypto';

// Sign with RSA through WebCrypto: RSA-PSS. ES module, default import of the module. The object in a field of the class.
class Signer {
  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }) {
    return crypto.subtle.sign(this.algorithm, signingKey, data);
  }
}

export function run(...args) {
  return new Signer().run(...args);
}

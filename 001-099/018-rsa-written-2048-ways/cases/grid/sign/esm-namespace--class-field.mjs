import * as crypto from 'node:crypto';

// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, namespace import. The name in a field of the class.
class Signer {
  constructor() {
    this.algorithm = 'RSA-SHA256';
  }

  run({ privateKey, data }) {
    return crypto.createSign(this.algorithm).update(data).sign(privateKey);
  }
}

export function run(...args) {
  return new Signer().run(...args);
}

const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The name in a field of the class.
class Signer {
  constructor() {
    this.algorithm = 'RSA-SHA256';
  }

  run({ privateKey, data }) {
    return makeSigner(this.algorithm).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a field of the class.
class Signer {
  constructor() {
    this.algorithm = 'RSA-SHA256';
  }

  run({ privateKey, data }) {
    return crypto.createSign(this.algorithm).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

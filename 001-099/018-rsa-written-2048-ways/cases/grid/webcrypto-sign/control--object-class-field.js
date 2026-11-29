const crypto = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. The control: crypto.subtle of require('node:crypto'). The object in a field of the class.
class Signer {
  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }) {
    return crypto.subtle.sign(this.algorithm, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

const { subtle } = require('node:crypto');

// Sign with RSA through WebCrypto: RSA-PSS. subtle taken by name from the module. The object in a field of the class.
class Signer {
  constructor() {
    this.algorithm = { name: 'RSA-PSS', saltLength: 32 };
  }

  run({ signingKey, data }) {
    return subtle.sign(this.algorithm, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

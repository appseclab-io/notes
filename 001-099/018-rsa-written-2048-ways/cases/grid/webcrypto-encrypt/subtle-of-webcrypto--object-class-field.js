const { subtle } = require('node:crypto').webcrypto;

// Encrypt with RSA through WebCrypto: RSA-OAEP. subtle taken from webcrypto of the module. The object in a field of the class.
class Vault {
  constructor() {
    this.algorithm = { name: 'RSA-OAEP' };
  }

  run({ encryptionKey, secret }) {
    return subtle.encrypt(this.algorithm, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

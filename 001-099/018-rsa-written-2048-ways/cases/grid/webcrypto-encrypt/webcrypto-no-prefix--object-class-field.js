const { webcrypto } = require('crypto');

// Encrypt with RSA through WebCrypto: RSA-OAEP. webcrypto taken by name from require('crypto'). The object in a field of the class.
class Vault {
  constructor() {
    this.algorithm = { name: 'RSA-OAEP' };
  }

  run({ encryptionKey, secret }) {
    return webcrypto.subtle.encrypt(this.algorithm, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

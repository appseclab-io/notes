const { publicEncrypt } = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The function taken by name from the module. The name in a field of the class.
class Vault {
  constructor() {
    this.hash = 'sha256';
  }

  run({ publicKey, secret }) {
    return publicEncrypt({ key: publicKey, oaepHash: this.hash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

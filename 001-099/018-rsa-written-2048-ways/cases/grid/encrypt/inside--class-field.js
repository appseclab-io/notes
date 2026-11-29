// Encrypt with RSA: OAEP and SHA-256. require inside the function. The name in a field of the class.
class Vault {
  constructor() {
    this.hash = 'sha256';
  }

  run({ publicKey, secret }) {
    const crypto = require('node:crypto');
    return crypto.publicEncrypt({ key: publicKey, oaepHash: this.hash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

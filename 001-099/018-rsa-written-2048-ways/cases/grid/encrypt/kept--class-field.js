const crypto = require('node:crypto');

const encrypt = crypto.publicEncrypt;

// Encrypt with RSA: OAEP and SHA-256. The function kept in a variable. The name in a field of the class.
class Vault {
  constructor() {
    this.hash = 'sha256';
  }

  run({ publicKey, secret }) {
    return encrypt({ key: publicKey, oaepHash: this.hash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name in a constant of the file.
const OAEP_HASH = 'sha256';

class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: OAEP_HASH }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

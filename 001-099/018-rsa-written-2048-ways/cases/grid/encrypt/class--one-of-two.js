const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. One of two names, both RSA.
class Vault {
  run({ publicKey, secret }, other) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: other ? 'sha512' : 'sha256' }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

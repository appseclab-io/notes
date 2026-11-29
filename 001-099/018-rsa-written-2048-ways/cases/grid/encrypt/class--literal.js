const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The control: written in the call.
class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

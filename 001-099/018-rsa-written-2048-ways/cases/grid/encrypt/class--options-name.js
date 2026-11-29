const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The options under a name.
class Vault {
  run({ publicKey, secret }) {
    const options = { key: publicKey, oaepHash: 'sha256' };
    return crypto.publicEncrypt(options, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

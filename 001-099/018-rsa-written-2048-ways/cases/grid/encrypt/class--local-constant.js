const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name in a constant inside the function.
class Vault {
  run({ publicKey, secret }) {
    const hash = 'sha256';
    return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

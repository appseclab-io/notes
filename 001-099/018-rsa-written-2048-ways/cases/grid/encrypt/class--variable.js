const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name in a variable set on another line.
class Vault {
  run({ publicKey, secret }) {
    let hash;
    hash = 'sha256';
    return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

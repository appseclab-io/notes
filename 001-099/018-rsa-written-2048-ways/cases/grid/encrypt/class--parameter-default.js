const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name in a parameter with a default value.
class Vault {
  run({ publicKey, secret }, hash = 'sha256') {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: hash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

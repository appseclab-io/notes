const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name from an environment variable, with a default.
class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: process.env.OAEP_HASH || 'sha256' }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

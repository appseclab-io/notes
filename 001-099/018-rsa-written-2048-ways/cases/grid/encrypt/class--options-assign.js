const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The options joined with Object.assign.
const BASE = { oaepHash: 'sha256' };

class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt(Object.assign({ key: publicKey }, BASE), secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name in a property of an object of the file.
const settings = { oaepHash: 'sha256' };

class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

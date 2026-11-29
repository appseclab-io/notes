const crypto = require('node:crypto');
const settings = require('./settings.js');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name from another file of the project.
class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt({ key: publicKey, oaepHash: settings.oaepHash }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The options returned by a function.
function sealOptions(key) {
  return { key, oaepHash: 'sha256' };
}

class Vault {
  run({ publicKey, secret }) {
    return crypto.publicEncrypt(sealOptions(publicKey), secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

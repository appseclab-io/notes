const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. Inside a method of a class. The name in a template literal with a constant inside.
class Vault {
  run({ publicKey, secret }) {
    const bits = 256;
    return crypto.publicEncrypt({ key: publicKey, oaepHash: `sha${bits}` }, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

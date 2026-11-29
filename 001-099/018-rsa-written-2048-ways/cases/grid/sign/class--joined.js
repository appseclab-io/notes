const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name as two strings joined with +.
class Signer {
  run({ privateKey, data }) {
    return crypto.createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

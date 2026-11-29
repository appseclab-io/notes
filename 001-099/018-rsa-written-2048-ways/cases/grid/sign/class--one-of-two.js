const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. One of two names, both RSA.
class Signer {
  run({ privateKey, data }, other) {
    return crypto.createSign(other ? 'RSA-SHA512' : 'RSA-SHA256').update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

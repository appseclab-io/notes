const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name from an environment variable, with a default.
class Signer {
  run({ privateKey, data }) {
    return crypto.createSign(process.env.SIGNATURE || 'RSA-SHA256').update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

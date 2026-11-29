const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name in a constant of the file.
const SIGNATURE = 'RSA-SHA256';

class Signer {
  run({ privateKey, data }) {
    return crypto.createSign(SIGNATURE).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

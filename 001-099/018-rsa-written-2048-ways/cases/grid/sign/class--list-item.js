const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

class Signer {
  run({ privateKey, data }) {
    return crypto.createSign(ALLOWED[0]).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

const crypto = require('node:crypto');
const settings = require('./settings.js');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name from another file of the project.
class Signer {
  run({ privateKey, data }) {
    return crypto.createSign(settings.signature).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

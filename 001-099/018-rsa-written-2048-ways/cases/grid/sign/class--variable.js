const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name in a variable set on another line.
class Signer {
  run({ privateKey, data }) {
    let algorithm;
    algorithm = 'RSA-SHA256';
    return crypto.createSign(algorithm).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

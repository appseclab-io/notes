const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. Inside a method of a class. The name in a template literal with a constant inside.
class Signer {
  run({ privateKey, data }) {
    const bits = 256;
    return crypto.createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

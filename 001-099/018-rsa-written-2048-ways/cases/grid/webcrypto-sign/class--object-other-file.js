const { RSA_PSS } = require('./settings.js');

// Sign with RSA through WebCrypto: RSA-PSS. Inside a method of a class. The object from another file of the project.
class Signer {
  run({ signingKey, data }) {
    return crypto.subtle.sign(RSA_PSS, signingKey, data);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

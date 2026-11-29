const { RSA_OAEP } = require('./settings.js');

// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object from another file of the project.
class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

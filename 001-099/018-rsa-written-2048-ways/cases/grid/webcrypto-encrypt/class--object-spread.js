// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object spread from a base.
const BASE = { name: 'RSA-OAEP' };

class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt({ ...BASE }, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

// Encrypt with RSA through WebCrypto: RSA-OAEP. The global crypto, with no import. The object in a field of the class.
class Vault {
  constructor() {
    this.algorithm = { name: 'RSA-OAEP' };
  }

  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt(this.algorithm, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

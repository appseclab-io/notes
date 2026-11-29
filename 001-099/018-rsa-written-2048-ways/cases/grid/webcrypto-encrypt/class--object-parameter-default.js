// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object in a parameter with a default value.
class Vault {
  run({ encryptionKey, secret }, algorithm = { name: 'RSA-OAEP' }) {
    return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

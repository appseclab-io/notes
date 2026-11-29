// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The name in lower case.
class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt({ name: 'rsa-oaep' }, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

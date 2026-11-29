// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The name as two strings joined with +.
class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt({ name: 'RSA-' + 'OAEP' }, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

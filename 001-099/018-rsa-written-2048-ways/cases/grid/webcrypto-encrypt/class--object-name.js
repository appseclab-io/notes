// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object under a name, inside the function.
class Vault {
  run({ encryptionKey, secret }) {
    const algorithm = { name: 'RSA-OAEP' };
    return crypto.subtle.encrypt(algorithm, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

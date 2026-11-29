// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object frozen, in a constant of the file.
const RSA_OAEP = Object.freeze({ name: 'RSA-OAEP' });

class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt(RSA_OAEP, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

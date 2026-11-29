// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object in a property of an object of the file.
const settings = { sealing: { name: 'RSA-OAEP' } };

class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt(settings.sealing, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object as the first item of a list.
const CHOICES = [{ name: 'RSA-OAEP' }];

class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt(CHOICES[0], encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

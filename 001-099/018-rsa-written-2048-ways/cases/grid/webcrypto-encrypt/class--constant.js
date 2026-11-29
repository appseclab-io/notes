// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The name in a constant of the file.
const ALGORITHM_NAME = 'RSA-OAEP';

class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt({ name: ALGORITHM_NAME }, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

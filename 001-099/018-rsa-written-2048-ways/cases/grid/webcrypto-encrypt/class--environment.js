// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The name from an environment variable, with a default.
class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt({ name: process.env.SEAL_ALGORITHM || 'RSA-OAEP' }, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

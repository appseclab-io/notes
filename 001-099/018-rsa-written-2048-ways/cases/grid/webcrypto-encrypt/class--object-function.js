// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The object returned by a function.
function sealingAlgorithm() {
  return { name: 'RSA-OAEP' };
}

class Vault {
  run({ encryptionKey, secret }) {
    return crypto.subtle.encrypt(sealingAlgorithm(), encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

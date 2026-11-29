// Encrypt with RSA through WebCrypto: RSA-OAEP. Inside a method of a class. The name in a variable set on another line.
class Vault {
  run({ encryptionKey, secret }) {
    let name;
    name = 'RSA-OAEP';
    return crypto.subtle.encrypt({ name: name }, encryptionKey, secret);
  }
}

module.exports = { run: (...args) => new Vault().run(...args) };

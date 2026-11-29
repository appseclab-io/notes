const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The size as a product.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

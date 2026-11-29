const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The options under a name.
class KeyMaker {
  run() {
    const options = { modulusLength: 3072 };
    return crypto.generateKeyPairSync('rsa', options);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

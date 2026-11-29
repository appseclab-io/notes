const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name in a constant of the file.
const KEY_TYPE = 'rsa';

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

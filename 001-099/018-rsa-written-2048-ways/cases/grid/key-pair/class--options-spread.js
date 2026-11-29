const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The options spread from defaults.
const BASE = { modulusLength: 3072 };

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('rsa', { ...BASE });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

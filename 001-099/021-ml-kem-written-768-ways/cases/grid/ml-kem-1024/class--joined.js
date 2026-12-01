const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name as two strings joined with +.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('ml-kem-' + '1024');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

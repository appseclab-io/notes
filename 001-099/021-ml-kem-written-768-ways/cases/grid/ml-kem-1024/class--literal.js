const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The control: the name written in the call.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('ml-kem-1024');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

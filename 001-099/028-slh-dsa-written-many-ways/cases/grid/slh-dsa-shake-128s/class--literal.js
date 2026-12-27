const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The control: the name written in the call.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('slh-dsa-shake-128s');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

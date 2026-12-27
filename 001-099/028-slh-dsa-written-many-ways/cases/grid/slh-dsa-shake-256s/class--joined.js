const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name as two strings joined with +.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('slh-dsa-shake-' + '256s');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

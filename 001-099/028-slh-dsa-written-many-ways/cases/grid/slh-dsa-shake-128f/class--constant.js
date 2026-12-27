const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name in a constant of the file.
const SIGNATURE = 'slh-dsa-shake-128f';

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(SIGNATURE);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

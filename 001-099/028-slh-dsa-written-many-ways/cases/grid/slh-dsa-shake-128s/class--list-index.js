const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-shake-128s', 'slh-dsa-shake-192s', 'slh-dsa-shake-256s'];

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(SIGNATURES[0]);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

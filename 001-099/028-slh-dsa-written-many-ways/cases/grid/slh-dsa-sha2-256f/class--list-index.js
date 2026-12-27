const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name as an item of a list of the file, by its index.
const SIGNATURES = ['slh-dsa-sha2-128f', 'slh-dsa-sha2-192f', 'slh-dsa-sha2-256f'];

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(SIGNATURES[2]);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

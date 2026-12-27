const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name looked up in an object of the file, by its NIST category.
const SIGNATURE_BY_CATEGORY = { 1: 'slh-dsa-shake-128f', 3: 'slh-dsa-shake-192f', 5: 'slh-dsa-shake-256f' };

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(SIGNATURE_BY_CATEGORY[1]);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

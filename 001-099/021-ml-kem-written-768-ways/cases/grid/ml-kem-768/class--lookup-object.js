const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name looked up in an object of the file, by its NIST category.
const KEM_BY_CATEGORY = { 1: 'ml-kem-512', 3: 'ml-kem-768', 5: 'ml-kem-1024' };

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(KEM_BY_CATEGORY[3]);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

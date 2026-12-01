const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name as an item of a list of the file, by its index.
const KEMS = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(KEMS[1]);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

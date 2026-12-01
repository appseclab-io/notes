const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name in a constant of the file.
const KEM = 'ml-kem-1024';

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(KEM);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

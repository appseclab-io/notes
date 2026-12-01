const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. One of two names, by a flag the run leaves unset.
class KeyMaker {
  run(_input, fallback) {
    return crypto.generateKeyPairSync(fallback ? 'ml-kem-768' : 'ml-kem-1024');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

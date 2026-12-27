const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. One of two names, by a flag the run leaves unset.
class KeyMaker {
  run(_input, fallback) {
    return crypto.generateKeyPairSync(fallback ? 'slh-dsa-shake-192f' : 'slh-dsa-shake-256f');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

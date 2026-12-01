const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name from an environment variable the run sets. The default in the code is another level.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

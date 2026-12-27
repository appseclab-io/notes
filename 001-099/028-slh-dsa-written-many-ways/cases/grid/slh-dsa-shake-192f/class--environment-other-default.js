const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name from an environment variable the run sets. The default in the code is another level.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-128f');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

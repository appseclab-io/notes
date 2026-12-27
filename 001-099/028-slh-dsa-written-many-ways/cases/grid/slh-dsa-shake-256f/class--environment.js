const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name from an environment variable the run does not set, with the same name as the default.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(process.env.SIGNATURE_ALGORITHM || 'slh-dsa-shake-256f');
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

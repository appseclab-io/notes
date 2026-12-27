const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name returned by a function of the file.
function signatureName() {
  return 'slh-dsa-shake-192s';
}

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(signatureName());
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

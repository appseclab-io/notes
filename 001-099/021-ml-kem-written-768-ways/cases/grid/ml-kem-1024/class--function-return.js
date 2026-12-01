const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name returned by a function of the file.
function kemName() {
  return 'ml-kem-1024';
}

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(kemName());
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

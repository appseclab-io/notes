const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name as the standard writes it, turned to lower case in the call.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('ML-KEM-1024'.toLowerCase());
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

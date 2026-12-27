const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name as the standard writes it, turned to lower case in the call.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('SLH-DSA-SHAKE-128s'.toLowerCase());
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

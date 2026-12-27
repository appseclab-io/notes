const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-128s';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

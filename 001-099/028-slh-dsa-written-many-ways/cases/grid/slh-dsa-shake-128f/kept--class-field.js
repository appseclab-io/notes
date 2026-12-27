const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an SLH-DSA key pair. The function kept in a variable. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-128f';
  }

  run() {
    return makeKeys(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

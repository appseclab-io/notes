const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-128f';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

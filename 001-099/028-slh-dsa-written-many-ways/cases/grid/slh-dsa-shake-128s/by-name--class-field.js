const { generateKeyPairSync } = require('node:crypto');

// Make an SLH-DSA key pair. The function taken by name from the module. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-128s';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

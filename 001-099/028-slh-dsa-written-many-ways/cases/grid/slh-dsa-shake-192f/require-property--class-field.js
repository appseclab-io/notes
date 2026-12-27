const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an SLH-DSA key pair. The function as a property of the require call. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-shake-192f';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an ML-KEM key pair. The function as a property of the require call. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'ml-kem-1024';
  }

  run() {
    return generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

// Make an ML-KEM key pair. require inside the function. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'ml-kem-1024';
  }

  run() {
    const crypto = require('node:crypto');
    return crypto.generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

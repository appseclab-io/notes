const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'ml-kem-768';
  }

  run() {
    return crypto.generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

// Make an SLH-DSA key pair. require inside the function. The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'slh-dsa-sha2-192s';
  }

  run() {
    const crypto = require('node:crypto');
    return crypto.generateKeyPairSync(this.type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

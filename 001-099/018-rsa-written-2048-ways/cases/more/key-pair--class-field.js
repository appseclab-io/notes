const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name in a field of the class.
class KeyMaker {
  constructor() {
    this.type = 'rsa';
  }

  run() {
    return crypto.generateKeyPairSync(this.type, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

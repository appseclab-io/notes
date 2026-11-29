const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name in a property of a frozen object.
const settings = Object.freeze({ keyType: 'rsa' });

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

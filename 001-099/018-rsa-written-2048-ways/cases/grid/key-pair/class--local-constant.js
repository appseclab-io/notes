const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name in a constant inside the function.
class KeyMaker {
  run() {
    const type = 'rsa';
    return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

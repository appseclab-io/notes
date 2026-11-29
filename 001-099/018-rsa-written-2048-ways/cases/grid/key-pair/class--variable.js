const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name in a variable set on another line.
class KeyMaker {
  run() {
    let type;
    type = 'rsa';
    return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

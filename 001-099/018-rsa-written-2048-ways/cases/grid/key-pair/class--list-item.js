const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

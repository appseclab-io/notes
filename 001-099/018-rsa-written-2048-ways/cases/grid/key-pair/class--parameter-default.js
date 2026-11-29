const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name in a parameter with a default value.
class KeyMaker {
  run(_input, type = 'rsa') {
    return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

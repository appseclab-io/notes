const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. One of two names, both RSA.
class KeyMaker {
  run(_input, other) {
    return crypto.generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

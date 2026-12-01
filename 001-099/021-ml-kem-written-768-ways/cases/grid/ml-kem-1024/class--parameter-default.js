const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name in a parameter with a default value.
class KeyMaker {
  run(_input, type = 'ml-kem-1024') {
    return crypto.generateKeyPairSync(type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name in a parameter with a default value.
class KeyMaker {
  run(_input, type = 'slh-dsa-sha2-128f') {
    return crypto.generateKeyPairSync(type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

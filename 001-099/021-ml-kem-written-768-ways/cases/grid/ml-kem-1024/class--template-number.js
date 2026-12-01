const crypto = require('node:crypto');

// Make an ML-KEM key pair. Inside a method of a class. The name in a template literal, with the level as a number.
class KeyMaker {
  run() {
    const level = 1024;
    return crypto.generateKeyPairSync(`ml-kem-${level}`);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

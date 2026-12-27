const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name in a template literal, with the level as a number.
class KeyMaker {
  run() {
    const level = 256;
    return crypto.generateKeyPairSync(`slh-dsa-shake-${level}f`);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const crypto = require('node:crypto');

// Make an SLH-DSA key pair. Inside a method of a class. The name in a variable set on another line.
class KeyMaker {
  run() {
    let type;
    type = 'slh-dsa-shake-256f';
    return crypto.generateKeyPairSync(type);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

class KeyMaker {
  run() {
    return crypto.generateKeyPairSync('rsa', keyOptions());
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

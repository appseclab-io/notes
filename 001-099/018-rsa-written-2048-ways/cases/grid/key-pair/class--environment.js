const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name from an environment variable, with a default.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const crypto = require('node:crypto');
const settings = require('./settings.js');

// Make an ML-KEM key pair. Inside a method of a class. The name from another module of the project.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(settings.kem);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

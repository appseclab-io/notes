const crypto = require('node:crypto');
const settings = require('./settings.js');

// Make an SLH-DSA key pair. Inside a method of a class. The name from another module of the project.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(settings.signature);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const crypto = require('node:crypto');
const settings = require('./settings.json');

// Make an RSA key pair of 3,072 bits. Inside a method of a class. The name from a JSON file of the project.
class KeyMaker {
  run() {
    return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

const { RSA_KEY } = require('./settings.js');

// Make an RSA key pair of 3,072 bits through WebCrypto. Inside a method of a class. The object from another file of the project.
class KeyMaker {
  run() {
    return crypto.subtle.generateKey(RSA_KEY, false, ['sign', 'verify']);
  }
}

module.exports = { run: (...args) => new KeyMaker().run(...args) };

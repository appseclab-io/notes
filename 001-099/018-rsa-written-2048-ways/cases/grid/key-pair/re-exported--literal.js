const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The control: written in the call.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

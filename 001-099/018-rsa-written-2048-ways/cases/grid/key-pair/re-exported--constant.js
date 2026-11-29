const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

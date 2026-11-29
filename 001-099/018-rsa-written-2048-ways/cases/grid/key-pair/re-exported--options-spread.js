const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return crypto.generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };

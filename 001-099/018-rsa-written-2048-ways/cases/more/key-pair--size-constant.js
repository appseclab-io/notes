const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The size in a constant of the file.
const KEY_BITS = 3072;

function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: KEY_BITS });
}

module.exports = { run };

const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

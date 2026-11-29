const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The control: written in the call.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

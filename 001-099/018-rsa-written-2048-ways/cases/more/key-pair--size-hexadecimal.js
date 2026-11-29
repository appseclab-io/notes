const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The size in hexadecimal.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 0xc00 });
}

module.exports = { run };

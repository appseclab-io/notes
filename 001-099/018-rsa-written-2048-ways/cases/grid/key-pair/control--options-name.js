const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}

module.exports = { run };

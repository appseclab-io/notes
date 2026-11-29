const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The size as a product.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The size as a product.
function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

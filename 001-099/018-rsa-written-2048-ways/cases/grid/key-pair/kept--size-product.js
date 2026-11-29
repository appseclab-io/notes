const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The size as a product.
function run() {
  return makeKeys('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

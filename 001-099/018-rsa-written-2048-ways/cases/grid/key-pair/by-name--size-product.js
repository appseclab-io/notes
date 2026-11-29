const { generateKeyPairSync } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The size as a product.
function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

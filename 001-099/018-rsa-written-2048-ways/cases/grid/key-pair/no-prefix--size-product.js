const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The size as a product.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

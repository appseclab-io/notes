const crypto = require('./lib/crypto.js');

// Make an RSA key pair of 3,072 bits. The module re-exported by a file of the project. The size as a product.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

// Make an RSA key pair of 3,072 bits. require inside the function. The size as a product.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

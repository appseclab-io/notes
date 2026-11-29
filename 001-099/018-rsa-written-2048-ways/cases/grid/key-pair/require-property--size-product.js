const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The size as a product.
function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The size as a product.
function run() {
  return require('node:crypto').generateKeyPairSync('rsa', { modulusLength: 3 * 1024 });
}

module.exports = { run };

// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return require('node:crypto').generateKeyPairSync('rsa', options);
}

module.exports = { run };

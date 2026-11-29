// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  return require('node:crypto').generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

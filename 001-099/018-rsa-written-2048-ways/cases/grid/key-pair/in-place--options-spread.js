// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return require('node:crypto').generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };

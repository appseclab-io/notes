// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return require('node:crypto').generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };

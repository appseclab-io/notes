// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. The control: written in the call.
function run() {
  return require('node:crypto').generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

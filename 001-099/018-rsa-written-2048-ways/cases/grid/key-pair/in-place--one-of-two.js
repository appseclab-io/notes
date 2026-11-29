// Make an RSA key pair of 3,072 bits. No name for the module: the require call used in place. One of two names, both RSA.
function run(_input, other) {
  return require('node:crypto').generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}

module.exports = { run };

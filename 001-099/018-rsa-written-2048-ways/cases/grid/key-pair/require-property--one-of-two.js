const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. One of two names, both RSA.
function run(_input, other) {
  return generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}

module.exports = { run };

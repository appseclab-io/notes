const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. One of two names, both RSA.
function run(_input, other) {
  return makeKeys(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}

module.exports = { run };

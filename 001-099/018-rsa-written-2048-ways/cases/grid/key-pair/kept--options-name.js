const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return makeKeys('rsa', options);
}

module.exports = { run };

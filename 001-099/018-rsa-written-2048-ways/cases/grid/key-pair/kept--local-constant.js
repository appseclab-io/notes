const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The name in a constant inside the function.
function run() {
  const type = 'rsa';
  return makeKeys(type, { modulusLength: 3072 });
}

module.exports = { run };

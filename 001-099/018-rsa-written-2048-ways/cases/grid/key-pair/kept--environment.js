const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The name from an environment variable, with a default.
function run() {
  return makeKeys(process.env.KEY_TYPE || 'rsa', { modulusLength: 3072 });
}

module.exports = { run };

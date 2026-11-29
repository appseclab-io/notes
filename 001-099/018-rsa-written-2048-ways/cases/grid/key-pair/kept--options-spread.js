const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return makeKeys('rsa', { ...BASE });
}

module.exports = { run };

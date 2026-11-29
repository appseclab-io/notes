const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return makeKeys(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };

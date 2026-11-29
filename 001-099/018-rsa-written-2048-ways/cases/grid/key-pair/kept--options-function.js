const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The options returned by a function.
function keyOptions() {
  return { modulusLength: 3072 };
}

function run() {
  return makeKeys('rsa', keyOptions());
}

module.exports = { run };

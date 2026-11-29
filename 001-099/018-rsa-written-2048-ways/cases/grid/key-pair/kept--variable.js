const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The name in a variable set on another line.
function run() {
  let type;
  type = 'rsa';
  return makeKeys(type, { modulusLength: 3072 });
}

module.exports = { run };

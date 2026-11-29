const crypto = require('node:crypto');

const makeKeys = crypto.generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function kept in a variable. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

function run() {
  return makeKeys(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };

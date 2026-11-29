const generateKeyPairSync = require('node:crypto').generateKeyPairSync;

// Make an RSA key pair of 3,072 bits. The function as a property of the require call. The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  return generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

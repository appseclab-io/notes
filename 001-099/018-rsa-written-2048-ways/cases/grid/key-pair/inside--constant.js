// Make an RSA key pair of 3,072 bits. require inside the function. The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

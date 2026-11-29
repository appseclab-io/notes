const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  return generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

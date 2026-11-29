const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return generateKeyPairSync('rsa', options);
}

module.exports = { run };

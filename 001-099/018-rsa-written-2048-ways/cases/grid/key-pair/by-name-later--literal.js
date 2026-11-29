const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The control: written in the call.
function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

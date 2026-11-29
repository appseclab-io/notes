const { generateKeyPairSync } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The control: written in the call.
function run() {
  return generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

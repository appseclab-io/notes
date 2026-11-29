const { generateKeyPairSync } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return generateKeyPairSync('rsa', options);
}

module.exports = { run };

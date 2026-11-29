const { generateKeyPairSync } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The name in a constant inside the function.
function run() {
  const type = 'rsa';
  return generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };

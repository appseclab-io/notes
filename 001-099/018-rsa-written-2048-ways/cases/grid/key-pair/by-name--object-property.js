const { generateKeyPairSync } = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The function taken by name from the module. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };

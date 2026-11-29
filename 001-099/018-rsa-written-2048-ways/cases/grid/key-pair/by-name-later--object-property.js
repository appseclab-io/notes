const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

function run() {
  return generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };

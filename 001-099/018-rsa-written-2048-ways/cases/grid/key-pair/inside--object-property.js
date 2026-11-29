// Make an RSA key pair of 3,072 bits. require inside the function. The name in a property of an object of the file.
const settings = { keyType: 'rsa' };

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };

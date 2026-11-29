// Make an RSA key pair of 3,072 bits. require inside the function. The name in a property of a frozen object.
const settings = Object.freeze({ keyType: 'rsa' });

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(settings.keyType, { modulusLength: 3072 });
}

module.exports = { run };

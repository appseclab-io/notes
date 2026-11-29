// Make an RSA key pair of 3,072 bits. require inside the function. The name in a constant inside the function.
function run() {
  const crypto = require('node:crypto');
  const type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };

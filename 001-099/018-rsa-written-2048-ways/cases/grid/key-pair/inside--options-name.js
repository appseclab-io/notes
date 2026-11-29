// Make an RSA key pair of 3,072 bits. require inside the function. The options under a name.
function run() {
  const crypto = require('node:crypto');
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}

module.exports = { run };

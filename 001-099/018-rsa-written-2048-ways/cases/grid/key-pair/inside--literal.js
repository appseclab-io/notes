// Make an RSA key pair of 3,072 bits. require inside the function. The control: written in the call.
function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

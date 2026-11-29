// Make an RSA key pair of 3,072 bits. require inside the function. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  const crypto = require('node:crypto');
  return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };

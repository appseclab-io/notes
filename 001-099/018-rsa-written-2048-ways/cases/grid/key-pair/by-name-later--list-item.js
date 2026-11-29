const crypto = require('node:crypto');

const { generateKeyPairSync } = crypto;

// Make an RSA key pair of 3,072 bits. The function taken by name on a later line. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };

const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };

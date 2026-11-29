const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The name as the first item of a list.
const ALLOWED = ['rsa', 'rsa-pss'];

function run() {
  return crypto.generateKeyPairSync(ALLOWED[0], { modulusLength: 3072 });
}

module.exports = { run };

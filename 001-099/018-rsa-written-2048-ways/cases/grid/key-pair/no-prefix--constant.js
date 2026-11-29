const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The name in a constant of the file.
const KEY_TYPE = 'rsa';

function run() {
  return crypto.generateKeyPairSync(KEY_TYPE, { modulusLength: 3072 });
}

module.exports = { run };

const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return crypto.generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };

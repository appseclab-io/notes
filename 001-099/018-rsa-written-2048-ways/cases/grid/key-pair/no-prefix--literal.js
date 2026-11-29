const crypto = require('crypto');

// Make an RSA key pair of 3,072 bits. require('crypto'), without the node: prefix. The control: written in the call.
function run() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

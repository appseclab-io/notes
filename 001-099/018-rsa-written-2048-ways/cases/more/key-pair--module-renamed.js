const nodeCrypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The module under another name. The control: written in the call.
function run() {
  return nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
}

module.exports = { run };

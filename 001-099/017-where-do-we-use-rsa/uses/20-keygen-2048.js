const crypto = require('node:crypto');

// 20. A key pair of 2,048 bits, the size written in the call
function newSigningKeys() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

module.exports = { newSigningKeys };

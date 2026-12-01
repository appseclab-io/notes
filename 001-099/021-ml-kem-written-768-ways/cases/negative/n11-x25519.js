const crypto = require('node:crypto');

// ml-kem-768 comes with the next release. Today the key is X25519.
function run() {
  return crypto.generateKeyPairSync('x25519');
}

module.exports = { run };

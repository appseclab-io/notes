const crypto = require('node:crypto');

// SPHINCS+ (sphincs-sha2-128s-simple) comes with the next release. Today the key is Ed25519.
function run() {
  return crypto.generateKeyPairSync('ed25519');
}

module.exports = { run };

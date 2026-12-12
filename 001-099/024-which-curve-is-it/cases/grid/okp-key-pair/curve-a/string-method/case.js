const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync(' x25519 '.trim());
}

module.exports = { run };

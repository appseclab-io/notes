const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('x25519');
}

module.exports = { run };

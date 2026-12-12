const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ed25519');
}

module.exports = { run };

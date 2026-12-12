const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('x' + '25519');
}

module.exports = { run };

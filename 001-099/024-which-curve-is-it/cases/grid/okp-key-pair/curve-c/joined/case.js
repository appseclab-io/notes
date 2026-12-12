const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ed' + '25519');
}

module.exports = { run };

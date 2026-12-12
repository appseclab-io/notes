const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('x448');
}

module.exports = { run };

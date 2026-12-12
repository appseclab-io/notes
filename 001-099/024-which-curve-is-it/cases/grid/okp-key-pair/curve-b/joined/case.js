const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('x' + '448');
}

module.exports = { run };

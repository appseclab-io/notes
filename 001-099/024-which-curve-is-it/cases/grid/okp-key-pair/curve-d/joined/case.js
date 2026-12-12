const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ed' + '448');
}

module.exports = { run };

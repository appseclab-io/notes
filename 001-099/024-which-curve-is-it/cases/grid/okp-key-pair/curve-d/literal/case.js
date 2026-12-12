const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync('ed448');
}

module.exports = { run };

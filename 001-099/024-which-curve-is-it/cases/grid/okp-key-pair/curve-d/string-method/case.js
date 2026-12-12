const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync(' ed448 '.trim());
}

module.exports = { run };

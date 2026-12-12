const crypto = require('node:crypto');

function run() {
  return crypto.generateKeyPairSync(' x448 '.trim());
}

module.exports = { run };

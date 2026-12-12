const crypto = require('node:crypto');

function run() {
  const size = 448;
  return crypto.generateKeyPairSync(`ed${size}`);
}

module.exports = { run };

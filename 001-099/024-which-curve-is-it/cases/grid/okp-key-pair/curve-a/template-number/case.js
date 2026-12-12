const crypto = require('node:crypto');

function run() {
  const size = 25519;
  return crypto.generateKeyPairSync(`x${size}`);
}

module.exports = { run };

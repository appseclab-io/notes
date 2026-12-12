const crypto = require('node:crypto');

function run() {
  const size = 256;
  return crypto.createECDH(`secp${size}k1`);
}

module.exports = { run };
